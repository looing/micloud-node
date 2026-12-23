//! Hysteria v2 over HTTP/3 and QUIC. See https://v2.hysteria.network/docs/developers/Protocol/
use crate::{
    accounting::{Ledger, Session},
    inbound::transfer,
    policy::User,
    proxy_protocol,
    runtime::Endpoint,
};
use anyhow::{Context as _, Result, ensure};
use bytes::{Buf, Bytes};
use ipnet::IpNet;
use quinn::{
    AsyncUdpSocket, Connection, Runtime as _, TokioRuntime,
    crypto::rustls::QuicServerConfig,
    udp::{RecvMeta, Transmit},
};
use std::{
    collections::HashMap,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

#[derive(Debug)]
struct Socket {
    udp: Arc<dyn AsyncUdpSocket>,
    trust: Arc<Vec<IpNet>>,
    origins: Mutex<HashMap<SocketAddr, (IpAddr, Instant)>>,
    mask: std::sync::RwLock<Option<Salamander>>,
}

struct Salamander(blake2::Blake2b<blake2::digest::consts::U32>);
impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Salamander")
    }
}
impl Salamander {
    fn new(password: &[u8]) -> Self {
        use blake2::Digest;
        Self(blake2::Blake2b::new_with_prefix(password))
    }
    fn from_endpoint(ep: &Endpoint) -> Option<Self> {
        (ep.config.protocol == "hysteria" && ep.config.obfs == "salamander")
            .then(|| Self::new(ep.config.obfs_password.as_bytes()))
    }
    fn apply(&self, data: &mut [u8]) {
        use blake2::Digest;
        let (salt, body) = data.split_at_mut(8);
        let key = self.0.clone().chain_update(salt).finalize();
        for (i, b) in body.iter_mut().enumerate() {
            *b ^= key[i % 32];
        }
    }
    fn unpack(&self, buf: &mut [u8], stride: usize) -> Option<(usize, usize)> {
        if stride <= 8 {
            return None;
        }
        let mut written = 0;
        for start in (0..buf.len()).step_by(stride) {
            let end = (start + stride).min(buf.len());
            if end - start <= 8 {
                return None;
            }
            self.apply(&mut buf[start..end]);
            buf.copy_within(start + 8..end, written);
            written += end - start - 8;
        }
        Some((written, stride - 8))
    }
}

// UDP GRO can place several datagrams from one relay in a single buffer.
// Every datagram has its own PROXY header. Quinn splits the compacted buffer
// by stride, so only the final segment may have a shorter payload.
fn strip_proxy(buf: &mut [u8], stride: usize) -> Option<(IpAddr, usize, usize)> {
    if stride == 0 {
        return None;
    }
    let (source, header) = proxy_protocol::parse(&buf[..stride.min(buf.len())], true).ok()?;
    let payload_stride = stride.checked_sub(header)?;
    let mut written = 0;
    for start in (0..buf.len()).step_by(stride) {
        let end = (start + stride).min(buf.len());
        if start > 0 && proxy_protocol::parse(&buf[start..end], true).ok()? != (source, header) {
            return None;
        }
        let payload = start + header;
        if payload >= end {
            return None;
        }
        buf.copy_within(payload..end, written);
        written += end - payload;
    }
    Some((source.ip().to_canonical(), written, payload_stride))
}

// Keep the transport peer for QUIC replies. Only accounting consumes the forwarded IP.
impl AsyncUdpSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.udp.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        use ring::rand::{SecureRandom, SystemRandom};
        if let Some(mask) = self.mask.read().unwrap().as_ref() {
            let segment = t.segment_size.unwrap_or(t.contents.len()).max(1);
            let mut out =
                Vec::with_capacity(t.contents.len() + 8 * t.contents.len().div_ceil(segment));
            for packet in t.contents.chunks(segment) {
                let offset = out.len();
                let mut salt = [0; 8];
                SystemRandom::new()
                    .fill(&mut salt)
                    .map_err(|_| io::Error::other("missing entropy"))?;
                out.extend(salt);
                out.extend_from_slice(packet);
                mask.apply(&mut out[offset..]);
            }
            return self.udp.try_send(&Transmit {
                contents: &out,
                segment_size: t.segment_size.map(|n| n + 8),
                ..*t
            });
        }
        self.udp.try_send(t)
    }
    fn max_receive_segments(&self) -> usize {
        self.udp.max_receive_segments()
    }
    fn max_transmit_segments(&self) -> usize {
        if self.mask.read().unwrap().is_some() {
            1
        } else {
            self.udp.max_transmit_segments()
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.udp.poll_recv(cx, bufs, meta))?;
        for (buf, m) in bufs[..n].iter_mut().zip(meta.iter_mut()) {
            let trusted = proxy_protocol::trusted(m.addr.ip(), &self.trust);
            let parsed = if trusted {
                strip_proxy(&mut buf[..m.len], m.stride)
            } else {
                Some((m.addr.ip(), m.len, m.stride))
            };
            m.len = 0;
            m.stride = 1;
            let Some((ip, len, stride)) = parsed else {
                continue;
            };
            let (len, stride) = if let Some(mask) = self.mask.read().unwrap().as_ref() {
                let Some(result) = mask.unpack(&mut buf[..len], stride) else {
                    continue;
                };
                result
            } else {
                (len, stride)
            };
            if !trusted {
                m.len = len;
                m.stride = stride;
                continue;
            }
            let mut origins = self.origins.lock().unwrap();
            if origins.len() >= 65536 && !origins.contains_key(&m.addr) {
                continue;
            }
            origins.insert(m.addr, (ip, Instant::now()));
            m.len = len;
            m.stride = stride;
        }
        Poll::Ready(Ok(n))
    }
}
pub(crate) fn config(ep: &Endpoint) -> Result<quinn::ServerConfig> {
    let mut tls = ep
        .tls
        .as_ref()
        .context("missing TLS")?
        .config()
        .as_ref()
        .clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.migration(false);
    Ok(config)
}
pub(crate) struct Server {
    endpoint: quinn::Endpoint,
    socket: Arc<Socket>,
}
impl Server {
    pub fn bind(addr: SocketAddr, ep: &Endpoint) -> Result<Self> {
        let udp = std::net::UdpSocket::bind(addr)?;
        udp.set_nonblocking(true)?;
        let socket = Arc::new(Socket {
            udp: TokioRuntime.wrap_udp_socket(udp)?,
            trust: ep.trust.clone(),
            origins: Mutex::default(),
            mask: std::sync::RwLock::new(Salamander::from_endpoint(ep)),
        });
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(config(ep)?),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;
        Ok(Self { endpoint, socket })
    }
    pub async fn run(self, mut rx: watch::Receiver<Arc<Endpoint>>, ledger: Ledger) {
        let mut clients = JoinSet::new();
        let mut gc = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                biased;
                changed=rx.changed()=>{
                    if changed.is_err(){return}
                    let ep=rx.borrow_and_update();
                    *self.socket.mask.write().unwrap()=Salamander::from_endpoint(&ep);
                    match config(&ep) {Ok(cfg)=>self.endpoint.set_server_config(Some(cfg)),Err(_)=>{eprintln!("node {} QUIC configuration failed",ep.id);return}}
                }
                _=gc.tick()=>self.socket.origins.lock().unwrap().retain(|_,(_,t)|t.elapsed()<Duration::from_secs(120)),
                _=clients.join_next(),if !clients.is_empty()=>{}
                request=self.endpoint.accept()=>{
                    let Some(incoming)=request else{return};
                    let addr=incoming.remote_address();
                    let source=if proxy_protocol::trusted(addr.ip(),&self.socket.trust){
                        let Some((ip,_))=self.socket.origins.lock().unwrap().get(&addr).copied() else{continue};ip
                    }else if rx.borrow().expect_proxy {
                        incoming.ignore();
                        continue;
                    }else{addr.ip()};
                    clients.spawn(rx.borrow().stats.clone().observe(accept(incoming,source,rx.clone(),ledger.clone())));
                }
            }
        }
    }
}

async fn accept(
    incoming: quinn::Incoming,
    ip: IpAddr,
    mut changes: watch::Receiver<Arc<Endpoint>>,
    ledger: Ledger,
) -> Result<()> {
    let ep = changes.borrow_and_update().clone();
    if let Some(hub) = ep.xhttp.clone() {
        drop(ep);
        return hub.serve_h3(incoming, ip, changes, ledger).await;
    }
    let (connection, _h3, user, session) = timeout(Duration::from_secs(15), async {
        let conn = incoming.await?;
        let mut h3 =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
                .await?;
        let (req, mut stream) = h3
            .accept()
            .await?
            .context("no auth request")?
            .resolve_request()
            .await?;
        let user = req
            .headers()
            .get("hysteria-auth")
            .and_then(|h| h.to_str().ok())
            .filter(|_| {
                req.method() == http::Method::POST
                    && req.uri().host() == Some("hysteria")
                    && req.uri().path() == "/auth"
            })
            .and_then(|password| ep.accounts.anytls.get(&anytls::password_digest(password)))
            .map(|id| ep.accounts.by_id[id].clone())
            .filter(|user| ep.admits(user));
        let Some(user) = user else {
            stream
                .send_response(http::Response::builder().status(404).body(())?)
                .await?;
            stream.finish().await?;
            let _ = timeout(Duration::from_secs(2), conn.closed()).await;
            anyhow::bail!("unauthorized")
        };
        let session = Arc::new(ledger.open(ep.id, &user, ip)?);
        let resp = http::Response::builder()
            .status(233)
            .header("Hysteria-UDP", "true")
            .header("Hysteria-CC-RX", "auto")
            .header("Hysteria-Padding", uuid::Uuid::new_v4().to_string())
            .body(())?;
        stream.send_response(resp).await?;
        stream.finish().await?;
        Ok::<_, anyhow::Error>((conn, h3, user, session))
    })
    .await??;
    ep.stats.event(crate::logging::Event::Authenticated);
    let active = ep.active.clone();
    drop(ep);
    let ep = active;
    let mut jobs = JoinSet::new();
    let datagrams = udp(
        connection.clone(),
        ep.clone(),
        user.clone(),
        session.clone(),
    );
    tokio::pin!(datagrams);
    loop {
        tokio::select! {
            biased;
            changed=changes.changed()=>{
                changed?;
                let new=changes.borrow_and_update();
                ensure!(new.id==ep.id && new.config==ep.config && new.accounts.by_id.get(&user.id)==Some(&user),"authorization changed");
            }
            result=&mut datagrams=>return result,
            _=jobs.join_next(),if !jobs.is_empty()=>{}
            pair=connection.accept_bi()=>{
                let (send,recv)=pair?;
                jobs.spawn(ep.stats.clone().observe(tcp(send,recv,ep.clone(),user.clone(),session.clone())));
            }
        }
    }
}
async fn varint(reader: &mut quinn::RecvStream) -> Result<usize> {
    let first = reader.read_u8().await?;
    let mut v = (first & 63) as usize;
    for _ in 1..(1 << (first >> 6)) {
        v = (v << 8) | reader.read_u8().await? as usize;
    }
    Ok(v)
}
fn address(bytes: &[u8]) -> Result<(String, u16)> {
    let (name, port) = std::str::from_utf8(bytes)?
        .rsplit_once(':')
        .context("missing port")?;
    let port = port.parse::<u16>()?;
    let host = if let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>()?.to_string()
    } else {
        name.to_owned()
    };
    ensure!(
        port != 0
            && !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b)),
        "invalid address"
    );
    Ok((host, port))
}
async fn tcp(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ep: Arc<crate::runtime::Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let (host, port) = timeout(Duration::from_secs(10), async {
        ensure!(varint(&mut recv).await? == 0x401, "expected tcp request");
        let size = varint(&mut recv).await?;
        ensure!((1..=260).contains(&size), "bad address size");
        let mut dest = vec![0; size];
        recv.read_exact(&mut dest).await?;
        let n = varint(&mut recv).await?;
        ensure!(n <= 4096, "excessive padding");
        recv.read_exact(&mut vec![0; n]).await?;
        address(&dest)
    })
    .await??;
    let remote = match crate::inspect::Remote::new(&ep, &user, &host, port).await {
        Ok(s) => s,
        Err(e) => {
            send.write_all(&[1, 0, 0]).await?;
            send.finish()?;
            return Err(e);
        }
    };
    send.write_all(&[0, 0, 0]).await?;
    let (rd, upload) = remote.split(&session);
    tokio::try_join!(upload.copy(recv), async {
        transfer(rd.await?, send, &session, 1).await
    })?;
    Ok(())
}

fn decode(mut packet: Bytes) -> Result<(u32, u16, u8, u8, String, u16, Bytes)> {
    ensure!(packet.len() > 8, "truncated UDP");
    let id = packet.get_u32();
    let seq = packet.get_u16();
    let frag = packet.get_u8();
    let count = packet.get_u8();
    ensure!(frag < count && count <= 128, "bad fragment");
    let first = packet.get_u8();
    let len = match first >> 6 {
        0 => first as usize,
        1 if packet.has_remaining() => ((first as usize & 63) << 8) | packet.get_u8() as usize,
        _ => anyhow::bail!("address too long"),
    };
    ensure!(len <= packet.len(), "invalid address");
    let (host, port) = address(&packet.split_to(len))?;
    Ok((id, seq, frag, count, host, port, packet))
}
struct Assembly {
    at: Instant,
    total: usize,
    parts: Vec<Option<Bytes>>,
}
async fn udp(
    conn: Connection,
    ep: Arc<crate::runtime::Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let mut fragments: HashMap<_, Assembly> = HashMap::new();
    let mut peers: HashMap<_, mpsc::Sender<Bytes>> = HashMap::new();
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            done=workers.join_next(),if !workers.is_empty()=>{if let Some(Ok(key))=done{peers.remove(&key);}}
            msg=conn.read_datagram()=>{
                let Ok((id,seq,frag,count,host,port,mut data))=decode(msg?) else{continue};
                let key=(id,host,port);
                if count>1{
                    fragments.retain(|_,v|v.at.elapsed()<Duration::from_secs(5));
                    let k=(key.clone(),seq);
                    if fragments.len()>=32 && !fragments.contains_key(&k){continue}
                    let a=fragments.entry(k.clone()).or_insert_with(||Assembly{at:Instant::now(),total:0,parts:vec![None;count as usize]});
                    if a.parts.len()!=count as usize || a.parts[frag as usize].is_some(){continue}
                    a.total+=data.len();if a.total>65507{fragments.remove(&k);continue}
                    a.parts[frag as usize]=Some(data);
                    if a.parts.iter().any(Option::is_none){continue}
                    data=Bytes::from(fragments.remove(&k).unwrap().parts.into_iter().flatten().flatten().collect::<Vec<u8>>());
                }
                if let Some(tx)=peers.get(&key){let _=tx.try_send(data);continue}
                if peers.len()>=128{continue}
                let (tx,rx)=mpsc::channel(8);let _=tx.try_send(data);
                peers.insert(key.clone(),tx);
                let (conn,ep,user,session)=(conn.clone(),ep.clone(),user.clone(),session.clone());
                workers.spawn(async move{
                    let _=ep.stats.clone().observe(udp_peer(&key,conn,ep,user,session,rx)).await;
                    key
                });
            }
        }
    }
}

async fn udp_peer(
    key: &(u32, String, u16),
    conn: Connection,
    ep: Arc<crate::runtime::Active>,
    user: Arc<User>,
    session: Arc<Session>,
    mut rx: mpsc::Receiver<Bytes>,
) -> Result<()> {
    let mut flow = crate::inspect::Datagrams::default();
    let sock = loop {
        let Some(data) = timeout(Duration::from_secs(10), rx.recv()).await? else {
            return Ok(());
        };
        if let Some(sock) = flow
            .send(&ep, &user, &session, &key.1, key.2, &data)
            .await?
        {
            break sock;
        }
    };
    let name = sock.peer_addr()?.to_string();
    let mut buf = vec![0; 65535];
    let mut seq = 0u16;
    loop {
        tokio::select! {
            packet=rx.recv()=>{
                let Some(data)=packet else{return Ok(())};
                if let Some(active)=flow.send(&ep,&user,&session,&key.1,key.2,&data).await?{
                    ensure!(Arc::ptr_eq(&active,&sock),"UDP route changed");
                }
            }
            n=sock.recv(&mut buf)=>{
                let n=n?;session.pace(1,n).await;
                let room=conn.max_datagram_size().context("no datagrams")?.checked_sub(9+name.len()).context("MTU")?;
                ensure!(room>0,"MTU");
                seq=seq.wrapping_add(1);
                let count=n.div_ceil(room).max(1);
                if count>128{continue}
                for index in 0..count{
                    let mut msg=key.0.to_be_bytes().to_vec();
                    msg.extend(seq.to_be_bytes());msg.extend([index as u8,count as u8,name.len() as u8]);msg.extend(name.as_bytes());
                    msg.extend_from_slice(&buf[index*room..n.min((index+1)*room)]);
                    conn.send_datagram(Bytes::from(msg))?;
                }
                session.record(1,n);
            }
            _=sleep(Duration::from_secs(60))=>return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_gro_preserves_datagram_boundaries() {
        for addr in ["192.0.2.5:5001", "[2001:db8::2]:5001"] {
            let peer: SocketAddr = addr.parse().unwrap();
            let header = proxy_protocol::encode(peer, peer, true);
            let stride = header.len() + 4;
            for data in [b"abcd".as_slice(), b"abcdefgh", b"abcdefghij"] {
                let mut buf = Vec::new();
                for piece in data.chunks(4) {
                    buf.extend(&header);
                    buf.extend(piece);
                }
                let (ip, len, step) = strip_proxy(&mut buf, stride).unwrap();
                assert_eq!((ip, len, step), (peer.ip(), data.len(), 4));
                assert_eq!(&buf[..len], data);
            }
        }
    }

    #[test]
    fn reject_invalid_or_mixed_udp_segments() {
        let source = "192.0.2.5:5001".parse().unwrap();
        let other = "192.0.2.6:5002".parse().unwrap();
        let header = proxy_protocol::encode(source, source, true);
        let mut first = header.clone();
        first.extend(b"xx");
        let stride = first.len();
        assert!(strip_proxy(&mut first, 0).is_none());
        for tail in [
            vec![0; stride],
            header.clone(),
            header[..16].to_vec(),
            [proxy_protocol::encode(other, source, true), vec![1, 2]].concat(),
        ] {
            let mut mixed = [first.clone(), tail].concat();
            assert!(strip_proxy(&mut mixed, stride).is_none());
        }
    }
}
