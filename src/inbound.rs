use crate::{
    accounting::{Ledger, Session},
    policy::{self, Action, Network, User},
    proxy_protocol,
    runtime::Endpoint,
};
use anyhow::{Context, Result, bail, ensure};
use anytls::BoxTransport;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{RwLock, watch},
    task::JoinSet,
    time::timeout,
};

const HANDSHAKE: Duration = Duration::from_secs(12);

pub async fn serve(
    socket: TcpStream,
    mut changes: watch::Receiver<Arc<Endpoint>>,
    ledger: Ledger,
) -> Result<()> {
    let ep = changes.borrow_and_update().clone();
    ep.stats
        .clone()
        .observe(serve_socket(socket, changes, ledger, ep))
        .await
}

async fn serve_socket(
    mut socket: TcpStream,
    mut changes: watch::Receiver<Arc<Endpoint>>,
    ledger: Ledger,
    ep: Arc<Endpoint>,
) -> Result<()> {
    // Small protocol replies and the tail of a relay buffer should not wait for
    // another application write while a previous segment is unacknowledged.
    socket.set_nodelay(true)?;
    let direct = Arc::<crate::reality::Switch>::default();
    let (socket, ip) = timeout(HANDSHAKE, async {
        let mut ip = socket.peer_addr()?.ip().to_canonical();
        if ep.expect_proxy || proxy_protocol::trusted(ip, &ep.trust) {
            ip = proxy_protocol::source(&mut socket, ip, &ep.trust).await?;
        }
        Ok::<_, anyhow::Error>((socket, ip))
    })
    .await??;
    let io: BoxTransport = if let Some(reality) = &ep.reality {
        match timeout(HANDSHAKE, reality.accept(socket, direct.clone(), &ep))
            .await?
            .context(crate::logging::Event::Handshake)?
        {
            crate::reality::Handshake::Accepted(io) => io,
            crate::reality::Handshake::Forward(mut client, mut target) => {
                // No session or account exists for a request to the configured site.
                ep.stats.event(crate::logging::Event::RealityForward);
                let id = ep.id;
                let settings = ep.config.tls_settings.clone();
                drop(ep);
                let copy = tokio::io::copy_bidirectional(&mut client, &mut target);
                tokio::pin!(copy);
                loop {
                    tokio::select! {
                        result=&mut copy=>{result?;return Ok(())},
                        changed=changes.changed()=>{
                            changed?;
                            let new=changes.borrow_and_update();
                            ensure!(new.id==id && new.config.tls_settings==settings,"target changed");
                        }
                    }
                }
            }
        }
    } else if let Some(ech) = &ep.ech {
        timeout(HANDSHAKE, ech.accept(socket))
            .await?
            .context(crate::logging::Event::Handshake)?
    } else if !ep.config.flow.is_empty() && ep.encryption.is_none() {
        timeout(
            HANDSHAKE,
            crate::reality::vision_tls(
                socket,
                ep.tls.as_ref().context("missing TLS")?,
                direct.clone(),
            ),
        )
        .await?
        .context(crate::logging::Event::Handshake)?
    } else if let Some(tls) = &ep.tls {
        Box::new(
            timeout(HANDSHAKE, tls.accept(socket))
                .await?
                .context(crate::logging::Event::Handshake)?,
        )
    } else {
        Box::new(socket)
    };
    let (io, ip) = timeout(HANDSHAKE, async {
        let io = match ep.config.network.as_str() {
            "ws" | "websocket" => crate::transport::websocket(io, &ep.config.transport).await?,
            "" | "tcp" | "raw" if ep.config.transport["header"]["type"] == "http" => {
                crate::transport::http(io, &ep.config.transport["header"]).await?
            }
            _ => io,
        };
        Ok::<_, anyhow::Error>((io, ip))
    })
    .await?
    .context(crate::logging::Event::Handshake)?;
    if let Some(hub) = ep.xhttp.clone() {
        drop(ep);
        return hub.serve(io, ip, changes, ledger).await;
    }
    serve_inner(io, ip, changes, ledger, ep, direct).await
}

pub(crate) async fn serve_inner(
    mut io: BoxTransport,
    ip: IpAddr,
    mut changes: watch::Receiver<Arc<Endpoint>>,
    ledger: Ledger,
    ep: Arc<Endpoint>,
    direct: Arc<crate::reality::Switch>,
) -> Result<()> {
    // With VLESS Encryption, Vision only switches the inner record layer.
    // Never share this switch with the outer REALITY/TLS connection.
    let direct = if ep.encryption.is_some() {
        Arc::default()
    } else {
        direct
    };
    let (mut stream, user, ip, vmess, mieru) = timeout(HANDSHAKE, async {
        if let Some(server) = &ep.encryption {
            io = crate::encryption::accept(io, server, direct.read.clone()).await?;
        }
        let mut mieru = None;
        let (user, vmess) = if ep.config.protocol == "vmess" {
            let (user, request) = crate::vmess::authenticate(&mut io, &ep).await?;
            (user, Some(request))
        } else if ep.config.protocol == "mieru" {
            let (user, request) = crate::mieru::authenticate(&mut io, &ep).await?;
            mieru = Some(request);
            (user, None)
        } else {
            (authenticate(&mut io, &ep).await?, None)
        };
        ensure!(ep.admits(&user), "unauthorized relay");
        Ok::<_, anyhow::Error>((io, user, ip, vmess, mieru))
    })
    .await??;
    let active = ep.active.clone();
    drop(ep);
    let ep = active;
    let session = Arc::new(ledger.open(ep.id, &user, ip)?);
    ep.stats.event(crate::logging::Event::Authenticated);
    let activity = session.clone();
    let process = async {
        if let Some(request) = mieru {
            return request
                .serve(stream, ep.clone(), user.clone(), session)
                .await;
        }
        if let Some(request) = vmess {
            return request.serve(stream, &ep, &user, &session).await;
        }
        if ep.config.protocol == "anytls" {
            return anytls_streams(stream, ep.clone(), user.clone(), session).await;
        }
        let vless = ep.config.protocol == "vless";
        let (cmd, host, port) = timeout(HANDSHAKE, async {
            let cmd = stream.read_u8().await?;
            if vless && cmd == 3 {
                return Ok((cmd, String::new(), 0));
            }
            let (host, port) = target(&mut stream, vless).await?;
            if !vless {
                ensure!(stream.read_u16().await? == 0x0d0a, "missing delimiter")
            }
            Ok::<_, anyhow::Error>((cmd, host, port))
        })
        .await??;
        let wrap = |io: BoxTransport| -> Result<BoxTransport> {
            if ep.config.flow.is_empty() {
                return Ok(io);
            }
            Ok(crate::vision::wrap(
                io,
                uuid::Uuid::parse_str(&user.uuid)?,
                direct,
                !ep.config.decryption.is_empty() && ep.config.decryption != "none",
            ))
        };
        if vless && cmd == 3 {
            stream.write_all(&[0, 0]).await?;
            stream.flush().await?;
            return crate::mux::serve(
                wrap(stream)?,
                crate::mux::Format::Mux,
                ep.clone(),
                user.clone(),
                session,
            )
            .await;
        }
        let network = match (vless, cmd) {
            (_, 1) => Network::Tcp,
            (true, 2) | (false, 3) => Network::Udp,
            _ => bail!("unsupported command"),
        };
        if network == Network::Udp {
            ensure!(ep.config.flow.is_empty(), "Vision requires TCP");
            if vless {
                ensure!(
                    !matches!(
                        policy::decide(&ep.config.group_routes, &user, &host, network),
                        Action::Reject
                    ),
                    "denied"
                );
                stream.write_all(&[0, 0]).await?;
                stream.flush().await?;
            }
            return datagrams(stream, &ep, &user, &session, vless, host, port).await;
        }
        let remote = crate::inspect::Remote::new(&ep, &user, &host, port).await?;
        if vless {
            stream.write_all(&[0, 0]).await?;
            stream.flush().await?;
        }
        relay(wrap(stream)?, remote, &session).await
    };
    tokio::pin!(process);
    loop {
        tokio::select! {
            biased;
            changed=changes.changed()=>{
                changed?;
                let new=changes.borrow_and_update();
                ensure!(new.id==ep.id && new.config==ep.config && new.accounts.by_id.get(&user.id)==Some(&user),"authorization changed");
            }
            _=activity.idle()=>bail!("idle connection"),
            res=&mut process=>return res,
        }
    }
}

async fn authenticate(io: &mut BoxTransport, ep: &Endpoint) -> Result<Arc<User>> {
    let accounts = &ep.accounts;
    let uid = match ep.config.protocol.as_str() {
        "vless" => {
            ensure!(io.read_u8().await? == 0, "invalid version");
            let mut key = [0; 16];
            io.read_exact(&mut key).await?;
            let mut addons = vec![0; io.read_u8().await? as usize];
            io.read_exact(&mut addons).await?;
            let flow = ep.config.flow.as_bytes();
            ensure!(
                (flow.is_empty() && addons.is_empty())
                    || (!flow.is_empty()
                        && addons.starts_with(&[10, flow.len() as u8])
                        && addons[2..] == *flow),
                "invalid VLESS flow"
            );
            accounts.vless.get(&key)
        }
        "trojan" => {
            let mut key = [0; 56];
            io.read_exact(&mut key).await?;
            ensure!(io.read_u16().await? == 0x0d0a, "invalid delimiter");
            accounts.trojan.get(&key)
        }
        "anytls" => {
            let mut key = [0; 32];
            io.read_exact(&mut key).await?;
            let uid = accounts.anytls.get(&key).context("invalid credentials")?;
            let len = io.read_u16().await? as usize;
            io.read_exact(&mut vec![0; len]).await?;
            Some(uid)
        }
        _ => bail!("unsupported protocol"),
    }
    .context("invalid credentials")?;
    Ok(accounts.by_id[uid].clone())
}

pub(crate) async fn target(s: &mut (impl AsyncRead + Unpin), vless: bool) -> Result<(String, u16)> {
    let result = address(s, vless).await?;
    ensure!(result.1 != 0, "invalid port");
    Ok(result)
}
pub(crate) async fn socks_destination(s: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    address(s, false).await
}
async fn address(s: &mut (impl AsyncRead + Unpin), vless: bool) -> Result<(String, u16)> {
    let port = if vless { s.read_u16().await? } else { 0 };
    let kind = s.read_u8().await?;
    let host = match (vless, kind) {
        (_, 1) => Ipv4Addr::from(s.read_u32().await?).to_string(),
        (true, 3) | (false, 4) => Ipv6Addr::from(s.read_u128().await?).to_string(),
        (true, 2) | (false, 3) => {
            let n = s.read_u8().await? as usize;
            let mut bytes = vec![0; n];
            s.read_exact(&mut bytes).await?;
            ensure!(
                n > 0
                    && bytes
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c)),
                "invalid domain"
            );
            String::from_utf8(bytes)?
        }
        _ => bail!("invalid address type"),
    };
    let port = if vless { port } else { s.read_u16().await? };

    Ok((host, port))
}

pub(crate) async fn transfer(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    session: &Session,
    direction: usize,
) -> Result<()> {
    let mut buf = vec![0; 8192];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            to.shutdown().await?;
            return Ok(());
        }
        session.pace(direction, n).await;
        let mut off = 0;
        while off < n {
            let size = to.write(&buf[off..n]).await?;
            ensure!(size != 0, "write zero");
            session.record(direction, size);
            off += size;
        }
        to.flush().await?;
    }
}

pub(crate) async fn relay(
    io: impl AsyncRead + AsyncWrite + Unpin,
    remote: crate::inspect::Remote<'_>,
    session: &Session,
) -> Result<()> {
    let (rx, tx) = tokio::io::split(io);
    let (rd, upload) = remote.split(session);
    tokio::try_join!(upload.copy(rx), async {
        transfer(rd.await?, tx, session, 1).await
    })?;
    Ok(())
}

struct SessionGuard(Arc<anytls::Session>);
impl Drop for SessionGuard {
    fn drop(&mut self) {
        let s = self.0.clone();
        tokio::spawn(async move {
            let _ = s.shutdown().await;
        });
    }
}

async fn anytls_streams(
    io: BoxTransport,
    ep: Arc<crate::runtime::Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let pad = anytls::PaddingFactory::new(ep.padding.as_bytes()).context("invalid padding")?;
    let mux = SessionGuard(anytls::Session::new_server(
        ep.id as usize,
        io,
        Arc::new(RwLock::new(pad)),
        256,
        // Match the original server. Idle and revocation checks run per account.
        Duration::ZERO,
    ));
    mux.0.run().await?;
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            result=mux.0.accept_stream()=>{
                let mut stream=anytls::StreamIo::new(result?);
                let (ep,user,session)=(ep.clone(),user.clone(),session.clone());
                jobs.spawn(ep.stats.clone().observe(async move {
                    let (host,port)=timeout(HANDSHAKE,socks_destination(&mut stream)).await??;
                    if matches!(host.as_str(),crate::mux::UOT | crate::mux::LEGACY){
                        stream.handshake_success().await?;
                        let mode=timeout(HANDSHAKE,crate::mux::uot_request(&mut stream,&host)).await??;
                        return crate::mux::serve(stream,mode,ep,user,session).await
                    }
                    match crate::inspect::Remote::new(&ep,&user,&host,port).await {
                        Ok(remote)=>{stream.handshake_success().await?;relay(stream,remote,&session).await}
                        Err(err)=>{stream.handshake_failure("unavailable").await?;Err(err)}
                    }
                }));
            }
            _=jobs.join_next(),if !jobs.is_empty()=>{}
        }
    }
}

// A VLESS association has one destination. Trojan carries a fresh target on each frame.
async fn datagrams(
    io: BoxTransport,
    ep: &crate::runtime::Active,
    user: &User,
    session: &Session,
    vless: bool,
    host: String,
    port: u16,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let (tx, mut rx) = watch::channel::<Option<Arc<tokio::net::UdpSocket>>>(None);
    let upload = async {
        let mut flow = crate::inspect::Datagrams::default();
        let mut buf = vec![0; 65535];
        loop {
            let (name, port, len) = timeout(Duration::from_secs(90), async {
                let (name, p) = if vless {
                    (host.clone(), port)
                } else {
                    target(&mut rd, false).await?
                };
                let len = rd.read_u16().await? as usize;
                if !vless {
                    ensure!(rd.read_u16().await? == 0x0d0a, "invalid UDP frame")
                }
                rd.read_exact(&mut buf[..len]).await?;
                Ok::<_, anyhow::Error>((name, p, len))
            })
            .await??;
            if let Some(socket) = flow
                .send(ep, user, session, &name, port, &buf[..len])
                .await?
            {
                tx.send_if_modified(|old| {
                    if old.as_ref().is_some_and(|s| Arc::ptr_eq(s, &socket)) {
                        return false;
                    }
                    *old = Some(socket);
                    true
                });
            }
        }
    };
    let download = async {
        let mut buf = vec![0; UDP_HEADROOM + 65535];
        rx.changed().await?;
        loop {
            let socket = rx.borrow_and_update().clone().unwrap();
            let n = tokio::select! {
                changed=rx.changed()=>{changed?;continue}
                result=socket.recv(&mut buf[UDP_HEADROOM..])=>result?,
            };
            let peer = if vless {
                None
            } else {
                Some(socket.peer_addr()?)
            };
            session.pace(1, n).await;
            wr.write_all(datagram_reply(&mut buf, n, peer)).await?;
            wr.flush().await?;
            session.record(1, n);
        }
    };
    tokio::select! {r=upload=>r,r=download=>r}
}

// Reserve space for the longest Trojan address, port, length and delimiter.
// A single write keeps small replies out of separate TLS records.
const UDP_HEADROOM: usize = 1 + 16 + 2 + 2 + 2;

fn datagram_reply(buf: &mut [u8], n: usize, peer: Option<SocketAddr>) -> &[u8] {
    use bytes::BufMut;
    let header_len = match peer {
        None => 2,
        Some(SocketAddr::V4(_)) => 1 + 4 + 2 + 2 + 2,
        Some(SocketAddr::V6(_)) => UDP_HEADROOM,
    };
    let frame = &mut buf[UDP_HEADROOM - header_len..UDP_HEADROOM + n];
    let mut header = &mut frame[..header_len];
    if let Some(addr) = peer {
        match addr.ip() {
            IpAddr::V4(ip) => {
                header.put_u8(1);
                header.put_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                header.put_u8(4);
                header.put_slice(&ip.octets());
            }
        }
        header.put_u16(addr.port());
    }
    header.put_u16(n as u16);
    if peer.is_some() {
        header.put_slice(b"\r\n");
    }
    frame
}

#[cfg(test)]
mod datagram_tests {
    use super::*;

    #[test]
    fn preserves_reply_address_length_and_payload() {
        let mut buf = [0; UDP_HEADROOM + 3];
        buf[UDP_HEADROOM..].copy_from_slice(b"abc");
        let v4 = "127.0.0.1:443".parse().unwrap();
        let v6 = "[::1]:443".parse().unwrap();
        assert_eq!(
            datagram_reply(&mut buf, 3, Some(v4)),
            b"\x01\x7f\0\0\x01\x01\xbb\0\x03\r\nabc"
        );
        let msg = datagram_reply(&mut buf, 3, Some(v6));
        assert_eq!(msg[0], 4);
        assert_eq!(&msg[1..17], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&msg[17..], b"\x01\xbb\0\x03\r\nabc");
        assert_eq!(datagram_reply(&mut buf, 3, None), b"\0\x03abc");
        assert_eq!(datagram_reply(&mut buf, 0, None), b"\0\0");
    }
}
