//! Sing-box UDP-over-TCP and VMess/VLESS Mux. Each UDP destination retains
//! its own connected socket so that a late answer cannot be misattributed.
use crate::{
    accounting::Session,
    inbound::{relay, target},
    inspect::{Datagrams, Remote},
    policy::User,
    runtime::Active,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::BufMut;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::timeout,
};

pub const LEGACY: &str = "sp.udp-over-tcp.arpa";
pub const UOT: &str = "sp.v2.udp-over-tcp.arpa";
const MAX_FLOWS: usize = 64;
const IDLE: Duration = Duration::from_secs(90);
type Dest = (String, u16);
type Key = (u16, Dest);

pub enum Format {
    Mux,
    Uot,
    Connected(Dest),
}
struct Flow {
    sender: mpsc::Sender<Vec<u8>>,
    handle: AbortHandle,
}
struct Answer {
    key: Key,
    peer: Option<SocketAddr>,
    data: Vec<u8>,
    end: bool,
    failed: bool,
}

async fn udp_worker(
    key: Key,
    mut queue: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Answer>,
    ep: Arc<Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let mut flow = Datagrams::default();
    let mut socket: Option<Arc<tokio::net::UdpSocket>> = None;
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            msg=queue.recv()=>{
                let Some(data)=msg else{return Ok(())};
                let (host,port)=&key.1;
                if let Some(s)=flow.send(&ep,&user,&session,host,*port,&data).await?{socket=Some(s)}
            }
            received=async{
                let s=socket.as_ref().unwrap();
                let n=s.recv(&mut buf).await?;
                Ok::<_,std::io::Error>((n,s.peer_addr()?))
            },if socket.is_some()=>{
                let (n,peer)=received?;
                session.pace(1,n).await;
                out.send(Answer{key:key.clone(),peer:Some(peer),data:buf[..n].to_vec(),end:false,failed:false}).await?;
            }
            _=tokio::time::sleep(IDLE)=>return Ok(())
        }
    }
}

async fn tcp_worker(
    key: Key,
    mut queue: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Answer>,
    ep: Arc<Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let (host, port) = &key.1;
    let remote = Remote::new(&ep, &user, host, *port).await?;
    let (io, pipe) = tokio::io::duplex(32768);
    let (mut rd, mut wr) = tokio::io::split(pipe);
    let upload = async {
        while let Some(data) = queue.recv().await {
            wr.write_all(&data).await?
        }
        wr.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        let mut buf = [0; 8192];
        loop {
            let n = rd.read(&mut buf).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            out.send(Answer {
                key: key.clone(),
                peer: None,
                data: buf[..n].to_vec(),
                end: false,
                failed: false,
            })
            .await?;
        }
    };
    tokio::select! {r=relay(io,remote,&session)=>r,r=upload=>r,r=download=>r}
}

async fn uot_addr(rd: &mut (impl AsyncRead + Unpin)) -> Result<Dest> {
    let host = match rd.read_u8().await? {
        0 => Ipv4Addr::from(rd.read_u32().await?).to_string(),
        1 => Ipv6Addr::from(rd.read_u128().await?).to_string(),
        2 => {
            let len = rd.read_u8().await? as usize;
            let mut b = vec![0; len];
            rd.read_exact(&mut b).await?;
            ensure!(
                len > 0
                    && b.iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c)),
                "invalid domain"
            );
            String::from_utf8(b)?
        }
        _ => bail!("invalid UoT address"),
    };
    let port = rd.read_u16().await?;
    ensure!(port != 0, "invalid UDP destination");
    Ok((host, port))
}

pub async fn uot_request(io: &mut (impl AsyncRead + Unpin), name: &str) -> Result<Format> {
    if name == LEGACY {
        return Ok(Format::Uot);
    }
    let connect = io.read_u8().await?;
    ensure!(connect <= 1, "invalid UoT request");
    let dst = crate::inbound::socks_destination(io).await?;
    if connect == 1 {
        ensure!(dst.1 != 0, "invalid UoT port");
        Ok(Format::Connected(dst))
    } else {
        Ok(Format::Uot)
    }
}

fn response(format: &Format, msg: &Answer) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + msg.data.len());
    let mux = matches!(format, Format::Mux);
    if mux {
        b.put_u16(4);
        b.put_u16(msg.key.0);
        b.put_u8(if msg.end { 3 } else { 2 });
        b.put_u8(if msg.end {
            if msg.failed { 2 } else { 0 }
        } else {
            1
        });
        if msg.end {
            return b;
        }
    }
    if !matches!(format, Format::Connected(_))
        && let Some(peer) = msg.peer
    {
        if mux {
            b.put_u8(2);
            b.put_u16(peer.port())
        }
        match peer {
            SocketAddr::V4(a) => {
                b.put_u8(if mux { 1 } else { 0 });
                b.extend(a.ip().octets())
            }
            SocketAddr::V6(a) => {
                b.put_u8(if mux { 3 } else { 1 });
                b.extend(a.ip().octets())
            }
        }
        if mux {
            let len = (b.len() - 2) as u16;
            b[..2].copy_from_slice(&len.to_be_bytes())
        } else {
            b.put_u16(peer.port())
        }
    }
    b.put_u16(msg.data.len() as u16);
    b.extend_from_slice(&msg.data);
    b
}

pub async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin,
    format: Format,
    ep: Arc<Active>,
    user: Arc<User>,
    session: Arc<Session>,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let (send, mut recv) = mpsc::channel::<Answer>(16);
    let upload = async {
        let mut jobs = JoinSet::new();
        let mut flows: HashMap<Key, Flow> = HashMap::new();
        let mut initial: HashMap<u16, (u8, Dest)> = HashMap::new();
        loop {
            let mut has_data = true;
            let (id, network, dest) = match &format {
                Format::Connected(d) => (0, 2, d.clone()),
                Format::Uot => (0, 2, uot_addr(&mut rd).await?),
                Format::Mux => {
                    let n = rd.read_u16().await? as usize;
                    ensure!((4..=512).contains(&n), "invalid mux header length");
                    let mut header = [0; 512];
                    rd.read_exact(&mut header[..n]).await?;
                    let id = u16::from_be_bytes([header[0], header[1]]);
                    let status = header[2];
                    let opt = header[3];
                    ensure!(opt & !3 == 0, "invalid mux flags");
                    if matches!(status, 3 | 4) || opt & 2 != 0 {
                        if opt & 1 != 0 {
                            let len = rd.read_u16().await?;
                            rd.read_exact(&mut vec![0; len as usize]).await?;
                        }
                        if status != 4 {
                            initial.remove(&id);
                            flows.retain(|k, v| {
                                if k.0 == id {
                                    v.handle.abort();
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                        continue;
                    }
                    ensure!(matches!(status, 1 | 2), "invalid mux frame");
                    let (net, dest) = if n > 4 {
                        let net = header[4];
                        ensure!(matches!(net, 1 | 2), "invalid mux network");
                        let mut buf = &header[5..n];
                        let dest = target(&mut buf, true).await?;
                        ensure!(
                            buf.is_empty() || (net == 2 && buf.len() == 8),
                            "invalid mux extension"
                        );
                        (net, dest)
                    } else {
                        initial.get(&id).context("unknown mux stream")?.clone()
                    };
                    if status == 1 {
                        ensure!(
                            initial.len() < MAX_FLOWS && !initial.contains_key(&id),
                            "invalid mux session"
                        );
                        initial.insert(id, (net, dest.clone()));
                    } else {
                        let old = initial.get(&id).context("unknown mux stream")?;
                        ensure!(
                            old.0 == net && (net == 2 || old.1 == dest),
                            "mux destination changed"
                        );
                    }
                    if opt & 1 == 0 {
                        has_data = false
                    }
                    (id, net, dest)
                }
            };
            let key = (id, dest);
            while jobs.try_join_next().is_some() {}
            flows.retain(|_, f| !f.sender.is_closed());
            if !flows.contains_key(&key) {
                ensure!(
                    flows.len() < MAX_FLOWS && jobs.len() < MAX_FLOWS * 2,
                    "mux flow limit"
                );
                let (sender, queue) = mpsc::channel(4);
                let (ep, user, session, out, k) = (
                    ep.clone(),
                    user.clone(),
                    session.clone(),
                    send.clone(),
                    key.clone(),
                );
                let handle = jobs.spawn(async move {
                    let stats = ep.stats.clone();
                    let result = if network == 2 {
                        udp_worker(k.clone(), queue, out.clone(), ep, user, session).await
                    } else {
                        tcp_worker(k.clone(), queue, out.clone(), ep, user, session).await
                    };
                    stats.result(&result);
                    if network == 1 || result.is_err() {
                        let _ = out
                            .send(Answer {
                                key: k,
                                peer: None,
                                data: vec![],
                                end: true,
                                failed: result.is_err(),
                            })
                            .await;
                    }
                });
                flows.insert(key.clone(), Flow { sender, handle });
            }
            if has_data {
                let n = rd.read_u16().await? as usize;
                let mut buf = vec![0; n];
                rd.read_exact(&mut buf).await?;
                timeout(IDLE, flows[&key].sender.send(buf)).await??;
            }
        }
    };
    let download = async {
        while let Some(msg) = recv.recv().await {
            if msg.end && !matches!(format, Format::Mux) {
                bail!("UDP route unavailable")
            }
            wr.write_all(&response(&format, &msg)).await?;
            wr.flush().await?;
            if msg.peer.is_some() {
                session.record(1, msg.data.len())
            }
        }
        Ok(())
    };
    tokio::select! {r=upload=>r,r=download=>r}
}
