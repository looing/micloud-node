use crate::{
    accounting::{Ledger, Session},
    outbound,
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
    net::{TcpStream, lookup_host},
    sync::{RwLock, watch},
    task::JoinSet,
    time::timeout,
};

const HANDSHAKE: Duration = Duration::from_secs(12);

pub async fn serve(
    mut socket: TcpStream,
    mut changes: watch::Receiver<Arc<Endpoint>>,
    ledger: Ledger,
) -> Result<()> {
    let ep = changes.borrow_and_update().clone();
    let direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (mut stream, user, ip, vmess, mieru) = timeout(HANDSHAKE, async {
        let mut ip = socket.peer_addr()?.ip().to_canonical();
        if ep.expect_proxy || proxy_protocol::trusted(ip, &ep.trust) {
            ip = proxy_protocol::source(&mut socket, ip, &ep.trust).await?;
        }
        let mut io: BoxTransport = if let Some(reality) = &ep.reality {
            reality.accept(socket, direct.clone()).await?
        } else if !ep.config.flow.is_empty() {
            crate::reality::vision_tls(
                socket,
                ep.tls.as_ref().context("missing TLS")?,
                direct.clone(),
            )
            .await?
        } else if let Some(tls) = &ep.tls {
            Box::new(tls.accept(socket).await?)
        } else {
            Box::new(socket)
        };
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
            let (host, port) = target(&mut stream, vless).await?;
            if !vless {
                ensure!(stream.read_u16().await? == 0x0d0a, "missing delimiter")
            }
            Ok::<_, anyhow::Error>((cmd, host, port))
        })
        .await??;
        let network = match (vless, cmd) {
            (_, 1) => Network::Tcp,
            (true, 2) | (false, 3) => Network::Udp,
            _ => bail!("unsupported command"),
        };
        if network == Network::Udp {
            ensure!(ep.config.flow.is_empty(), "Vision requires TCP");
        }
        if network == Network::Udp {
            if vless {
                ensure!(
                    !matches!(
                        policy::decide(&ep.config.group_routes, &user, &host, network),
                        Action::Reject
                    ),
                    "denied"
                );
                stream.write_all(&[0, 0]).await?;
            }
            return datagrams(stream, &ep, &user, &session, vless, host, port).await;
        }
        let action = policy::decide(&ep.config.group_routes, &user, &host, network);
        let remote = outbound::tcp(action, &host, port, &ep.config.private_targets).await?;
        if vless {
            stream.write_all(&[0, 0]).await?
        }
        if !ep.config.flow.is_empty() {
            return crate::reality::vision(stream, remote, &session, &user.uuid, direct).await;
        }
        relay(stream, remote, &session).await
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
    ensure!(port > 0, "invalid port");
    Ok((host, port))
}

pub(crate) async fn transfer(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    session: &Session,
    direction: usize,
) -> Result<()> {
    if direction == 0 {
        return crate::inspect::Upload::new(session).copy(from, to).await;
    }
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

async fn relay(
    io: impl AsyncRead + AsyncWrite + Unpin,
    remote: TcpStream,
    session: &Session,
) -> Result<()> {
    let (rx, tx) = tokio::io::split(io);
    let (rd, wr) = remote.into_split();
    tokio::try_join!(transfer(rx, wr, session, 0), transfer(rd, tx, session, 1))?;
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
    let pad = anytls::PaddingFactory::new(if ep.config.padding_scheme.is_empty() {
        anytls::DEFAULT_SCHEME
    } else {
        ep.padding.as_bytes()
    })
    .context("invalid padding")?;
    let mux = SessionGuard(anytls::Session::new_server(
        ep.id as usize,
        io,
        Arc::new(RwLock::new(pad)),
        256,
        anytls::DEFAULT_MAX_SESSION_AGE,
    ));
    mux.0.run().await?;
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            result=mux.0.accept_stream()=>{
                let mut stream=anytls::StreamIo::new(result?);
                let (ep,user,session)=(ep.clone(),user.clone(),session.clone());
                jobs.spawn(async move {
                    let (host,port)=timeout(HANDSHAKE,target(&mut stream,false)).await??;
                    let action=policy::decide(&ep.config.group_routes,&user,&host,Network::Tcp);
                    match outbound::tcp(action,&host,port, &ep.config.private_targets).await {
                        Ok(remote)=>{stream.handshake_success().await?;relay(stream,remote,&session).await}
                        Err(err)=>{stream.handshake_failure("unavailable").await?;Err(err)}
                    }
                });
            }
            _=jobs.join_next(),if !jobs.is_empty()=>{}
        }
    }
}

// A VLESS association has one destination. Trojan carries a fresh target on each frame.
async fn datagrams(
    mut io: BoxTransport,
    ep: &crate::runtime::Active,
    user: &User,
    session: &Session,
    vless: bool,
    host: String,
    port: u16,
) -> Result<()> {
    let mut socket = None;
    let mut destination = None;
    let mut buf = vec![0; UDP_HEADROOM + 65535];
    loop {
        let (name, port, len) = timeout(Duration::from_secs(90), async {
            let (name, p) = if vless {
                (host.clone(), port)
            } else {
                target(&mut io, false).await?
            };
            let len = io.read_u16().await? as usize;
            if !vless {
                ensure!(io.read_u16().await? == 0x0d0a, "invalid UDP frame")
            }
            io.read_exact(&mut buf[..len]).await?;
            Ok::<_, anyhow::Error>((name, p, len))
        })
        .await??;
        let action = policy::decide(&ep.config.group_routes, user, &name, Network::Udp);
        ensure!(!matches!(action, Action::Reject), "denied");
        if destination.as_ref() != Some(&(name.clone(), port)) {
            let addr = lookup_host((name.as_str(), port))
                .await?
                .next()
                .context("no address")?;
            socket = Some(outbound::udp(action, addr, &ep.config.private_targets).await?);
            destination = Some((name, port));
        }
        let socket = socket.as_ref().unwrap();
        session.pace(0, len).await;
        let n = socket.send(&buf[..len]).await?;
        session.record(0, n);
        let n = timeout(
            Duration::from_secs(15),
            socket.recv(&mut buf[UDP_HEADROOM..]),
        )
        .await??;
        session.pace(1, n).await;
        let peer = if vless {
            None
        } else {
            Some(socket.peer_addr()?)
        };
        io.write_all(datagram_reply(&mut buf, n, peer)).await?;
        io.flush().await?;
        session.record(1, n);
    }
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
