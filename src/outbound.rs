use crate::policy::{Action, Protocol, Settings};
use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
};

fn bind(_socket: &impl std_socket::Socket, interface: Option<&str>) -> Result<()> {
    if let Some(name) = interface {
        ensure!(!name.is_empty(), "empty interface");
        #[cfg(target_os = "linux")]
        socket2::SockRef::from(_socket).bind_device(Some(name.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        bail!("interface binding requires Linux");
    }
    Ok(())
}
mod std_socket {
    #[cfg(unix)]
    pub use std::os::fd::AsFd as Socket;
    #[cfg(windows)]
    pub use std::os::windows::io::AsSocket as Socket;
}

// User requests are untrusted, including DNS answers. A configured SOCKS server
// and a relay's upstream are administrator-selected infrastructure, not targets.
pub(crate) fn permitted(ip: IpAddr, exceptions: &[ipnet::IpNet]) -> bool {
    let ip = ip.to_canonical();
    let private = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            if a == 0 || a >= 224 || v.is_link_local() || v.octets() == [100, 100, 100, 200] {
                return false;
            }
            v.is_private()
                || v.is_loopback()
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..=19).contains(&b))
                || (a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(v) => {
            if v.is_unspecified() || v.is_multicast() || v.is_unicast_link_local() {
                return false;
            }
            let s = v.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return permitted(
                    IpAddr::V4(std::net::Ipv4Addr::from((v.to_bits() & 0xffff_ffff) as u32)),
                    exceptions,
                );
            }
            v.is_loopback() || v.is_unique_local() || s[0] == 0 || (s[0] & 0xffc0) == 0xfec0
        }
    };
    !private || exceptions.iter().any(|n| n.contains(&ip))
}

async fn dial(
    dns: &crate::network::Policy,
    host: &str,
    port: u16,
    iface: Option<&str>,
    filter: Option<&[ipnet::IpNet]>,
) -> Result<TcpStream> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let addresses = dns
        .lookup(host, port)
        .await
        .context(crate::logging::Event::Dns)?;
    let mut addresses = addresses
        .into_iter()
        .filter(|a| filter.is_none_or(|allow| permitted(a.ip(), allow)))
        .take(32)
        .peekable();
    let mut attempts = FuturesUnordered::new();
    let mut next = tokio::time::Instant::now();
    let mut last = None;
    while !attempts.is_empty() || addresses.peek().is_some() {
        if attempts.is_empty()
            || (addresses.peek().is_some() && tokio::time::Instant::now() >= next)
        {
            let addr = addresses.next().unwrap();
            attempts.push(async move {
                let s = if addr.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                bind(&s, iface)?;
                let stream = s.connect(addr).await?;
                stream.set_nodelay(true)?;
                Ok::<_, anyhow::Error>(stream)
            });
            next = tokio::time::Instant::now() + Duration::from_millis(250);
        }
        tokio::select! {
            Some(result)=attempts.next()=>match result{
                Ok(socket)=>return Ok(socket),
                Err(err)=>{last=Some(err);next=tokio::time::Instant::now();}
            },
            _=tokio::time::sleep_until(next),if addresses.peek().is_some()=>{}
        }
    }
    match last {
        Some(err) => Err(err.context(crate::logging::Event::Connect)),
        None => bail!("private destination"),
    }
}

pub async fn tcp(
    action: &Action,
    host: &str,
    port: u16,
    allow: &[ipnet::IpNet],
) -> Result<TcpStream> {
    connect(
        &crate::network::Policy::default(),
        action,
        host,
        port,
        allow,
    )
    .await
}

pub(crate) async fn connect(
    dns: &crate::network::Policy,
    action: &Action,
    host: &str,
    port: u16,
    allow: &[ipnet::IpNet],
) -> Result<TcpStream> {
    ensure!(port != 0, "invalid destination port");
    tokio::time::timeout(Duration::from_secs(12), async {
        match action {
            Action::Allow => dial(dns, host, port, None, Some(allow)).await,
            Action::Reject => bail!("access denied"),
            Action::Route {
                protocol: Protocol::Direct,
                settings: s,
            } => dial(dns, host, port, s.bind_interface.as_deref(), Some(allow)).await,
            Action::Route {
                protocol: Protocol::Socks,
                settings: s,
            } => {
                let name = host.trim_end_matches('.').to_ascii_lowercase();
                ensure!(
                    name != "localhost"
                        && !name.ends_with(".localhost")
                        && !name.contains(['[', ']', '%'])
                        && !name.parse::<IpAddr>().is_ok_and(|ip| !permitted(ip, allow)),
                    "private destination"
                );
                socks(s, host, port).await
            }
        }
    })
    .await
    .context(crate::logging::Event::ConnectTimeout)?
}

async fn socks(s: &Settings, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = dial(
        &crate::network::Policy::default(),
        &s.server,
        s.server_port,
        s.bind_interface.as_deref(),
        None,
    )
    .await?;
    let method = if s.username.is_empty() { 0 } else { 2 };
    stream.write_all(&[5, 1, method]).await?;
    let mut hello = [0; 2];
    stream.read_exact(&mut hello).await?;
    ensure!(hello == [5, method], "invalid SOCKS5 method");
    if method == 2 {
        let mut credentials = vec![1, s.username.len() as u8];
        credentials.extend(s.username.as_bytes());
        credentials.push(s.password.len() as u8);
        credentials.extend(s.password.as_bytes());
        stream.write_all(&credentials).await?;
        stream.read_exact(&mut hello).await?;
        ensure!(hello == [1, 0], "SOCKS5 authentication failed");
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets())
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets())
        }
        Err(_) => {
            ensure!((1..=255).contains(&host.len()), "invalid name");
            request.extend([3, host.len() as u8]);
            request.extend(host.as_bytes())
        }
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    ensure!(reply[..3] == [5, 0, 0], "SOCKS5 connect failed");
    let size = match reply[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => bail!("invalid SOCKS5 reply"),
    };
    stream.read_exact(&mut [0; 257][..size + 2]).await?;
    Ok(stream)
}

pub async fn udp(action: &Action, addr: SocketAddr, allow: &[ipnet::IpNet]) -> Result<UdpSocket> {
    ensure!(
        addr.port() != 0 && permitted(addr.ip(), allow),
        "invalid or private UDP destination"
    );
    let iface = match action {
        Action::Allow => None,
        Action::Reject => bail!("access denied"),
        Action::Route {
            protocol: Protocol::Direct,
            settings: s,
        } => s.bind_interface.as_deref(),
        Action::Route {
            protocol: Protocol::Socks,
            ..
        } => bail!("SOCKS5 UDP unavailable"),
    };
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    bind(&socket, iface)?;
    socket.connect(addr).await?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_loopback() {
        let route = Action::Route {
            protocol: Protocol::Direct,
            settings: Settings {
                bind_interface: Some("lo".into()),
                ..Default::default()
            },
        };
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tcp(
            &route,
            "127.0.0.1",
            server.local_addr().unwrap().port(),
            &local(),
        )
        .await
        .unwrap();
        assert_eq!(
            socket2::SockRef::from(&stream).device().unwrap().unwrap(),
            b"lo"
        );
        let recv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send = udp(&route, recv.local_addr().unwrap(), &local())
            .await
            .unwrap();
        assert_eq!(
            socket2::SockRef::from(&send).device().unwrap().unwrap(),
            b"lo"
        );
        send.send(b"udp").await.unwrap();
        let mut buf = [0; 3];
        recv.recv(&mut buf).await.unwrap();
        assert_eq!(&buf, b"udp");
    }
    fn local() -> [ipnet::IpNet; 1] {
        ["127.0.0.1/32".parse().unwrap()]
    }
    #[tokio::test]
    async fn guard_applies_to_dns_literals_and_datagrams() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "100.64.2.1",
            "10.0.0.1",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "224.0.0.1",
            "::",
        ] {
            assert!(!permitted(ip.parse().unwrap(), &[]), "{ip}");
        }
        assert!(permitted("8.8.8.8".parse().unwrap(), &[]));
        assert!(permitted("2606:4700:4700::1111".parse().unwrap(), &[]));
        assert!(!permitted(
            "169.254.169.254".parse().unwrap(),
            &["169.254.0.0/16".parse().unwrap()]
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for host in ["localhost", "127.0.0.1", "::ffff:127.0.0.1"] {
            assert!(tcp(&Action::Allow, host, addr.port(), &[]).await.is_err());
        }
        assert!(udp(&Action::Allow, addr, &[]).await.is_err());
    }

    #[tokio::test]
    async fn no_interface_fallback() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let route = Action::Route {
            protocol: Protocol::Direct,
            settings: Settings {
                bind_interface: Some("mi-missing0".into()),
                ..Default::default()
            },
        };
        assert!(
            tcp(&route, "127.0.0.1", addr.port(), &local())
                .await
                .is_err()
        );
        assert!(udp(&route, addr, &local()).await.is_err());
        assert!(
            tcp(&Action::Allow, "127.0.0.1", addr.port(), &local())
                .await
                .is_ok()
        );
    }
    #[tokio::test]
    async fn socks_sends_domain_to_selected_exit() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut msg = [0; 19];
            c.read_exact(&mut msg[..3]).await.unwrap();
            assert_eq!(msg[..3], [5, 1, 0]);
            c.write_all(&[5, 0]).await.unwrap();
            c.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"\x05\x01\x00\x03\x0ctest.invalid\x01\xbb");
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let route = Action::Route {
            protocol: Protocol::Socks,
            settings: Settings {
                server: "127.0.0.1".into(),
                server_port: addr.port(),
                ..Default::default()
            },
        };
        tcp(&route, "test.invalid", 443, &[]).await.unwrap();
        server.await.unwrap()
    }
}
