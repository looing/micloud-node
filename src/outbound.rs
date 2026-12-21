use crate::policy::{Action, Protocol, Settings};
use anyhow::{Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket, lookup_host},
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

async fn dial(host: &str, port: u16, iface: Option<&str>) -> Result<TcpStream> {
    let mut last = None;
    for addr in lookup_host((host, port)).await? {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        bind(&socket, iface)?;
        match socket.connect(addr).await {
            Ok(s) => return Ok(s),
            Err(err) => last = Some(err),
        }
    }
    bail!("connection failed: {:?}", last)
}

pub async fn tcp(action: &Action, host: &str, port: u16) -> Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(12), async {
        match action {
            Action::Allow => dial(host, port, None).await,
            Action::Reject => bail!("access denied"),
            Action::Route {
                protocol: Protocol::Direct,
                settings: s,
            } => dial(host, port, s.bind_interface.as_deref()).await,
            Action::Route {
                protocol: Protocol::Socks,
                settings: s,
            } => socks(s, host, port).await,
        }
    })
    .await?
}

async fn socks(s: &Settings, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = dial(&s.server, s.server_port, s.bind_interface.as_deref()).await?;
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

pub async fn udp(action: &Action, addr: SocketAddr) -> Result<UdpSocket> {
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
        let stream = tcp(&route, "127.0.0.1", server.local_addr().unwrap().port())
            .await
            .unwrap();
        assert_eq!(
            socket2::SockRef::from(&stream).device().unwrap().unwrap(),
            b"lo"
        );
        let recv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send = udp(&route, recv.local_addr().unwrap()).await.unwrap();
        assert_eq!(
            socket2::SockRef::from(&send).device().unwrap().unwrap(),
            b"lo"
        );
        send.send(b"udp").await.unwrap();
        let mut buf = [0; 3];
        recv.recv(&mut buf).await.unwrap();
        assert_eq!(&buf, b"udp");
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
        assert!(tcp(&route, "127.0.0.1", addr.port()).await.is_err());
        assert!(udp(&route, addr).await.is_err());
        assert!(tcp(&Action::Allow, "127.0.0.1", addr.port()).await.is_ok());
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
        tcp(&route, "test.invalid", 443).await.unwrap();
        server.await.unwrap()
    }
}
