use anyhow::{Result, ensure};
use bytes::Bytes;
use micloud_node::{machine::Snapshot, runtime::Runtime};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

async fn exchange(forward: bool, permitted: bool, masked: bool) -> Result<()> {
    let key = "a9179d3f-c863-4068-97e3-60efc6c02e7c";
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let ip = "127.0.0.1".parse::<std::net::IpAddr>()?;
    let port = UdpSocket::bind((ip, 0)).await?.local_addr()?.port();
    let alias = UdpSocket::bind((ip, 0)).await?.local_addr()?.port();
    let listeners = if forward {
        json!([{"port":alias,"group_ids":[9]}])
    } else {
        json!([])
    };
    let mut cfg = json!({"protocol":"hysteria","server_port":port,"version":2,"cert_config":{"cert_mode":"content","cert_content":cert.cert.pem(),"key_content":cert.key_pair.serialize_pem()}});
    if masked {
        cfg["obfs"] = json!("salamander");
        cfg["obfs-password"] = json!("test-salt");
    }
    let snapshot = |relay_only: bool| -> Result<Snapshot> {
        let mut config = cfg.clone();
        config["networkSettings"] = json!({"acceptProxyProtocol": relay_only && !forward});
        Ok(serde_json::from_value(json!({
            "machine_id":1,
            "nodes":[{"id":7,"user_set":7,"config":config,"relay_listeners":listeners}],
            "users":{"7":[{"id":19,"uuid":key,"group_ids":[if permitted {9} else {4}],"speed_limit":0,"device_limit":1,"blocked_services":3}]}
        }))?)
    };
    let trusted = if forward {
        "127.0.0.1/32"
    } else {
        "192.0.2.5/32"
    };
    let mut rt = Runtime::new(ip, vec![trusted.parse()?])?;
    rt.private_targets.push("127.0.0.1/32".parse().unwrap());
    rt.apply(snapshot(true)?).await?;
    let mut entry = Runtime::new(ip, vec![])?;
    let connect = if forward {
        let ingress = UdpSocket::bind((ip, 0)).await?.local_addr()?.port();
        entry.apply(serde_json::from_value(json!({"machine_id":2,"nodes":[],"users":{},"forwards":[{"id":8,"listen":ingress,"host":"127.0.0.1","port":alias,"udp":true}]}))?).await?;
        ingress
    } else {
        port
    };
    let proxy = UdpSocket::bind((ip, 0)).await?;
    let proxy_port = proxy.local_addr()?.port();
    let connect = if masked {
        use blake2::Digest;
        tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            let mut client = None;
            let mut salt = 0u64;
            while let Ok((n, addr)) = proxy.recv_from(&mut buf).await {
                let down = addr.port() == connect;
                let mut frame = if down {
                    buf[..n].to_vec()
                } else {
                    client = Some(addr);
                    salt += 1;
                    [salt.to_be_bytes().as_slice(), &buf[..n]].concat()
                };
                if frame.len() <= 8 {
                    continue;
                }
                let digest = blake2::Blake2b::<blake2::digest::consts::U32>::digest(
                    [b"test-salt".as_slice(), &frame[..8]].concat(),
                );
                for (v, k) in frame[8..].iter_mut().zip(digest.iter().cycle()) {
                    *v ^= k;
                }
                if down {
                    proxy.send_to(&frame[8..], client.unwrap()).await.unwrap();
                } else {
                    proxy.send_to(&frame, (ip, connect)).await.unwrap();
                }
            }
        });
        proxy_port
    } else {
        connect
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    #[allow(deprecated)]
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client((ip, 0).into())?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    )));
    if !forward {
        // A direct connection is allowed only after the policy changes.
        let handshake = client.connect((ip, connect).into(), "localhost")?;
        assert!(
            timeout(Duration::from_millis(500), handshake)
                .await
                .is_err()
        );
        rt.apply(snapshot(false)?).await?;
    }
    let conn = client.connect((ip, connect).into(), "localhost")?.await?;
    let (mut driver, mut requests) =
        h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
    let job = tokio::spawn(async move { driver.wait_idle().await });
    let mut auth = requests
        .send_request(
            http::Request::post("https://hysteria/auth")
                .header("Hysteria-Auth", key)
                .header("Hysteria-CC-RX", "0")
                .body(())?,
        )
        .await?;
    auth.finish().await?;
    let response = auth.recv_response().await?;
    if !permitted {
        assert_eq!(response.status().as_u16(), 404);
        conn.close(0u32.into(), b"denied");
        job.abort();
        return Ok(());
    }
    assert_eq!(response.status().as_u16(), 233);
    assert_eq!(response.headers()["hysteria-udp"], "true");
    let echo = TcpListener::bind((ip, 0)).await?;
    let addr = echo.local_addr()?.to_string();
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[0x44, 1, addr.len() as u8]).await?;
    send.write_all(addr.as_bytes()).await?;
    send.write_all(b"\x00ping").await?;
    let (mut tcp, _) = echo.accept().await?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut data = [0; 7];
    tcp.read_exact(&mut data[..4]).await?;
    assert_eq!(&data[..4], b"ping");
    tcp.write_all(b"pong").await?;
    recv.read_exact(&mut data).await?;
    assert_eq!(&data, b"\x00\x00\x00pong");

    let sock = UdpSocket::bind((ip, 0)).await?;
    let addr = sock.local_addr()?.to_string();
    for part in [1, 0] {
        let mut packet = vec![0, 0, 0, 5, 0, 1, part, 2, addr.len() as u8];
        packet.extend(addr.as_bytes());
        packet.extend(if part == 0 { b"pi" } else { b"ng" });
        conn.send_datagram(Bytes::from(packet))?;
    }
    let (len, peer) = sock.recv_from(&mut data).await?;
    assert_eq!(&data[..len], b"ping");
    sock.send_to(b"pong", peer).await?;
    let reply = conn.read_datagram().await?;
    ensure!(
        reply[0..4] == [0, 0, 0, 5] && reply.ends_with(b"pong"),
        "invalid relay"
    );
    let (mut block, mut result) = conn.open_bi().await?;
    let host = b"chatgpt.com:443";
    block.write_all(&[0x44, 1, host.len() as u8]).await?;
    block.write_all(host).await?;
    block.write_all(&[0]).await?;
    result.read_exact(&mut data[..3]).await?;
    assert_eq!(data[0], 1);
    conn.close(0u32.into(), b"test complete");
    job.abort();
    Ok(())
}
#[tokio::test]
async fn direct_and_forwarded_quic() -> Result<()> {
    for (via, allowed) in [(false, true), (true, true), (true, false)] {
        timeout(Duration::from_secs(12), exchange(via, allowed, false)).await??;
    }
    Ok(())
}

#[tokio::test]
async fn salamander_direct_and_proxy_v2() -> Result<()> {
    for via in [false, true] {
        timeout(Duration::from_secs(12), exchange(via, true, true)).await??;
    }
    Ok(())
}
