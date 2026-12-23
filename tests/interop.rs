#![cfg(feature = "interop")]
use micloud_node::{machine::Snapshot, runtime::Runtime};
use serde_json::json;
use tokio::net::TcpListener;

#[tokio::test]
async fn go_clients_to_native_listeners() {
    let key = "9f6efbf3-0eee-43fc-8dbc-ea66d1713be1";
    let ip = "127.0.0.1".parse::<std::net::IpAddr>().unwrap();
    let addr = TcpListener::bind((ip, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let secret = x25519_dalek::StaticSecret::from([42; 32]);
    let public = URL_SAFE_NO_PAD.encode(x25519_dalek::PublicKey::from(&secret).as_bytes());
    let vless = TcpListener::bind((ip, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mieru = TcpListener::bind((ip, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let udp = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let udp_echo = tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    // The configured REALITY handshake destination must be a real TLS 1.3
    // endpoint even for a fully offline test.
    let site = TcpListener::bind((ip, 0)).await.unwrap();
    let site_addr = site.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[allow(deprecated)]
    let cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key_der.into())
    .unwrap();
    let target = tokio::spawn(async move {
        let accept = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
        while let Ok((s, _)) = site.accept().await {
            let tls = accept.clone();
            tokio::spawn(async move {
                let _ = tls.accept(s).await;
            });
        }
    });
    let snapshot:Snapshot=serde_json::from_value(json!({"machine_id":1,"nodes":[{"id":3,"user_set":1,"config":{"protocol":"mieru","transport":"TCP","server_port":mieru.port()}},{"id":1,"user_set":1,"config":{"protocol":"vmess","network":"tcp","server_port":addr.port()}},{"id":2,"user_set":1,"config":{"protocol":"vless","network":"tcp","tls":2,"flow":"xtls-rprx-vision","server_port":vless.port(),"tls_settings":{"server_name":"localhost","private_key":URL_SAFE_NO_PAD.encode(secret.as_bytes()),"public_key":public,"dest":site_addr.to_string(),"short_id":["010203","01020304"]}}}],"users":{"1":[{"id":1,"uuid":key,"blocked_services":0,"device_limit":0,"speed_limit":0}]}})).unwrap();
    let mut rt = Runtime::new(ip, vec![]).unwrap();
    rt.private_targets.push("127.0.0.1/32".parse().unwrap());
    rt.apply(snapshot).await.unwrap();
    let server = TcpListener::bind((ip, 0)).await.unwrap();
    let dest = server.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        loop {
            let (socket, _) = server.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut rd, mut wr) = socket.into_split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    let status = tokio::task::spawn_blocking(move || {
        let mut peer = if let Some(binary) = std::env::var_os("MICLOUD_TEST_INTEROP_CLIENT") {
            std::process::Command::new(binary)
        } else {
            let mut go = std::process::Command::new("go");
            go.args([
                "run",
                "-mod=readonly",
                "-tags",
                "interop,with_utls",
                "./tests/interop",
            ]);
            go
        };
        peer.args([
            key,
            &addr.to_string(),
            &dest.to_string(),
            &vless.to_string(),
            &public,
            &mieru.to_string(),
            &udp_addr.to_string(),
        ])
        .status()
    })
    .await
    .unwrap()
    .unwrap();
    target.abort();
    echo.abort();
    udp_echo.abort();
    assert!(status.success());
}
