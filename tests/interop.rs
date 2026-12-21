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
    let snapshot:Snapshot=serde_json::from_value(json!({"machine_id":1,"nodes":[{"id":1,"user_set":1,"config":{"protocol":"vmess","network":"tcp","server_port":addr.port()}},{"id":2,"user_set":1,"config":{"protocol":"vless","network":"tcp","tls":2,"flow":"xtls-rprx-vision","server_port":vless.port(),"tls_settings":{"server_name":"localhost","private_key":URL_SAFE_NO_PAD.encode(secret.as_bytes()),"public_key":public,"short_id":"01020304"}}}],"users":{"1":[{"id":1,"uuid":key,"blocked_services":0,"device_limit":0,"speed_limit":0}]}})).unwrap();
    let mut rt = Runtime::new(ip, vec![]).unwrap();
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
        std::process::Command::new("go")
            .args([
                "run",
                "-mod=readonly",
                "-tags",
                "interop,with_utls",
                "./tests/interop",
                key,
                &addr.to_string(),
                &dest.to_string(),
                &vless.to_string(),
                &public,
            ])
            .status()
    })
    .await
    .unwrap()
    .unwrap();
    echo.abort();
    assert!(status.success());
}
