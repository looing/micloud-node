use micloud_node::{machine::Snapshot, proxy_protocol, runtime::Runtime};
use serde_json::json;
use sha2::{Digest, Sha224};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};

const KEY: &str = "fa996406-1bb2-438b-85e3-2cd5c30e2393";

fn snap(config: serde_json::Value, allow: bool) -> Snapshot {
    let mut accounts = Vec::new();
    if allow {
        accounts.push(
            json!({"id":11,"uuid":KEY,"speed_limit":0,"device_limit":1,"blocked_services":3}),
        );
    }
    serde_json::from_value(json!({"machine_id":9,"nodes":[{"id":10,"user_set":10,"config":config}],"users":{"10":accounts}})).unwrap()
}

async fn unused() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn vless(port: u16, cmd: u8) -> Vec<u8> {
    let mut data = vec![0];
    data.extend(uuid::Uuid::parse_str(KEY).unwrap().as_bytes());
    data.extend([0, cmd]);
    data.extend(port.to_be_bytes());
    data.extend([1, 127, 0, 0, 1]);
    data
}

#[tokio::test]
async fn vless_proxy_revoke_and_failed_reload() {
    timeout(Duration::from_secs(5),async{
        let port=unused().await;
        let cfg=json!({"protocol":"vless","network":"tcp","server_port":port,"networkSettings":{"acceptProxyProtocol":true}});
        let mut rt=Runtime::new("127.0.0.1".parse().unwrap(),vec!["127.0.0.1/32".parse().unwrap()]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
        rt.apply(snap(cfg.clone(),true)).await.unwrap();
        let echo=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
        let mut request=proxy_protocol::encode("192.0.2.55:1000".parse().unwrap(),client.peer_addr().unwrap(),false);
        request.extend(vless(echo.local_addr().unwrap().port(),1));
        request.extend(b"test");client.write_all(&request).await.unwrap();
        let (mut remote,_)=echo.accept().await.unwrap();
        let mut buf=[0;4];remote.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf,b"test");
        assert!(rt.apply(snap(json!({"protocol":"vless","server_port":echo.local_addr().unwrap().port()}),true)).await.is_err());
        remote.write_all(b"ok").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();assert_eq!(&buf,b"\0\0ok");
        rt.apply(snap(cfg,false)).await.unwrap();
        assert_eq!(client.read(&mut buf).await.unwrap_or(0),0);
    }).await.unwrap();
}

#[tokio::test]
async fn ip_target_cannot_hide_a_blocked_http_host() {
    timeout(Duration::from_secs(6), async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = unused().await;
        let mut rt = Runtime::new("127.0.0.1".parse().unwrap(), vec![]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
        let mut snapshot = snap(json!({"protocol":"vless","server_port":port}), true);
        let body = b"GET / HTTP/1.1\r\nHost: api.chatgpt.com:443\r\n\r\n";
        for restricted in [true, false] {
            snapshot.users.get_mut(&10).unwrap()[0].blocked_services =
                if restricted { 1 } else { 0 };
            rt.apply(snapshot).await.unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client
                .write_all(&vless(echo.local_addr().unwrap().port(), 1))
                .await
                .unwrap();
            let (mut peer, _) = echo.accept().await.unwrap();
            client.read_exact(&mut [0; 2]).await.unwrap();
            client.write_all(&body[..22]).await.unwrap();
            client.write_all(&body[22..]).await.unwrap();
            let mut buf = vec![0; body.len()];
            if restricted {
                assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
            } else {
                peer.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, body);
            }
            snapshot = snap(json!({"protocol":"vless","server_port":port}), true);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_datagram_and_blocked_domain() {
    timeout(Duration::from_secs(5), async {
        let port = unused().await;
        let forbidden_exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = json!({"protocol":"vless","network":"tcp","server_port":port,"group_routes":[{
            "allUsers": true, "groupIds": [], "match":{"domain_suffix":["chatgpt.com"]},
            "action":"route","protocol":"socks","settings":{"server":"127.0.0.1","server_port":forbidden_exit.local_addr().unwrap().port()}
        }]});
        let mut rt = Runtime::new("127.0.0.1".parse().unwrap(), vec![]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
        rt.apply(snap(cfg, true)).await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut msg = vless(udp.local_addr().unwrap().port(), 2);
        msg.extend(b"\0\x03udp");
        client.write_all(&msg).await.unwrap();
        let mut buf = [0; 7];
        let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
        udp.send_to(&buf[..len], peer).await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"\0\0\0\x03udp");
        let mut denied = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut msg = vless(443, 1);
        msg.truncate(msg.len() - 5);
        let host = b"chatgpt.com";
        msg.extend([2, host.len() as u8]);
        msg.extend(host);
        denied.write_all(&msg).await.unwrap();
        assert_eq!(denied.read(&mut buf).await.unwrap_or(0), 0);
        assert!(timeout(Duration::from_millis(50),forbidden_exit.accept()).await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_and_anytls_over_real_tls() {
    for protocol in ["trojan", "anytls"] {
        timeout(Duration::from_secs(8),async{
            let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let port=unused().await;
            let cfg=json!({"protocol":protocol,"server_port":port,"tls":1,"cert_config":{"cert_mode":"content","cert_content":cert.cert.pem(),"key_content":cert.key_pair.serialize_pem()}});
            let mut rt=Runtime::new("127.0.0.1".parse().unwrap(),vec![]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
            rt.apply(snap(cfg,true)).await.unwrap();
            let echo=TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut roots=rustls::RootCertStore::empty();roots.add(cert.cert.der().clone()).unwrap();
            #[allow(deprecated)]
            let client=rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
            let tls=tokio_rustls::TlsConnector::from(Arc::new(client));
            let mut stream=tls.connect("localhost".try_into().unwrap(),TcpStream::connect(("127.0.0.1",port)).await.unwrap()).await.unwrap();
            let mut address=vec![1,127,0,0,1];address.extend(echo.local_addr().unwrap().port().to_be_bytes());
            let mut io:anytls::BoxTransport=if protocol=="trojan"{
                stream.write_all(format!("{:x}\r\n\x01",Sha224::digest(KEY.as_bytes())).as_bytes()).await.unwrap();
                stream.write_all(&address).await.unwrap();stream.write_all(b"\r\n").await.unwrap();
                Box::new(stream)
            }else{
                let pad=anytls::PaddingFactory::new(anytls::DEFAULT_SCHEME).unwrap();
                anytls::write_auth(&mut stream,KEY,&pad).await.unwrap();
                let mux=anytls::Session::new_client(1,Box::new(stream),Arc::new(tokio::sync::RwLock::new(pad)),16,anytls::DEFAULT_MAX_SESSION_AGE);
                mux.run().await.unwrap();
                let mut sub=anytls::StreamIo::new(mux.open_stream().await.unwrap());
                sub.write_all(&address).await.unwrap();
                Box::new(sub)
            };
            io.write_all(b"ping").await.unwrap();io.flush().await.unwrap();
            let (mut remote,_)=echo.accept().await.unwrap();
            let mut data=[0;4];remote.read_exact(&mut data).await.unwrap();assert_eq!(&data,b"ping");
            remote.write_all(b"pong").await.unwrap();
            io.read_exact(&mut data).await.unwrap();assert_eq!(&data,b"pong");
        }).await.unwrap();
    }
}

#[tokio::test]
async fn relay_uses_landing_account_and_revokes_restricted_sessions() {
    timeout(Duration::from_secs(6), async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = unused().await;
        let alias = unused().await;
        let policy = |port: u16, groups: Vec<i32>, member: i32| {
            let mut s = snap(json!({"protocol":"vless","server_port":base}), true);
            s.users.get_mut(&10).unwrap()[0].group_ids = vec![4, member];
            s.nodes[0]
                .relay_listeners
                .push(micloud_node::machine::RelayListener {
                    port,
                    group_ids: groups,
                });
            s
        };
        let ip = "127.0.0.1".parse().unwrap();
        let mut rt = Runtime::new(ip, vec!["127.0.0.1/32".parse().unwrap()]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
        assert!(rt.apply(policy(base, vec![9], 9)).await.is_err());
        assert!(
            Runtime::new(ip, vec![])
                .unwrap()
                .apply(policy(alias, vec![9], 9))
                .await
                .is_err()
        );
        rt.apply(policy(alias, vec![9], 4)).await.unwrap();
        assert_eq!(rt.ids(), vec![10]);
        let echo_port = echo.local_addr().unwrap().port();
        let connect = |port| async move {
            let mut client = TcpStream::connect((ip, port)).await.unwrap();
            let mut data = proxy_protocol::encode(
                "192.0.2.55:1000".parse().unwrap(),
                client.peer_addr().unwrap(),
                false,
            );
            data.extend(vless(echo_port, 1));
            data.extend(b"test");
            client.write_all(&data).await.unwrap();
            client
        };
        let mut buf = [0; 4];
        let mut denied = connect(alias).await;
        assert_eq!(denied.read(&mut buf).await.unwrap_or(0), 0);
        let mut regular = connect(base).await;
        let (mut remote, _) = echo.accept().await.unwrap();
        remote.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"test");
        rt.apply(policy(alias, vec![9, 4, 4], 4)).await.unwrap();
        let mut allowed = connect(alias).await;
        let (mut second, _) = echo.accept().await.unwrap();
        second.read_exact(&mut buf).await.unwrap();
        allowed.read_exact(&mut buf[..2]).await.unwrap();
        assert_eq!(&buf[..2], b"\0\0");
        rt.apply(policy(alias, vec![], 4)).await.unwrap();
        assert_eq!(allowed.read(&mut buf).await.unwrap_or(0), 0);
        let mut denied = connect(alias).await;
        assert_eq!(denied.read(&mut buf).await.unwrap_or(0), 0);
        remote.write_all(b"ok").await.unwrap();
        regular.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"\0\0ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn switch_protocol_on_bound_port_and_rollback() {
    timeout(Duration::from_secs(8), async {
        let port = unused().await;
        let mut rt = Runtime::new("127.0.0.1".parse().unwrap(), vec![]).unwrap();
        rt.private_targets.push("127.0.0.1/32".parse().unwrap());
        let vless_cfg = json!({"protocol":"vless","server_port":port,"config_revision":1});
        rt.apply(snap(vless_cfg.clone(),true)).await.unwrap();
        let ws = json!({"protocol":"vmess","network":"ws","networkSettings":{"path":"/socket"},"server_port":port,"config_revision":2});
        rt.apply(snap(ws,true)).await.unwrap();
        let active = rt.running();
        assert_eq!(active.len(),1);
        assert_eq!(active[0].revision,2);
        assert_eq!(active[0].protocol,"vmess");
        assert_eq!(active[0].network,"ws");
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied=peer.local_addr().unwrap().port();
        assert!(rt.apply(snap(json!({"protocol":"vless","server_port":occupied,"config_revision":3}),true)).await.is_err());
        assert_eq!(active,rt.running());
        let io=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
        let (_, response)=tokio_tungstenite::client_async("ws://example.org/socket",io).await.unwrap();
        assert_eq!(response.status(),101);
        rt.apply(snap(vless_cfg,true)).await.unwrap();
        let mut client=TcpStream::connect(("127.0.0.1",port)).await.unwrap();
        client.write_all(&vless(occupied,1)).await.unwrap();
        let (mut remote,_)=peer.accept().await.unwrap();
        remote.write_all(b"ok").await.unwrap();
        let mut buf=[0;4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf,b"\0\0ok");
        assert_eq!(rt.running()[0].protocol,"vless");
    }).await.unwrap();
}

fn two(a: u16, b: u16, rev: u32) -> Snapshot {
    serde_json::from_value(json!({"machine_id":1,"nodes":[
        {"id":283,"user_set":1,"config":{"protocol":"vmess","server_port":a,"config_revision":rev}},
        {"id":454,"user_set":1,"config":{"protocol":"vless","server_port":b,"config_revision":rev}}
    ],"users":{"1":[{"id":9,"uuid":KEY,"speed_limit":0,"device_limit":0,"blocked_services":0}]}}))
    .unwrap()
}
#[tokio::test]
async fn isolate_and_swap_live_listeners() -> anyhow::Result<()> {
    let mut rt = Runtime::new("127.0.0.1".parse()?, vec![])?;
    let a = unused().await;
    let b = unused().await;
    let denied = TcpListener::bind("127.0.0.1:0").await?;
    let blocked = denied.local_addr()?.port();
    let run = rt.reconcile(two(a, b, 1), Default::default()).await?;
    assert!(run.is_empty());
    rt.status(100, &run);
    let errors = rt.reconcile(two(a, blocked, 2), Default::default()).await?;
    assert_eq!(errors.get(&454), Some(&"port_busy"));
    assert_eq!(
        rt.status(200, &errors)["applied"],
        json!({"283":200,"454":100})
    );
    let mut broken = two(a, b, 3);
    broken.nodes[1].config.protocol = "unknown".into();
    let errors = rt.reconcile(broken, Default::default()).await?;
    assert_eq!(errors.get(&454), Some(&"apply"));
    assert_eq!(rt.running()[0].revision, 3);
    assert_eq!(rt.running()[1].revision, 1);
    assert!(
        rt.reconcile(two(b, a, 4), Default::default())
            .await?
            .is_empty()
    );
    assert_eq!(
        rt.running().iter().map(|r| r.port).collect::<Vec<_>>(),
        vec![b, a]
    );
    let mut single = two(b, a, 5);
    single.nodes.pop();
    rt.reconcile(single, [(454, "denied")].into()).await?;
    assert_eq!(rt.ids(), vec![283]);
    TcpStream::connect(("127.0.0.1", b)).await?;
    Ok(())
}
