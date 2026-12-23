use super::*;
use hickory_resolver::proto::{
    op::{Message, MessageType},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

fn answer(query: &[u8]) -> Result<Vec<u8>> {
    let mut response = Message::from_vec(query)?;
    let q = response.queries()[0].clone();
    let data = match q.query_type() {
        RecordType::A => RData::A(A::new(127, 0, 0, 1)),
        RecordType::AAAA => RData::AAAA(AAAA("::1".parse()?)),
        _ => anyhow::bail!("unexpected query"),
    };
    response
        .set_message_type(MessageType::Response)
        .set_recursion_available(true);
    response.add_answer(Record::from_rdata(q.name().clone(), 60, data));
    Ok(response.to_vec()?)
}
async fn stream_reply(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<()> {
    let mut request = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut request).await?;
    let reply = answer(&request)?;
    stream.write_u16(reply.len() as u16).await?;
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}

#[tokio::test]
async fn split_dns_and_cache_on_udp_and_tcp() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = json!({"default":"a","strategy":"ipv4_only","cache_size":32,
        "resolvers":{"a":{"protocol":"udp","address":udp.local_addr()?},
            "b":{"protocol":"tcp","address":tcp.local_addr()?}},
        "rules":[{"suffix":["EXAMPLE.ORG."],"domain":["other.test"],"resolver":"b"}]});
    let dns = Policy::parse(cfg.to_string().as_bytes(), false)?;
    let query = async {
        for name in ["notexample.org", "x.Example.org.", "X.example.Org"] {
            assert_eq!(
                dns.lookup(name, 443).await?,
                ["127.0.0.1:443".parse::<SocketAddr>()?]
            );
        }
        assert!(std::ptr::eq(
            dns.select("other.test").unwrap(),
            dns.select("example.org").unwrap()
        ));
        Ok::<_, anyhow::Error>(())
    };
    let serve = async {
        let mut buf = [0; 2048];
        let (n, addr) = udp.recv_from(&mut buf).await?;
        assert_eq!(
            Message::from_vec(&buf[..n])?.queries()[0].name().to_ascii(),
            "notexample.org."
        );
        udp.send_to(&answer(&buf[..n])?, addr).await?;
        let (stream, _) = tcp.accept().await?;
        stream_reply(stream).await
    };
    timeout(Duration::from_secs(4), async {
        tokio::try_join!(serve, query)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn prefer_v6_then_fail_over_to_v4_and_filter_private_answers() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let cfg = json!({"default":"a","strategy":"ipv6_first","resolvers":{"a":{"protocol":"udp","address":udp.local_addr()?}}});
    let dns = Policy::parse(cfg.to_string().as_bytes(), false)?;
    let serve = async {
        let mut buf = [0; 2048];
        for _ in 0..2 {
            let (n, addr) = udp.recv_from(&mut buf).await?;
            udp.send_to(&answer(&buf[..n])?, addr).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let query = async {
        let host = "dual.example";
        let addrs = dns.lookup(host, port).await?;
        assert_eq!(addrs.len(), 2);
        assert!(addrs[0].is_ipv6());
        let action = crate::policy::Action::Allow;
        assert!(
            crate::outbound::connect(&dns, &action, host, port, &[])
                .await
                .is_err()
        );
        let conn = crate::outbound::connect(
            &dns,
            &action,
            host,
            port,
            &["127.0.0.1/32".parse()?, "::1/128".parse()?],
        )
        .await?;
        assert!(conn.peer_addr()?.is_ipv4());
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(serve, query)
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[allow(deprecated)]
async fn dot_and_doh_with_local_ca() -> Result<()> {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    for protocol in ["dot", "doh"] {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let cert = rcgen::generate_simple_self_signed(vec!["dns.example".into()])?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )?;
        let mut cfg = json!({"default":"a","strategy":"ipv4_only","resolvers":{"a":{"protocol":protocol,"address":tcp.local_addr()?,"server_name":"dns.example"}}});
        if protocol == "doh" {
            tls.alpn_protocols = vec![b"h2".to_vec()];
            cfg["resolvers"]["a"]["path"] = json!("/custom-query");
        }
        let dns = Policy::build(cfg.to_string().as_bytes(), false, |opts| {
            opts.tls_config = client.clone()
        })?;
        let serve = tokio::spawn(async move {
            let (tcp, _) = tcp.accept().await?;
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                .accept(tcp)
                .await?;
            // Hickory validates the certificate name for both, but only sends
            // the optional SNI extension for HTTPS.
            if protocol == "dot" {
                return stream_reply(tls).await;
            }
            assert_eq!(tls.get_ref().1.server_name(), Some("dns.example"));
            let service =
                hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async {
                    assert_eq!(req.uri().path(), "/custom-query");
                    let bytes = req.into_body().collect().await?.to_bytes();
                    Ok::<_, anyhow::Error>(
                        http::Response::builder()
                            .header("content-type", "application/dns-message")
                            .body(Full::new(Bytes::from(answer(&bytes)?)))?,
                    )
                });
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                .await?;
            Ok(())
        });
        let result = timeout(Duration::from_secs(5), dns.lookup("node.example", 443)).await?;
        serve.abort();
        assert_eq!(result?, ["127.0.0.1:443".parse::<SocketAddr>()?]);
    }
    Ok(())
}

#[tokio::test]
async fn reject_unsafe_or_ambiguous_settings() {
    assert!(read("http://dns.invalid/policy").await.is_err());
    assert!(
        read("https://username:private@dns.invalid/policy")
            .await
            .is_err()
    );
    assert!(Policy::parse(&vec![b' '; LIMIT + 1], false).is_err());
    for cfg in [
        json!({"snif":true}),
        json!({"strategy":"bad"}),
        json!({"default":"missing"}),
        json!({"default":"a","resolvers":{"a":{"protocol":"dot","address":"127.0.0.1:853"}}}),
        json!({"default":"a","resolvers":{"a":{"protocol":"doh","address":"127.0.0.1:443","server_name":"127.0.0.1"}}}),
    ] {
        assert!(Policy::parse(cfg.to_string().as_bytes(), false).is_err());
    }
    assert!(
        Policy::parse(
            br#"{"default":"a","resolvers":{"a":{"protocol":"udp","address":"127.0.0.1:53"}}}"#,
            true
        )
        .is_err()
    );
}

fn fixture() -> Result<(
    crate::runtime::Active,
    crate::policy::User,
    crate::accounting::Session,
)> {
    let mut config: crate::machine::Config = serde_json::from_value(
        json!({"protocol":"vless","server_port":8443,
        "group_routes":[{"allUsers":true,"groupIds":[],"match":{"domain_suffix":["deny.test"]},"action":"reject"}]}),
    )?;
    for rule in &mut config.group_routes {
        rule.validate()?
    }
    config.private_targets.push("127.0.0.1/32".parse()?);
    let user = crate::policy::User {
        id: 5,
        uuid: uuid::Uuid::new_v4().to_string(),
        blocked_services: 0,
        group_ids: vec![],
        speed_limit: 0.0,
        device_limit: 1,
    };
    let session = crate::accounting::Ledger::default().open(1, &user, "192.0.2.5".parse()?)?;
    let network = Network(watch::channel(Arc::new(Policy::parse(br#"{"sniff":true}"#, false)?)).1);
    Ok((
        crate::runtime::Active {
            stats: crate::logging::node(1, &config.protocol),
            id: 1,
            network,
            config,
            padding: String::new(),
        },
        user,
        session,
    ))
}

#[tokio::test]
async fn route_http_tls_by_name_without_rewriting_or_replaying_twice() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let (ep, user, session) = fixture()?;
    let port = tcp.local_addr()?.port();
    let hello = sni_sniff::testing::hello(&[sni_sniff::testing::sni("sub.deny.test")]);
    for data in [
        b"GET / HTTP/1.1\r\nHost: dEnY.TEST:80\r\n\r\n".to_vec(),
        sni_sniff::testing::records(&hello, 40),
    ] {
        let remote = crate::inspect::Remote::new(&ep, &user, "127.0.0.1", port).await?;
        let (read, mut write) = remote.split(&session);
        let send = async {
            for bytes in data.chunks(3) {
                write.send(bytes).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        assert!(tokio::try_join!(send, read).is_err());
    }
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    let remote = crate::inspect::Remote::new(&ep, &user, "127.0.0.1", port).await?;
    let (read, mut write) = remote.split(&session);
    let data = b"GET / HTTP/1.1\r\nHost: notdeny.test\r\n\r\nbody";
    let upload = async {
        for part in data.chunks(3) {
            write.send(part).await?;
        }
        write.shutdown().await
    };
    let server = async {
        let (mut socket, _) = tcp.accept().await?;
        let mut got = Vec::new();
        socket.read_to_end(&mut got).await?;
        assert_eq!(&got, data);
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(2), async {
        tokio::try_join!(upload, read, server)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn server_first_and_late_rejection() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let (ep, user, session) = fixture()?;
    let remote =
        crate::inspect::Remote::new(&ep, &user, "127.0.0.1", tcp.local_addr()?.port()).await?;
    let (read, mut write) = remote.split(&session);
    let mut read = timeout(Duration::from_secs(2), read).await??;
    let (mut peer, _) = tcp.accept().await?;
    peer.write_all(b"X").await?;
    assert_eq!(read.read_u8().await?, b'X');
    assert!(
        write
            .send(b"GET / HTTP/1.1\r\nHost: deny.test\r\n\r\n")
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn deny_split_quic_before_any_send_and_replay_allowed_once() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let port = udp.local_addr()?.port();
    let (ep, user, session) = fixture()?;
    let mut received = [0; 1500];
    for (name, blocked) in [("a.deny.test", true), ("notdeny.test", false)] {
        let packets = sni_sniff::testing::quic_initials(b"12345678", name, 1500);
        assert_eq!(packets.len(), 2);
        let mut flow = crate::inspect::Datagrams::default();
        assert!(
            flow.send(&ep, &user, &session, "127.0.0.1", port, &packets[0])
                .await?
                .is_none()
        );
        let result = flow
            .send(&ep, &user, &session, "127.0.0.1", port, &packets[1])
            .await;
        if blocked {
            assert!(result.is_err())
        } else {
            assert!(result?.is_some());
            for data in packets {
                let n = timeout(Duration::from_secs(1), udp.recv(&mut received)).await??;
                assert_eq!(received[..n], data);
            }
        }
        assert!(
            timeout(Duration::from_millis(50), udp.recv(&mut received))
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(deprecated)]
async fn https_policy_refresh_and_failure_retention() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let addr = tcp.local_addr()?;
    let cert = rcgen::generate_simple_self_signed(vec!["policy.example".into()])?;
    let ca = reqwest::Certificate::from_der(cert.cert.der())?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let server = tokio::spawn(async move {
        for response in [
            "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"sniff\":true}",
            "HTTP/1.1 302 Found\r\nLocation: /bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ] {
            let (stream, _) = tcp.accept().await?;
            let mut tls = acceptor.accept(stream).await?;
            let mut buf = [0; 2048];
            let n = tls.read(&mut buf).await?;
            assert!(buf[..n].starts_with(b"GET /network "));
            tls.write_all(response.as_bytes()).await?;
            tls.shutdown().await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let url = format!("https://policy.example:{}/network", addr.port());
    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .resolve("policy.example", addr)
            .add_root_certificate(ca.clone())
    };
    let mut last = b"{}".to_vec();
    let (tx, rx) = watch::channel(Arc::new(Policy::parse(&last, true)?));
    replace(&tx, &mut last, read_with(&url, client()).await?, true)?;
    let applied = rx.borrow().clone();
    assert!(applied.sniff);
    assert!(read_with(&url, client()).await.is_err());
    assert!(replace(&tx, &mut last, b"invalid".to_vec(), true).is_err());
    assert!(Arc::ptr_eq(&applied, &rx.borrow()));
    assert_eq!(&last, br#"{"sniff":true}"#);
    server.await??;
    Ok(())
}

#[tokio::test]
async fn domain_selects_socks_preserving_original_ip() -> Result<()> {
    let (mut ep, user, session) = fixture()?;
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    ep.config.group_routes.push(serde_json::from_value(json!({"allUsers":true,"groupIds":[],"match":{"domain":["route.test"]},
        "action":"route","protocol":"socks","settings":{"server":"127.0.0.1","server_port":proxy.local_addr()?.port()}}))?);
    ep.config.group_routes.last_mut().unwrap().validate()?;
    let remote = crate::inspect::Remote::new(&ep, &user, "192.0.2.7", 80).await?;
    let (read, mut write) = remote.split(&session);
    let data = b"GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    let server = async {
        let (mut socket, _) = proxy.accept().await?;
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await?;
        let mut dest = [0; 10];
        socket.read_exact(&mut dest).await?;
        assert_eq!(dest, [5, 1, 0, 1, 192, 0, 2, 7, 0, 80]);
        socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await?;
        let mut got = vec![0; data.len()];
        socket.read_exact(&mut got).await?;
        assert_eq!(&got, data);
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(server, write.send(data), read)
    })
    .await??;
    Ok(())
}
