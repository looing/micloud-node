use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream};
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request,
    body::{Frame, Incoming},
    client::conn::http2,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use micloud_node::{machine::Snapshot, runtime::Runtime};
use rust_xhttp::vless::encryption::ClientHandshake;
use serde_json::{Value, json};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::io::StreamReader;

const KEY: &str = "fa996406-1bb2-438b-85e3-2cd5c30e2393";
fn snap(config: Value) -> Snapshot {
    serde_json::from_value(json!({"machine_id":1,"nodes":[{"id":283,"user_set":1,"config":config}],"users":{"1":[{"id":11,"uuid":KEY,"speed_limit":0,"device_limit":1,"blocked_services":0}]}})).unwrap()
}
fn runtime() -> Runtime {
    let mut rt = Runtime::new("127.0.0.1".parse().unwrap(), vec![]).unwrap();
    rt.private_targets.push("127.0.0.1/32".parse().unwrap());
    rt
}
async fn listen(mut cfg: Value) -> Result<(Runtime, TcpStream, Vec<u8>)> {
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let mut request = vec![0];
    request.extend(uuid::Uuid::parse_str(KEY)?.as_bytes());
    request.extend([0, 1]);
    request.extend(echo.local_addr()?.port().to_be_bytes());
    request.extend([1, 127, 0, 0, 1]);
    request.extend(b"ping");
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut data = [0; 4];
            s.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            s.write_all(b"pong").await.unwrap();
        }
    });
    let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    cfg["server_port"] = json!(addr.port());
    cfg["protocol"] = json!("vless");
    let mut rt = runtime();
    rt.check(snap(cfg.clone()))?;
    rt.apply(snap(cfg)).await?;
    Ok((rt, TcpStream::connect(addr).await?, request))
}

#[test]
fn legacy_preflight_checks_credentials_without_opening_ports() {
    let rt = runtime();
    let mut cfg = json!({"protocol":"anytls","server_port":8443,"tls":1,"cert_config":{"cert_mode":"dns","domain":"node.example.org","dns_provider":"cloudflare","dns_env":{"CLOUDFLARE_DNS_API_TOKEN":"fake-token"}}});
    rt.check(snap(cfg.clone())).unwrap();
    let mut conflict = cfg.clone();
    conflict["cert_config"] =
        json!({"cert_mode":"http","domain":"node.example.org","http_port":"8443"});
    assert!(rt.check(snap(conflict)).is_err());
    cfg["cert_config"]["dns_env"] = json!({});
    let err = rt.check(snap(cfg.clone())).unwrap_err().to_string();
    assert!(err.contains("283 port 8443") && err.contains("CLOUDFLARE"));
    cfg["cert_config"] = json!({"cert_mode":"http","http_port":"8080","domain":"node.example.org"});
    rt.check(snap(cfg.clone())).unwrap();
    cfg["tls_settings"] = json!({"ech":{"enabled":true,"key":"bad-secret"}});
    let e = rt.check(snap(cfg)).unwrap_err().to_string();
    assert!(e.contains("ECH") && !e.contains("bad-secret"));
    for settings in [
        json!({"network":"xhttp","networkSettings":{"mode":"invalid"}}),
        json!({"decryption":"not-secret"}),
        json!({"network":"grpc","flow":"xtls-rprx-vision","tls":1}),
        json!({"network":"ws","networkSettings":{"realIp":{"mode":"xff"}}}),
    ] {
        let mut c = settings;
        c["server_port"] = json!(8443);
        c["protocol"] = json!("vless");
        assert!(rt.check(snap(c)).is_err());
    }
}
#[tokio::test]
async fn tcp_http_and_websocket() -> Result<()> {
    timeout(Duration::from_secs(8),async{
        let (_rt,mut io,request)=listen(json!({"network":"tcp","networkSettings":{"header":{"type":"http","request":{"path":["/sample"],"headers":{"Host":["example.org"]}}}}})).await?;
        io.write_all(b"GET /sample HTTP/1.1\r\nHost: example.org\r\n\r\n").await?;
        io.write_all(&request).await?;
        let mut response=[0;25];
        io.read_exact(&mut response).await?;
        assert_eq!(&response,b"HTTP/1.1 200 OK\r\n\r\n\0\0pong");
        let (_rt,io,request)=listen(json!({"network":"ws","networkSettings":{"path":"/socket","headers":{"Host":"example.org"}}})).await?;
        let (mut ws,_)=tokio_tungstenite::client_async("ws://example.org/socket",io).await?;
        ws.send(Message::binary(request)).await?;
        let mut reply=vec![];
        while reply.len()<6{reply.extend_from_slice(&ws.next().await.unwrap()?.into_data());}
        assert_eq!(reply,b"\0\0pong");
        Ok(())
    }).await?
}
type Tx = http2::SendRequest<UnsyncBoxBody<Bytes, io::Error>>;
async fn open(
    tx: &mut Tx,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(mpsc::Sender<Bytes>, Incoming)> {
    let (send, recv) = mpsc::channel::<Bytes>(4);
    let stream = stream::unfold(recv, |mut rx| async {
        rx.recv()
            .await
            .map(|v| (Ok::<_, io::Error>(Frame::data(v)), rx))
    });
    let mut r = Request::builder()
        .method(method)
        .uri(format!("http://example.org{path}"))
        .header(
            "referer",
            format!("http://example.org/stream/?x_padding={}", "X".repeat(112)),
        );
    if path.contains("/Tun") {
        r = r.header("content-type", "application/grpc");
    }
    let mut data = StreamBody::new(stream).boxed_unsync();
    if let Some(b) = body {
        data = http_body_util::Full::new(Bytes::from(b))
            .map_err(|e| match e {})
            .boxed_unsync();
    }
    let res = tx.send_request(r.body(data)?).await?;
    ensure!(res.status() == 200, "HTTP {} for {path}", res.status());
    Ok((send, res.into_body()))
}
async fn h2(io: TcpStream) -> Result<Tx> {
    let (tx, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await?;
    tokio::spawn(conn);
    Ok(tx)
}
async fn roundtrip(network: &str, mode: &str) -> Result<()> {
    let settings = match network {
        "grpc" => json!({"serviceName":"GunService"}),
        "h2" => json!({"host":["example.org"],"path":"/stream/"}),
        _ => {
            json!({"mode":mode,"host":"example.org","path":"/stream","extra":{"scMaxBufferedPosts":30,"scMaxEachPostBytes":1000000,"xPaddingBytes":"100-1000"}})
        }
    };
    let (_rt, io, mut req) = listen(json!({"network":network,"networkSettings":settings})).await?;
    let mut tx = h2(io).await?;
    let mut hold = None;
    let mut body = match mode {
        "packet-up" => {
            let _ = open(&mut tx, "POST", "/stream/abc/1", Some(req.split_off(11))).await?;
            let (_, download) = open(&mut tx, "GET", "/stream/abc", Some(vec![])).await?;
            let _ = open(&mut tx, "POST", "/stream/abc/0", Some(req)).await?;
            download
        }
        "stream-up" => {
            let (_, download) = open(&mut tx, "GET", "/stream/abc", Some(vec![])).await?;
            let (post, up) = open(&mut tx, "POST", "/stream/abc", None).await?;
            post.send(req.into()).await?;
            hold = Some((post, Some(up)));
            download
        }
        _ => {
            let path = if network == "grpc" {
                "/GunService/Tun"
            } else {
                "/stream/"
            };
            let (post, down) = open(&mut tx, "POST", path, None).await?;
            if network == "grpc" {
                let mut frame = vec![0, 0, 0, 0, req.len() as u8 + 2, 10, req.len() as u8];
                frame.extend(req);
                req = frame;
            }
            post.send(req.into()).await?;
            hold = Some((post, None));
            down
        }
    };
    let mut data = vec![];
    while data.len() < 6 {
        let frame = body.frame().await.unwrap()?.into_data().unwrap();
        if network == "grpc" {
            assert_eq!(frame[5], 10);
            data.extend_from_slice(&frame[7..]);
        } else {
            data.extend_from_slice(&frame);
        }
    }
    assert_eq!(data, b"\0\0pong");
    drop(hold);
    Ok(())
}
#[tokio::test]
async fn http2_grpc_and_split_http_sessions() -> Result<()> {
    for (network, mode) in [
        ("xhttp", "packet-up"),
        ("splithttp", "stream-up"),
        ("xhttp", "stream-one"),
        ("xhttp", "auto"),
        ("grpc", ""),
        ("h2", ""),
    ] {
        timeout(Duration::from_secs(5), roundtrip(network, mode))
            .await
            .unwrap_or_else(|_| panic!("timeout {network} {mode}"))?;
    }
    Ok(())
}
#[tokio::test]
async fn encrypted_vless_over_xhttp() -> Result<()> {
    timeout(Duration::from_secs(8),async{
        let key=format!("mlkem768x25519plus.native.0s.{}",URL_SAFE_NO_PAD.encode([42;32]));
        let (_rt,io,req)=listen(json!({"network":"xhttp","decryption":key,"networkSettings":{"path":"/stream","mode":"stream-one"}})).await?;
        let mut tx=h2(io).await?;
        let (post,body)=open(&mut tx,"POST","/stream/",None).await?;
        let mut rd=StreamReader::new(body.into_data_stream().map(|v|v.map_err(io::Error::other)));
        let (client,hello)=ClientHandshake::start(&key);
        post.send(hello.into()).await?;
        let mut server=[0;1279];
        rd.read_exact(&mut server).await?;
        let (mut enc,mut dec)=client.complete(&server);
        post.send(enc.seal(&req)?.into()).await?;
        let mut reply=Vec::new();
        while reply.len()<6{
            let mut header=[0;5];
            rd.read_exact(&mut header).await?;
            let mut packet=vec![0;u16::from_be_bytes([header[3],header[4]]) as usize];
            rd.read_exact(&mut packet).await?;
            reply.extend(dec.open(&header,&packet)?);
        }
        assert_eq!(reply,b"\0\0pong");
        Ok(())
    }).await?
}

#[tokio::test]
#[allow(deprecated)]
async fn vision_encrypted_switch_keeps_outer_tls() -> Result<()> {
    for mode in [1, 2] {
        timeout(Duration::from_secs(8),async{
        let key=format!("mlkem768x25519plus.native.0s.{}",URL_SAFE_NO_PAD.encode([42;32]));
        let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let flow="xtls-rprx-vision";
        let (_rt,io,mut req)=listen(json!({"tls":1,"network":"tcp","decryption":key,"flow":flow,
        "cert_config":{"cert_mode":"content","cert_content":cert.cert.pem(),"key_content":cert.key_pair.serialize_pem()}})).await?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
        let mut io=tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls)).connect("localhost".try_into()?,io).await?;
        let (client,hello)=ClientHandshake::start(&key);
        io.write_all(&hello).await?;
        let mut server=[0;1279];
        io.read_exact(&mut server).await?;
        let (mut enc,mut dec)=client.complete(&server);
        req.truncate(req.len()-4);
        req.splice(17..18,[(flow.len()+2)as u8,10,flow.len()as u8].into_iter().chain(flow.bytes()));
        let uuid=uuid::Uuid::parse_str(KEY)?;
        req.extend(uuid.as_bytes());
        req.extend([0,0,1,0,1,b'p',0,mode,0,1,0,2,b'i',0,0]);
        let mut wire=enc.seal(&req[..21])?;
        wire.extend(enc.seal(&req[21..])?);
        wire.extend(if mode==2{b"ng".to_vec()}else{enc.seal(b"ng")?});
        io.write_all(&wire).await?;
        let mut reply=Vec::new();
        while reply.len()<27{
            let mut header=[0;5];
            io.read_exact(&mut header).await?;
            let mut packet=vec![0;u16::from_be_bytes([header[3],header[4]]) as usize];
            io.read_exact(&mut packet).await?;
            reply.extend(dec.open(&header,&packet)?);
        }
        assert_eq!(&reply[..2],b"\0\0");
        assert_eq!(&reply[2..18],uuid.as_bytes());
        assert_eq!(&reply[18..],b"\x01\0\x04\0\0pong");
        Ok::<_,anyhow::Error>(())
    }).await??;
    }
    Ok(())
}

#[tokio::test]
#[allow(deprecated)]
async fn xhttp_h3_all_modes_and_listener_rollback() -> Result<()> {
    use bytes::Buf;
    use std::sync::Arc;
    for mode in ["packet-up", "stream-one", "stream-up", "auto"] {
        timeout(Duration::from_secs(10), async {
        let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let mut cfg=json!({"tls":1,"network":"xhttp","networkSettings":{"path":"/stream","http3":true,"mode":mode},
        "cert_config":{"cert_mode":"content","cert_content":cert.cert.pem(),"key_content":cert.key_pair.serialize_pem()}});
        if mode=="auto" {
            cfg["networkSettings"].as_object_mut().unwrap().remove("http3");
            cfg["tls_settings"]=json!({"alpn":["h3","h2"]});
        }
        let (mut rt,io,mut req)=listen(cfg.clone()).await?;
        let addr=io.peer_addr()?;
        let busy=tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut conflict=cfg;
        conflict["server_port"]=json!(busy.local_addr()?.port());
        conflict["protocol"]=json!("vless");
        assert!(rt.apply(snap(conflict.clone())).await.is_err());
        conflict["tls"]=json!(0);
        assert!(rt.check(snap(conflict)).is_err());
        assert_eq!(rt.ids(),vec![283]);
        TcpStream::connect(addr).await?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let mut tls=rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
        tls.alpn_protocols=vec![b"h3".to_vec()];
        let mut client=quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)?)));
        let conn=client.connect(addr,"localhost")?.await?;
        let (mut driver,mut tx)=h3::client::new(h3_quinn::Connection::new(conn)).await?;
        let _driver=tokio::spawn(async move{driver.wait_idle().await});
        let request=|method:&str,suffix:&str|http::Request::builder().method(method)
            .uri(format!("https://localhost/stream/{suffix}"))
            .header("referer",format!("https://localhost/stream/?x_padding={}","X".repeat(112))).body(());
        let mut rx=if mode=="stream-one"{
            let mut post=tx.send_request(request("POST","")?).await?;
            ensure!(post.recv_response().await?.status()==200);
            post.send_data(req.into()).await?;
            post
        }else{
            let mut rx=tx.send_request(request("GET","session")?).await?;
            rx.finish().await?;
            ensure!(rx.recv_response().await?.status()==200);
            if mode=="stream-up"{
                let mut post=tx.send_request(request("POST","session")?).await?;
                ensure!(post.recv_response().await?.status()==200);
                post.send_data(req.into()).await?;
                post.finish().await?;
            }else{
                for (suffix,data) in [("session/1",req.split_off(11)),("session/0",req)]{
                    let mut post=tx.send_request(request("POST",suffix)?).await?;
                    post.send_data(data.into()).await?;
                    post.finish().await?;
                    ensure!(post.recv_response().await?.status()==200);
                }
            }
            rx
        };
        let mut body=Vec::new();
        while body.len()<6{
            let Some(mut data)=rx.recv_data().await? else {break};
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        assert_eq!(body,b"\0\0pong");
        Ok::<_,anyhow::Error>(())
    }).await??;
    }
    Ok(())
}
