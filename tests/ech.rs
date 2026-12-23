//! Rustls client and Verilith server, with a generated ECH KEYS fixture.
use base64::{Engine, engine::general_purpose::STANDARD};
use hpke::{
    Deserializable, Kem, Serializable,
    aead::{AeadCtxS, AesGcm128},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256 as X,
};
use micloud_node::{machine::Snapshot, runtime::Runtime};
use rustls::{Error, crypto::hpke::*, internal::msgs::handshake::HpkeSymmetricCipherSuite};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Debug)]
struct Client;
struct Sender(AeadCtxS<AesGcm128, HkdfSha256, X>);
impl std::fmt::Debug for Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test sender")
    }
}
impl HpkeSealer for Sender {
    fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.seal(pt, aad).unwrap())
    }
}
impl Hpke for Client {
    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: 32u16.into(),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: 1u16.into(),
                aead_id: 1u16.into(),
            },
        }
    }
    fn setup_sealer(
        &self,
        info: &[u8],
        pk: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
        let pk = <X as Kem>::PublicKey::from_bytes(&pk.0).unwrap();
        let (enc, ctx) = hpke::setup_sender::<AesGcm128, HkdfSha256, X, _>(
            &hpke::OpModeS::Base,
            &pk,
            info,
            &mut rand::rng(),
        )
        .unwrap();
        Ok((
            EncapsulatedSecret(enc.to_bytes().to_vec()),
            Box::new(Sender(ctx)),
        ))
    }
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut ctx) = self.setup_sealer(info, key)?;
        Ok((enc, ctx.seal(aad, pt)?))
    }
    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        unreachable!()
    }
    fn open(
        &self,
        _: &EncapsulatedSecret,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        unreachable!()
    }
    fn setup_opener(
        &self,
        _: &EncapsulatedSecret,
        _: &[u8],
        _: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener>, Error> {
        unreachable!()
    }
}
fn field(b: &[u8]) -> Vec<u8> {
    [(b.len() as u16).to_be_bytes().as_slice(), b].concat()
}
fn generated() -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = X::gen_keypair(&mut rand::rng());
    let mut data = vec![0, 0, 32];
    data.extend(field(&pk.to_bytes()));
    data.extend(field(&[0, 1, 0, 1, 0, 1, 0, 3]));
    data.extend([0, 15]);
    data.extend(b"public.test.org");
    data.extend([0, 0]);
    let mut config = vec![0xfe, 0x0d];
    config.extend(field(&data));
    let list = field(&config);
    let mut keys = field(&sk.to_bytes());
    keys.extend(&list);
    (keys, list)
}
#[tokio::test]
async fn anytls_with_real_ech_and_dns_preflight() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), exchange()).await?
}
async fn exchange() -> anyhow::Result<()> {
    let key = "fa996406-1bb2-438b-85e3-2cd5c30e2393";
    let (keys, list) = generated();
    let cert = rcgen::generate_simple_self_signed(vec!["inner.test".into()])?;
    let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let mut cfg = json!({"protocol":"anytls","server_port":addr.port(),"tls":1,
        "tls_settings":{"ech":{"enabled":true,
        "key":format!("-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",STANDARD.encode(&keys)),
        "config":format!("-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----",STANDARD.encode(&list))}},
        "cert_config":{"cert_mode":"dns","domain":"inner.test","dns_provider":"cloudflare","dns_env":{"CLOUDFLARE_DNS_API_TOKEN":"fixture"}},
        "padding_scheme":std::str::from_utf8(anytls::DEFAULT_SCHEME)?.lines().collect::<Vec<_>>()});
    let snap = |cfg: &serde_json::Value| -> Snapshot {
        serde_json::from_value(json!({"machine_id":1,"nodes":[{"id":283,"user_set":1,"config":cfg}],"users":{"1":[{"id":11,"uuid":key,"speed_limit":0,"device_limit":1,"blocked_services":0}]}})).unwrap()
    };
    let mut rt = Runtime::new("127.0.0.1".parse()?, vec![])?;
    rt.private_targets.push("127.0.0.1/32".parse()?);
    let mut fixture = snap(&cfg);
    fixture.nodes[0].config.server_port = 8443;
    let secret = x25519_dalek::StaticSecret::from([0x3a; 32]);
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    fixture.nodes.push(serde_json::from_value(json!({"id":454,"user_set":1,"config":{
        "server_port":2345,"protocol":"vless","network":"tcp","tls":2,"flow":"xtls-rprx-vision",
        "tls_settings":{"private_key":url.encode(secret.as_bytes()),"public_key":url.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()),"short_id":"0123456789abcdef","server_name":"example.org"}
    }}))?);
    let users = fixture.users.get_mut(&1).unwrap();
    for id in 12..4829 {
        let mut account = users[0].clone();
        account.id = id;
        account.uuid = uuid::Uuid::from_u128(id as u128).to_string();
        users.push(account);
    }
    assert_eq!(users.len(), 4818);
    rt.check(fixture)?;
    assert!(rt.ids().is_empty());
    let mut bad = cfg.clone();
    bad["tls_settings"]["ech"]["config"] = json!("AA==");
    assert!(rt.check(snap(&bad)).is_err());
    cfg["cert_config"] = json!({"cert_mode":"content","cert_content":cert.cert.pem(),"key_content":cert.key_pair.serialize_pem()});
    rt.apply(snap(&cfg)).await?;
    let dest = TcpListener::bind("127.0.0.1:0").await?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    let ech = rustls::client::EchConfig::new(list.into(), &[&Client])?;
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_ech(ech.into())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut io = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("inner.test".try_into()?, TcpStream::connect(addr).await?)
        .await?;
    assert_eq!(
        io.get_ref().1.ech_status(),
        rustls::client::EchStatus::Accepted
    );
    let pad = anytls::PaddingFactory::new(anytls::DEFAULT_SCHEME).unwrap();
    anytls::write_auth(&mut io, key, &pad).await?;
    let mux = anytls::Session::new_client(
        1,
        Box::new(io),
        Arc::new(tokio::sync::RwLock::new(pad)),
        16,
        anytls::DEFAULT_MAX_SESSION_AGE,
    );
    mux.run().await?;
    let mut stream = anytls::StreamIo::new(mux.open_stream().await?);
    let mut request = vec![1, 127, 0, 0, 1];
    request.extend(dest.local_addr()?.port().to_be_bytes());
    request.extend(b"ping");
    stream.write_all(&request).await?;
    stream.flush().await?;
    let (mut out, _) = dest.accept().await?;
    let mut buf = [0; 4];
    out.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping");
    out.write_all(b"pong").await?;
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"pong");
    Ok(())
}
