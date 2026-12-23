//! TLS 1.3 server for ECH-enabled TCP listeners. Use the exact ECHConfig
//! bytes from the gateway as HPKE info, including the advertised suite list.
mod provider;
use anyhow::{Context, Result, ensure};
use anytls::BoxTransport;
use base64::{Engine, engine::general_purpose::STANDARD};
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256 as X25519};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use verilith_tls::{server::Config, stream::ServerStream};

pub(crate) struct Entry {
    id: u8,
    key: <X25519 as Kem>::PrivateKey,
    info: Vec<u8>,
    suites: Vec<[u8; 4]>,
}
fn decode(text: &str, label: &str) -> Result<Vec<u8>> {
    let clean = text.trim();
    let body = if clean.starts_with("-----") {
        clean
            .strip_prefix(&format!("-----BEGIN {label}-----"))
            .and_then(|s| s.strip_suffix(&format!("-----END {label}-----")))
            .context("unexpected ECH PEM type")?
    } else {
        clean
    };
    STANDARD
        .decode(body.split_whitespace().collect::<String>())
        .context("invalid ECH base64")
}
fn field<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
    let size = u16::from_be_bytes(
        b.split_off(..2)
            .and_then(|s| <&[u8; 2]>::try_from(s).ok())
            .context("truncated ECH length")?
            .to_owned(),
    ) as usize;
    b.split_off(..size).context("truncated ECH field")
}
pub(crate) fn keys(ech: &Value) -> Result<(Vec<Entry>, Vec<u8>)> {
    let bytes = decode(
        ech["key"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("ECH enabled but missing inline ECH KEYS")?,
        "ECH KEYS",
    )?;
    let mut remaining = bytes.as_slice();
    let mut list = vec![0, 0];
    let mut entries = Vec::new();
    while !remaining.is_empty() {
        let private = field(&mut remaining)?;
        let raw = field(&mut remaining)?;
        ensure!(
            private.len() == 32 && private.iter().any(|b| *b != 0),
            "invalid ECH private key"
        );
        let key = <X25519 as Kem>::PrivateKey::from_bytes(private)
            .map_err(|_| anyhow::anyhow!("bad ECH key"))?;
        let mut config = raw
            .strip_prefix(&[0xfe, 0x0d])
            .context("expected ECH version 0xfe0d")?;
        let mut contents = field(&mut config)?;
        ensure!(config.is_empty(), "trailing ECH configuration");
        let id = *contents.split_off_first().context("missing ECH id")?;
        contents = contents
            .strip_prefix(&[0, 32])
            .context("ECH requires X25519")?;
        ensure!(
            field(&mut contents)? == X25519::sk_to_pk(&key).to_bytes().as_slice(),
            "ECH key pair mismatch"
        );
        let suites = field(&mut contents)?;
        ensure!(
            !suites.is_empty()
                && suites.len() % 4 == 0
                && suites
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|s| matches!(s, [0, 1..=3, 0, 1..=3])),
            "unsupported ECH suites"
        );
        let name_len = contents.split_off(..2).context("missing ECH public name")?[1] as usize;
        let name = contents
            .split_off(..name_len)
            .context("invalid ECH name length")?;
        ensure!(
            rustls::pki_types::DnsName::try_from(std::str::from_utf8(name)?).is_ok(),
            "invalid ECH public name"
        );
        ensure!(
            field(&mut contents)?.is_empty() && contents.is_empty(),
            "unsupported ECH extension"
        );
        list.extend_from_slice(raw);
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(raw);
        entries.push(Entry {
            id,
            key,
            info,
            suites: suites.as_chunks::<4>().0.to_vec(),
        });
    }
    ensure!(
        !entries.is_empty() && list.len() <= 4096,
        "empty or oversized ECH key set"
    );
    let size = (list.len() - 2) as u16;
    list[..2].copy_from_slice(&size.to_be_bytes());
    if let Some(config) = ech["config"].as_str().filter(|s| !s.trim().is_empty()) {
        let public = decode(config, "ECH CONFIGS")?;
        ensure!(public == list, "ECH CONFIGS does not match ECH KEYS");
    }
    Ok((entries, list))
}

pub(crate) struct Acceptor {
    cfg: Arc<Config>,
    provider: provider::Crypto,
}
impl Acceptor {
    #[allow(deprecated)]
    pub fn new(
        ech: &Value,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let (entries, list) = keys(ech)?;
        let key = rustls::crypto::ring::sign::any_supported_type(&key)?;
        let schemes = [0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806]
            .into_iter()
            .filter(|n| {
                key.choose_scheme(&[rustls::SignatureScheme::from(*n)])
                    .is_some()
            })
            .collect::<Vec<_>>();
        ensure!(
            !schemes.is_empty(),
            "unsupported ECH certificate signing algorithm"
        );
        let protocols = alpn
            .into_iter()
            .flat_map(|p| std::iter::once(p.len() as u8).chain(p))
            .collect();
        let mut cfg = Config::new(
            vec![0x1301, 0x1302, 0x1303],
            vec![29, 23, 24],
            schemes,
            protocols,
            &chain.iter().map(|c| c.to_vec()).collect(),
        )
        .context("invalid ECH TLS configuration")?;
        ensure!(cfg.set_ech(list), "ECH configuration too large");
        Ok(Self {
            cfg: Arc::new(cfg),
            provider: provider::Crypto {
                key,
                entries: Arc::new(entries),
            },
        })
    }
    pub async fn accept(&self, mut socket: TcpStream) -> Result<BoxTransport> {
        let mut tls = ServerStream::new(self.cfg.clone(), self.provider.clone());
        let mut buf = vec![0; 16384];
        while tls.is_handshaking() {
            let n = socket.read(&mut buf).await?;
            ensure!(n > 0, "incomplete ECH handshake");
            tls.read_tls(&buf[..n]);
            tls.process()
                .map_err(|_| anyhow::anyhow!("TLS handshake failed"))?;
            socket.write_all(&tls.take_pending()).await?;
        }
        let (app, mut pipe) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut sent = vec![0; 16384];
            loop {
                let ready = timeout(Duration::from_secs(30), async {
                    if !tls.pending().is_empty() {
                        socket.write_all(&tls.take_pending()).await?;
                    }
                    if !tls.plaintext().is_empty() {
                        pipe.write_all(tls.plaintext()).await?;
                        tls.consume_plaintext(tls.plaintext().len());
                    }
                    Ok::<_, std::io::Error>(())
                })
                .await;
                if !matches!(ready, Ok(Ok(()))) || tls.peer_closed() {
                    break;
                }
                tokio::select! {
                    read=socket.read(&mut buf)=>{
                        let Ok(n @ 1..)=read else{break};
                        tls.read_tls(&buf[..n]);
                        if tls.process().is_err(){break}
                    }
                    read=pipe.read(&mut sent)=>{
                        let Ok(n @ 1..)=read else{
                            tls.close();
                            let _=timeout(Duration::from_secs(2),socket.write_all(&tls.take_pending())).await;
                            break
                        };
                        if tls.write(&sent[..n]).is_err(){break}
                    }
                }
            }
        });
        Ok(Box::new(app))
    }
}
