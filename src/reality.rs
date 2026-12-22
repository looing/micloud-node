//! Server-side VLESS REALITY authentication and Vision record framing.
use crate::{accounting::Session, inbound::transfer};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use anyhow::{Context as _, Result, ensure};
use anytls::BoxTransport;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use x25519_dalek::{PublicKey, StaticSecret};

// REALITY authenticates its Ed25519 identity in the encrypted session ID.
// This signer is only constructed after that check, never for normal TLS.
#[derive(Debug)]
struct RealityKey(Arc<dyn rustls::sign::SigningKey>);
impl rustls::sign::SigningKey for RealityKey {
    fn choose_scheme(
        &self,
        _: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        self.0.choose_scheme(&[rustls::SignatureScheme::ED25519])
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
}

pub(crate) struct Reality {
    private: StaticSecret,
    server: String,
    short: [u8; 8],
}

fn take<'a>(s: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (out, rest) = s.split_at_checked(n).context("truncated ClientHello")?;
    *s = rest;
    Ok(out)
}
fn number(s: &mut &[u8]) -> Result<usize> {
    Ok(u16::from_be_bytes(take(s, 2)?.try_into()?) as usize)
}
fn field<'a>(s: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = number(s)?;
    take(s, n)
}

fn public_share(hello: &[u8]) -> Result<[u8; 32]> {
    let mut data = hello.get(71..).context("missing cipher suites")?;
    field(&mut data)?;
    let len = take(&mut data, 1)?[0];
    take(&mut data, len as usize)?;
    let mut extensions = field(&mut data)?;
    let mut hybrid = None;
    while !extensions.is_empty() {
        let id = number(&mut extensions)?;
        let mut ext = field(&mut extensions)?;
        if id != 51 {
            continue;
        }
        let mut shares = field(&mut ext)?;
        while !shares.is_empty() {
            let group = number(&mut shares)?;
            let key = field(&mut shares)?;
            match (group, key.len()) {
                (29, 32) => return Ok(key.try_into()?),
                (4588, 1216) => hybrid = Some(key[1184..].try_into()?),
                _ => {}
            }
        }
    }
    hybrid.context("missing client key share")
}

impl Reality {
    pub fn new(s: &serde_json::Value) -> Result<Self> {
        let server = s["server_name"]
            .as_str()
            .context("missing server name")?
            .to_owned();
        ensure!(!server.is_empty(), "missing server name");
        let raw = URL_SAFE_NO_PAD.decode(
            s["private_key"]
                .as_str()
                .context("missing REALITY key")?
                .trim_end_matches('='),
        )?;
        let private = StaticSecret::from(<[u8; 32]>::try_from(raw.as_slice())?);
        let public = s["public_key"]
            .as_str()
            .context("missing REALITY public key")?
            .trim_end_matches('=');
        ensure!(
            public == URL_SAFE_NO_PAD.encode(PublicKey::from(&private).as_bytes()),
            "mismatched REALITY keys"
        );
        let id = s["short_id"].as_str().unwrap_or_default();
        ensure!(
            id.len().is_multiple_of(2) && id.len() <= 16 && id.is_ascii(),
            "invalid short id"
        );
        let mut short = [0; 8];
        for (i, byte) in short.iter_mut().take(id.len() / 2).enumerate() {
            *byte = u8::from_str_radix(&id[2 * i..2 * i + 2], 16)?;
        }
        Ok(Self {
            private,
            server,
            short,
        })
    }

    fn authorize(&self, hello: &mut [u8]) -> Result<[u8; 32]> {
        ensure!(
            hello.len() >= 71 && hello[0] == 1 && hello[38] == 32,
            "invalid hello"
        );
        let public = PublicKey::from(public_share(hello)?);
        let secret = self.private.diffie_hellman(&public);
        ensure!(secret.was_contributory(), "bad client share");
        let mut auth = [0; 32];
        hkdf::Hkdf::<Sha256>::new(Some(&hello[6..26]), secret.as_bytes())
            .expand(b"REALITY", &mut auth)
            .map_err(|_| anyhow::anyhow!("derive session"))?;
        let mut sid = [0; 32];
        sid.copy_from_slice(&hello[39..71]);
        hello[39..71].fill(0);
        let payload = Aes256Gcm::new((&auth).into()).decrypt(
            (&hello[26..38]).into(),
            Payload {
                msg: &sid,
                aad: hello,
            },
        );
        hello[39..71].copy_from_slice(&sid);
        let plain = payload.map_err(|_| anyhow::anyhow!("invalid REALITY session"))?;
        let timestamp = u32::from_be_bytes(plain[4..8].try_into()?) as u64;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            now.abs_diff(timestamp) <= 120 && plain[8..] == self.short,
            "expired or invalid session"
        );
        Ok(auth)
    }

    pub async fn accept(&self, socket: TcpStream, direct: Arc<AtomicBool>) -> Result<BoxTransport> {
        let mut records = Records::new(socket);
        records.fill().await?;
        let auth = self.authorize(&mut records.data[5..])?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let mut cert = rcgen::CertificateParams::new(vec![self.server.clone()])?
            .self_signed(&key)?
            .der()
            .to_vec();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth)?;
        mac.update(key.public_key_raw());
        // REALITY uses the Ed25519 certificate signature field for the peer proof.
        let offset = cert.len().checked_sub(64).context("invalid certificate")?;
        ensure!(
            cert.get(offset - 3..offset) == Some(&[3, 65, 0][..]),
            "unexpected signature format"
        );
        cert[offset..].copy_from_slice(&mac.finalize().into_bytes());
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        let signing = provider.key_provider.load_private_key(der)?;
        let identity =
            rustls::sign::CertifiedKey::new(vec![cert.into()], Arc::new(RealityKey(signing)));
        identity.keys_match()?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(identity)));
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg.send_tls13_tickets = 0;
        let tls = TlsAcceptor::from(Arc::new(cfg)).accept(records).await?;
        ensure!(
            tls.get_ref()
                .1
                .server_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(&self.server)),
            "wrong server name"
        );
        Ok(Box::new(Transport { tls, direct }))
    }
}

// Hand rustls a single complete record at a time. A Vision direct transition must
// leave bytes from the next record on the underlying socket.
struct Records {
    socket: TcpStream,
    data: Vec<u8>,
    offset: usize,
    filled: usize,
}
impl Records {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            data: vec![0; 5],
            offset: 0,
            filled: 0,
        }
    }
    async fn fill(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_fill(cx)).await
    }
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.filled < self.data.len() {
                let mut buf = ReadBuf::new(&mut self.data[self.filled..]);
                std::task::ready!(Pin::new(&mut self.socket).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.filled += n;
            }
            if self.data.len() > 5 {
                return Poll::Ready(Ok(()));
            }
            let len = u16::from_be_bytes([self.data[3], self.data[4]]) as usize;
            if !(1..=18432).contains(&len) {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            self.data.resize(len + 5, 0);
        }
    }
}
impl AsyncRead for Records {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_fill(cx))?;
        let n = buf.remaining().min(self.data.len() - self.offset);
        buf.put_slice(&self.data[self.offset..self.offset + n]);
        self.offset += n;
        if self.offset == self.data.len() {
            self.offset = 0;
            self.filled = 0;
            self.data.truncate(5);
        }
        Poll::Ready(Ok(()))
    }
}

struct Transport {
    tls: TlsStream<Records>,
    direct: Arc<AtomicBool>,
}
impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct.load(Ordering::Acquire) {
            Pin::new(&mut self.tls.get_mut().0.socket).poll_read(cx, buf)
        } else {
            Pin::new(&mut self.tls).poll_read(cx, buf)
        }
    }
}
macro_rules! delegate_write {
    ($typ:ty,$field:ident) => {
        impl AsyncWrite for $typ {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.$field).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.$field).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.$field).poll_shutdown(cx)
            }
        }
    };
}
delegate_write!(Transport, tls);
delegate_write!(Records, socket);

pub(crate) async fn vision_tls(
    socket: TcpStream,
    tls: &TlsAcceptor,
    direct: Arc<AtomicBool>,
) -> Result<BoxTransport> {
    Ok(Box::new(Transport {
        tls: tls.accept(Records::new(socket)).await?,
        direct,
    }))
}

pub(crate) async fn vision(
    io: BoxTransport,
    remote: TcpStream,
    session: &Session,
    id: &str,
    direct: Arc<AtomicBool>,
) -> Result<()> {
    let key = uuid::Uuid::parse_str(id)?;
    let (mut reader, mut writer) = tokio::io::split(io);
    let (mut rd, mut wr) = remote.into_split();
    let upload = async {
        let mut auth = [0; 16];
        reader.read_exact(&mut auth).await?;
        ensure!(auth == *key.as_bytes(), "invalid Vision header");
        // Vision carries separate 16-bit payload and padding lengths. A single
        // frame may span multiple TLS records. Bound the scratch space per stream.
        let mut chunk = vec![0; 8192];
        loop {
            let mode = reader.read_u8().await?;
            ensure!(mode <= 2, "invalid Vision mode");
            let mut size = reader.read_u16().await? as usize;
            let mut padding = reader.read_u16().await? as usize;
            while size > 0 {
                let n = size.min(chunk.len());
                reader.read_exact(&mut chunk[..n]).await?;
                session.pace(0, n).await;
                wr.write_all(&chunk[..n]).await?;
                session.record(0, n);
                size -= n;
            }
            while padding > 0 {
                let n = padding.min(chunk.len());
                reader.read_exact(&mut chunk[..n]).await?;
                padding -= n;
            }
            if mode != 0 {
                direct.store(mode == 2, Ordering::Release);
                break;
            }
        }
        transfer(reader, wr, session, 0).await
    };
    let download = async {
        let mut frame = vec![0; 8192];
        let n = rd.read(&mut frame[21..]).await?;
        frame[..16].copy_from_slice(key.as_bytes());
        frame[16] = 1; // terminate response padding, keep outer TLS for this direction
        frame[17..19].copy_from_slice(&(n as u16).to_be_bytes());
        session.pace(1, n).await;
        writer.write_all(&frame[..21 + n]).await?;
        writer.flush().await?;
        session.record(1, n);
        transfer(rd, writer, session, 1).await
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_hellos_are_rejected() {
        for len in 0..150 {
            assert!(public_share(&vec![0; len]).is_err());
        }
        assert!(
            Reality::new(&serde_json::json!({"server_name":"localhost","private_key":"invalid"}))
                .is_err()
        );
    }
}
