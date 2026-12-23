//! Server-side VLESS REALITY authentication and Vision record framing.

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
    short: Vec<[u8; 8]>,
    target: (String, u16),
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

pub(crate) enum Handshake {
    Accepted(BoxTransport),
    Forward(TcpStream, TcpStream),
}

fn target(s: &serde_json::Value, name: &str) -> Result<(String, u16)> {
    let dest = match &s["dest"] {
        serde_json::Value::Null => name,
        serde_json::Value::String(d) if d.is_empty() => name,
        v => v.as_str().context("invalid REALITY destination")?,
    };
    let port = match &s["server_port"] {
        serde_json::Value::Null => 443,
        v if v.as_u64() == Some(0) => 443,
        serde_json::Value::String(p) => match p.parse::<u16>()? {
            0 => 443,
            n => n,
        },
        v => u16::try_from(v.as_u64().context("invalid handshake port")?)?,
    };
    let (host, port) = if dest.parse::<std::net::IpAddr>().is_ok() {
        (dest, port)
    } else if let Some((h, p)) = dest.rsplit_once(':') {
        (
            h.trim_start_matches('[').trim_end_matches(']'),
            p.parse::<u16>()?,
        )
    } else {
        (dest, port)
    };
    ensure!(
        port != 0 && rustls::pki_types::ServerName::try_from(host).is_ok(),
        "invalid REALITY target"
    );
    Ok((host.to_string(), port))
}

fn short_id(id: &str) -> Result<[u8; 8]> {
    ensure!(
        id.len().is_multiple_of(2) && id.len() <= 16 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid REALITY short id"
    );
    let mut key = [0; 8];
    for (byte, pair) in key.iter_mut().zip(id.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(key)
}

// Read only through the end of the ClientHello. Preserve the original TLS
// records for the acceptor; the configured target receives each byte once.
async fn client_hello(
    socket: &mut TcpStream,
    target: &mut TcpStream,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut wire = Vec::new();
    let mut message = Vec::new();
    for _ in 0..64 {
        let pos = wire.len();
        let mut h = [0; 5];
        if socket.peek(&mut h[..1]).await? == 0 || h[0] != 22 {
            anyhow::bail!("not a TLS handshake")
        }
        socket.read_exact(&mut h).await?;
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        if h[1] != 3 || !(1..=16384).contains(&n) || message.len() + n > 65536 {
            target.write_all(&h).await?;
            anyhow::bail!("invalid handshake record")
        }
        wire.extend_from_slice(&h);
        wire.resize(pos + 5 + n, 0);
        let record = &mut wire[pos + 5..];
        socket.read_exact(record).await?;
        target.write_all(&wire[pos..]).await?;
        message.extend_from_slice(&wire[pos + 5..]);
        if message.len() >= 4 {
            let len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize + 4;
            ensure!(
                message[0] == 1 && len <= 65536 && message.len() <= len,
                "invalid ClientHello length"
            );
            if message.len() == len {
                return Ok((wire, message));
            }
        }
    }
    anyhow::bail!("too many TLS records")
}

// TLS 1.3 ServerHello with an explicit negotiated version. Used for both the
// handshake target and the independently negotiated TLS stream inside Vision.
pub(super) fn server_suite(msg: &[u8]) -> Option<u16> {
    server_parameters(msg).map(|p| p.suite)
}

struct ServerParameters {
    suite: u16,
    x25519: bool,
}

fn server_parameters(mut msg: &[u8]) -> Option<ServerParameters> {
    if msg.len() < 44 || msg[0] != 2 || msg[4..6] != [3, 3] {
        return None;
    }
    let length = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize + 4;
    msg = msg.get(38..length)?;
    let n = take(&mut msg, 1).ok()?[0] as usize;
    if n > 32 {
        return None;
    }
    take(&mut msg, n).ok()?;
    let cipher = number(&mut msg).ok()? as u16;
    if take(&mut msg, 1).ok()?[0] != 0 {
        return None;
    }
    let mut tls13 = false;
    let mut x25519 = false;
    let mut extensions = field(&mut msg).ok()?;
    while !extensions.is_empty() {
        let id = number(&mut extensions).ok()?;
        let value = field(&mut extensions).ok()?;
        if id == 43 && value == [3, 4] {
            tls13 = true;
        }
        // A HelloRetryRequest has only the group ID, no public key.
        if id == 51 && value.len() == 36 && value.starts_with(&[0, 29, 0, 32]) {
            x25519 = true;
        }
    }
    tls13.then_some(ServerParameters {
        suite: cipher,
        x25519,
    })
}

fn valid_name(wire: &[u8], name: &str) -> bool {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut bytes = wire;
    while !bytes.is_empty() {
        match acceptor.read_tls(&mut bytes) {
            Ok(0) | Err(_) => return false,
            _ => {}
        }
        match acceptor.accept() {
            Ok(Some(hello)) => {
                return hello
                    .client_hello()
                    .server_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name));
            }
            Ok(None) => {}
            Err(_) => return false,
        }
    }
    false
}

async fn target_hello(target: &mut TcpStream) -> Result<(Vec<u8>, Option<ServerParameters>)> {
    let mut bytes = Vec::new();
    let mut msg = Vec::new();
    for _ in 0..16 {
        let mut h = [0; 5];
        target.read_exact(&mut h).await?;
        bytes.extend_from_slice(&h);
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        if h[0] != 22 || h[1] != 3 || n == 0 || n > 16384 || msg.len() + n > 65536 {
            break;
        }
        let offset = msg.len();
        msg.resize(offset + n, 0);
        target.read_exact(&mut msg[offset..]).await?;
        bytes.extend_from_slice(&msg[offset..]);
        if msg.len() >= 4
            && msg.len() >= 4 + u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize
        {
            return Ok((bytes, server_parameters(&msg)));
        }
    }
    Ok((bytes, None))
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
        let short = match &s["short_id"] {
            serde_json::Value::Null => vec![short_id("")?],
            serde_json::Value::String(id) => vec![short_id(id)?],
            serde_json::Value::Array(ids) if !ids.is_empty() => ids
                .iter()
                .map(|id| short_id(id.as_str().context("invalid short id")?))
                .collect::<Result<Vec<_>>>()?,
            _ => anyhow::bail!("invalid short id list"),
        };
        let target = target(s, &server)?;
        Ok(Self {
            target,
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
            now.abs_diff(timestamp) <= 120 && self.short.iter().any(|s| plain[8..] == *s),
            "expired or invalid session"
        );
        Ok(auth)
    }

    pub async fn accept(
        &self,
        mut socket: TcpStream,
        direct: Arc<Switch>,
        ep: &crate::runtime::Active,
    ) -> Result<Handshake> {
        // Never cause a connection cascade if a configured hostname resolves
        // back to this listener. In particular, do not dial for idle sockets.
        ensure!(socket.peek(&mut [0u8; 1]).await? != 0, "empty handshake");
        let dns = ep.network.current();
        let (host, port) = &self.target;
        let mut target = crate::outbound::connect(
            &dns,
            &crate::policy::Action::Allow,
            host,
            *port,
            &ep.config.private_targets,
        )
        .await
        .context("REALITY handshake destination")?;
        ensure!(
            target.peer_addr()? != socket.local_addr()?,
            "recursive REALITY target"
        );
        target.set_nodelay(true)?;
        let Ok((wire, mut hello)) = client_hello(&mut socket, &mut target).await else {
            return Ok(Handshake::Forward(socket, target));
        };
        let Ok(auth) = self.authorize(&mut hello) else {
            return Ok(Handshake::Forward(socket, target));
        };
        if !valid_name(&wire, &self.server) {
            return Ok(Handshake::Forward(socket, target));
        }
        let (response, params) = target_hello(&mut target).await?;
        let suite = params.as_ref().map(|p| p.suite);
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        provider
            .cipher_suites
            .retain(|s| Some(u16::from(s.suite())) == suite);
        if provider.cipher_suites.is_empty() {
            socket.write_all(&response).await?;
            return Ok(Handshake::Forward(socket, target));
        }
        // Match the target's negotiated X25519 share. rustls ranks P-384
        // above X25519 even when P-384 has no share in this ClientHello.
        // Reordering groups alone does not avoid the extra HelloRetryRequest.
        if params.is_some_and(|p| p.x25519) {
            provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        }
        drop(target);
        let mut records = Records::new(socket);
        records.filled = wire.len();
        records.data = wire;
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
        Ok(Handshake::Accepted(Box::new(Transport { tls, direct })))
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

#[derive(Default)]
pub(crate) struct Switch {
    pub read: Arc<AtomicBool>,
    pub write: AtomicBool,
}

struct Transport {
    tls: TlsStream<Records>,
    direct: Arc<Switch>,
}
impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.direct.read.load(Ordering::Acquire) {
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
impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.direct.write.load(Ordering::Acquire) {
            Pin::new(&mut self.tls.get_mut().0.socket).poll_write(cx, buf)
        } else {
            Pin::new(&mut self.tls).poll_write(cx, buf)
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.direct.write.load(Ordering::Acquire) {
            Pin::new(&mut self.tls.get_mut().0.socket).poll_flush(cx)
        } else {
            Pin::new(&mut self.tls).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.direct.write.load(Ordering::Acquire) {
            Pin::new(&mut self.tls.get_mut().0.socket).poll_shutdown(cx)
        } else {
            Pin::new(&mut self.tls).poll_shutdown(cx)
        }
    }
}
delegate_write!(Records, socket);

pub(crate) async fn vision_tls(
    socket: TcpStream,
    tls: &TlsAcceptor,
    direct: Arc<Switch>,
) -> Result<BoxTransport> {
    Ok(Box::new(Transport {
        tls: tls.accept(Records::new(socket)).await?,
        direct,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_group_requires_a_full_tls13_share() {
        for (group, n, expected) in [
            (29u16, 32usize, true),
            (29, 0, false),
            (29, 31, false),
            (23, 32, false),
        ] {
            let mut msg = vec![2, 0, 0, 0, 3, 3];
            msg.resize(38, 0);
            let size = if n == 0 { 2 } else { 4 + n };
            msg.extend_from_slice(&[
                0,
                0x13,
                1,
                0,
                0,
                (10 + size) as u8,
                0,
                43,
                0,
                2,
                3,
                4,
                0,
                51,
                0,
                size as u8,
            ]);
            msg.extend_from_slice(&group.to_be_bytes());
            if n != 0 {
                msg.extend_from_slice(&[0, n as u8]);
                msg.resize(msg.len() + n, 1);
            }
            msg[3] = (msg.len() - 4) as u8;
            assert_eq!(server_suite(&msg), Some(0x1301));
            assert_eq!(server_parameters(&msg).unwrap().x25519, expected);
            msg.pop();
            assert!(server_parameters(&msg).is_none());
        }
    }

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

    #[test]
    fn gateway_targets_and_key_lists() {
        use serde_json::json;
        for (settings, expected) in [
            (json!({}), ("localhost", 443)),
            (json!({"server_port":0}), ("localhost", 443)),
            (json!({"server_port":"8443"}), ("localhost", 8443)),
            (
                json!({"dest":"example.org:1234","server_port":9876}),
                ("example.org", 1234),
            ),
            (json!({"dest":"[::1]:8443"}), ("::1", 8443)),
        ] {
            assert_eq!(
                target(&settings, "localhost").unwrap(),
                (expected.0.into(), expected.1)
            );
        }
        for invalid in [
            json!({"dest":"https://example.org"}),
            json!({"dest":"a:0"}),
            json!({"server_port":65536}),
        ] {
            assert!(target(&invalid, "localhost").is_err());
        }
        for invalid in ["a", "gg", "0f0123456789abcdef", "+f", "🐶"] {
            assert!(short_id(invalid).is_err())
        }
        assert_eq!(short_id("00ef").unwrap(), [0, 239, 0, 0, 0, 0, 0, 0]);
        let secret = StaticSecret::from([41; 32]);
        let mut config = json!({"server_name":"localhost","private_key":URL_SAFE_NO_PAD.encode(secret.as_bytes()),
            "public_key":URL_SAFE_NO_PAD.encode(PublicKey::from(&secret).as_bytes()),"short_id":["0102","ff"]});
        assert_eq!(Reality::new(&config).unwrap().short.len(), 2);
        for value in [json!([]), json!(["ab", null]), json!(19)] {
            config["short_id"] = value;
            assert!(Reality::new(&config).is_err())
        }
    }

    #[tokio::test]
    async fn reassembles_records_without_consuming_the_next_message() -> Result<()> {
        use tokio::net::TcpListener;
        let inbound = TcpListener::bind("127.0.0.1:0").await?;
        let site = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(inbound.local_addr()?).await?;
        let (mut socket, _) = inbound.accept().await?;
        let mut target = TcpStream::connect(site.local_addr()?).await?;
        let (mut peer, _) = site.accept().await?;
        let hello = b"\x01\x00\x00\x04test";
        let wire = b"\x16\x03\x01\x00\x02\x01\x00\x16\x03\x03\x00\x06\x00\x04test";
        client.write_all(wire).await?;
        client.write_all(b"rest").await?;
        let (raw, body) = client_hello(&mut socket, &mut target).await?;
        assert_eq!(body, hello);
        assert_eq!(raw, wire);
        let mut forwarded = vec![0; wire.len()];
        peer.read_exact(&mut forwarded).await?;
        assert_eq!(forwarded, wire);
        let mut rest = [0; 4];
        socket.read_exact(&mut rest).await?;
        assert_eq!(&rest, b"rest");
        Ok(())
    }
}
