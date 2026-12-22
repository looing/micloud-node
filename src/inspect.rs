//! Inspect only the initial clear-text hostname of a restricted TCP stream.
//! Never rewrite the destination, log payloads or terminate the inner TLS session.
use crate::{accounting::Session, policy::blocked};
use anyhow::{Result, bail, ensure};
use std::borrow::Cow;
use tokio::io::{AsyncWrite, AsyncWriteExt};

const MAX_PREFIX: usize = 32 * 1024;
const VERBS: &[&[u8]] = &[
    b"GET ",
    b"PUT ",
    b"POST ",
    b"HEAD ",
    b"OPTIONS ",
    b"DELETE ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

#[derive(Default)]
struct Probe {
    prefix: Vec<u8>,
    tls: Option<Box<rustls::server::Acceptor>>,
}

impl Probe {
    fn complete(&mut self, bytes: &[u8], mask: u8) -> Result<bool> {
        if self.prefix.is_empty()
            && bytes.first() != Some(&22)
            && !VERBS
                .iter()
                .any(|v| bytes.starts_with(v) || v.starts_with(bytes))
        {
            return Ok(true);
        }
        let old = self.prefix.len();
        self.prefix
            .extend_from_slice(&bytes[..bytes.len().min(MAX_PREFIX - old)]);
        let data = &self.prefix;
        if data.starts_with(&[22]) {
            if data.len() < 2 {
                return Ok(false);
            }
            if data[1] != 3 {
                return Ok(true);
            }
            let mut input = if self.tls.is_none() {
                data.as_slice()
            } else {
                &data[old..]
            };
            let parser = self.tls.get_or_insert_with(Default::default);
            while !input.is_empty() {
                ensure!(parser.read_tls(&mut input)? != 0, "incomplete client hello");
                match parser.accept() {
                    Ok(Some(hello)) => {
                        if let Some(name) = hello.client_hello().server_name() {
                            ensure!(!blocked(mask, name), "service unavailable");
                        }
                        return Ok(true);
                    }
                    Ok(None) => {}
                    Err(_) => bail!("invalid client hello"),
                }
            }
        } else {
            if !VERBS
                .iter()
                .any(|v| data.starts_with(v) || v.starts_with(data))
            {
                return Ok(true);
            }
            // Include the end of the previous chunk when searching for the separator.
            let start = old.saturating_sub(3);
            let tail = &data[start..];
            if let Some(i) = tail
                .windows(2)
                .position(|w| w == b"\n\n")
                .into_iter()
                .chain(tail.windows(4).position(|w| w == b"\r\n\r\n"))
                .min()
            {
                for field in data[..start + i].split(|&c| c == b'\n').skip(1) {
                    if let Some(colon) = field.iter().position(|b| *b == b':')
                        && field[..colon].eq_ignore_ascii_case(b"host")
                    {
                        let host = std::str::from_utf8(&field[colon + 1..])?.trim();
                        ensure!(
                            !blocked(mask, host.split(':').next().unwrap_or_default()),
                            "service unavailable"
                        );
                    }
                }
                return Ok(true);
            }
        }
        ensure!(data.len() < MAX_PREFIX, "initial headers too large");
        Ok(false)
    }
}

pub(crate) struct Upload<'a> {
    session: &'a Session,
    probe: Option<Probe>,
}
impl<'a> Upload<'a> {
    pub fn new(session: &'a Session) -> Self {
        Self {
            session,
            probe: (session.blocked_services != 0).then(Probe::default),
        }
    }
    fn filter<'b>(&mut self, bytes: &'b [u8]) -> Result<Option<Cow<'b, [u8]>>> {
        let Some(probe) = self.probe.as_mut() else {
            return Ok(Some(Cow::Borrowed(bytes)));
        };
        let old = probe.prefix.len();
        if !probe.complete(bytes, self.session.blocked_services)? {
            return Ok(None);
        }
        let mut initial = self.probe.take().unwrap().prefix;
        if old == 0 {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        initial.truncate(old);
        initial.extend_from_slice(bytes);
        Ok(Some(Cow::Owned(initial)))
    }
    pub async fn send(&mut self, dest: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(data) = self.filter(bytes)? else {
            return Ok(());
        };
        self.session.pace(0, data.len()).await;
        let mut rest = &data[..];
        while !rest.is_empty() {
            let n = dest.write(rest).await?;
            ensure!(n > 0, "write zero");
            self.session.record(0, n);
            rest = &rest[n..];
        }
        dest.flush().await?;
        Ok(())
    }

    pub async fn copy(
        mut self,
        mut reader: impl tokio::io::AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
    ) -> Result<()> {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                writer.shutdown().await?;
                return Ok(());
            }
            self.send(&mut writer, &buf[..n]).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_http_header_and_body() {
        let mut probe = Probe::default();
        assert!(!probe.complete(b"GE", 1).unwrap());
        assert!(
            !probe
                .complete(b"T / HTTP/1.1\r\nhOsT: api.Chat", 1)
                .unwrap()
        );
        assert!(probe.complete(b"GPT.com.:443\r\n\r\n", 1).is_err());
        assert!(
            Probe::default()
                .complete(b"POST / HTTP/1.1\r\nHost: mychatgpt.com\r\n\r\n\xff", 1)
                .unwrap()
        );
        assert!(
            Probe::default()
                .complete(b"GET / HTTP/1.1\nHost: netflix.com\n\n", 2)
                .is_err()
        );
        assert!(Probe::default().complete(b"ordinary data", 3).unwrap());
    }
    #[test]
    fn fragmented_client_hello() {
        use rustls::{ClientConfig, ClientConnection, RootCertStore};
        // Use the same provider as the other test clients to generate a local ClientHello.
        #[allow(deprecated)]
        let cfg = ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
        let mut client =
            ClientConnection::new(cfg.into(), "chatgpt.com".try_into().unwrap()).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let mut probe = Probe::default();
        for part in hello[..hello.len() - 1].chunks(1) {
            assert!(!probe.complete(part, 1).unwrap());
        }
        assert!(probe.complete(&hello[hello.len() - 1..], 1).is_err());
        assert!(Probe::default().complete(&hello, 2).unwrap());
    }
}
