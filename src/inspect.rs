//! Inspect only the initial public hostname, before sending any payload.
//! Never rewrite the destination, log payloads or terminate the inner TLS session.
use crate::{
    accounting::Session,
    outbound,
    policy::{self, Action, Network, User, blocked},
    runtime::Active,
};
use anyhow::{Context, Result, bail, ensure};
use std::borrow::Cow;
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;
use tokio::{
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::oneshot,
};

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
    name: Option<String>,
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
                            self.name = sni_sniff::host_name(name.as_bytes());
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
                        let name = host.split(':').next().unwrap_or_default();
                        if let Some(value) = sni_sniff::host_name(name.as_bytes()) {
                            ensure!(
                                self.name.as_ref().is_none_or(|s| s == &value),
                                "ambiguous HTTP Host"
                            );
                            self.name = Some(value);
                        }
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

#[derive(Clone, Copy)]
struct Target<'a> {
    ep: &'a Active,
    user: &'a User,
    host: &'a str,
    port: u16,
}
impl<'a> Target<'a> {
    fn action(&self, name: Option<&str>) -> &'a Action {
        policy::route(
            &self.ep.config.group_routes,
            self.user,
            self.host,
            name,
            Network::Tcp,
        )
    }
    async fn connect(&self, dns: &crate::network::Policy, action: &Action) -> Result<TcpStream> {
        outbound::connect(
            dns,
            action,
            self.host,
            self.port,
            &self.ep.config.private_targets,
        )
        .await
    }
}

pub(crate) struct Remote<'a> {
    target: Target<'a>,
    dns: Arc<crate::network::Policy>,
    ready: Option<TcpStream>,
}
impl<'a> Remote<'a> {
    pub async fn new(ep: &'a Active, user: &'a User, host: &'a str, port: u16) -> Result<Self> {
        let target = Target {
            ep,
            user,
            host,
            port,
        };
        let action = target.action(None);
        ensure!(port != 0 && !matches!(action, Action::Reject), "denied");
        if let Ok(ip) = host.parse() {
            ensure!(
                outbound::permitted(ip, &ep.config.private_targets),
                "private destination"
            );
        }
        let dns = ep.network.current();
        let ready =
            if dns.sniff && (!ep.config.group_routes.is_empty() || user.blocked_services != 0) {
                None
            } else {
                Some(target.connect(&dns, action).await?)
            };
        Ok(Self { target, dns, ready })
    }
    // Both halves run in the existing per-stream task. This also lets framed
    // transports (Vision, VMess) inspect decoded bytes without a second pump.
    pub fn split(
        self,
        session: &'a Session,
    ) -> (impl Future<Output = Result<OwnedReadHalf>> + 'a, Upload<'a>) {
        let Self { target, dns, ready } = self;
        let (reader, writer) = ready.map(TcpStream::into_split).unzip();
        let (request, wait) = oneshot::channel();
        let (result, receive) = oneshot::channel();
        let pending = writer.is_none().then_some(Pending {
            target,
            request,
            receive,
        });
        let probe = (pending.is_some() || session.blocked_services != 0).then(Probe::default);
        let download = async move {
            if let Some(rd) = reader {
                return Ok(rd);
            }
            // Server-first protocols need a bounded wait for initial data.
            let action = match tokio::time::timeout(Duration::from_millis(350), wait).await {
                Ok(v) => v?,
                Err(_) => target.action(None),
            };
            let (rd, wr) = target.connect(&dns, action).await?.into_split();
            ensure!(result.send((action, wr)).is_ok(), "upload closed");
            Ok(rd)
        };
        (
            download,
            Upload {
                session,
                probe,
                pending,
                writer,
            },
        )
    }
}

struct Pending<'a> {
    target: Target<'a>,
    request: oneshot::Sender<&'a Action>,
    receive: oneshot::Receiver<(&'a Action, OwnedWriteHalf)>,
}
pub(crate) struct Upload<'a> {
    session: &'a Session,
    probe: Option<Probe>,
    pending: Option<Pending<'a>>,
    writer: Option<OwnedWriteHalf>,
}
impl Upload<'_> {
    async fn ready(&mut self, name: Option<&str>) -> Result<()> {
        if let Some(p) = self.pending.take() {
            let action = p.target.action(name);
            ensure!(!matches!(action, Action::Reject), "denied");
            let _ = p.request.send(action);
            let (actual, wr) = p.receive.await?;
            ensure!(actual == action, "late domain requires a different route");
            self.writer = Some(wr);
        }
        Ok(())
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        self.ready(None).await?;
        self.writer.as_mut().unwrap().shutdown().await?;
        Ok(())
    }
    fn filter<'b>(&mut self, bytes: &'b [u8]) -> Result<Option<Cow<'b, [u8]>>> {
        let Some(probe) = self.probe.as_mut() else {
            return Ok(Some(Cow::Borrowed(bytes)));
        };
        let old = probe.prefix.len();
        if !probe.complete(bytes, self.session.blocked_services)? {
            return Ok(None);
        }
        let mut initial = std::mem::take(&mut probe.prefix);
        if old == 0 {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        initial.truncate(old);
        initial.extend_from_slice(bytes);
        Ok(Some(Cow::Owned(initial)))
    }
    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(data) = self.filter(bytes)? else {
            return Ok(());
        };
        if let Some(probe) = self.probe.take() {
            self.ready(probe.name.as_deref()).await?;
        }
        let dest = self.writer.as_mut().unwrap();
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

    pub async fn copy(mut self, mut reader: impl tokio::io::AsyncRead + Unpin) -> Result<()> {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                self.shutdown().await?;
                return Ok(());
            }
            self.send(&buf[..n]).await?;
        }
    }
}

/// One logical UDP association. Keep split Initial datagrams until there
/// is a decision, with a small, fixed per-association budget.
#[derive(Default)]
pub(crate) struct Datagrams {
    peer: Option<(String, u16)>,
    socket: Option<Arc<tokio::net::UdpSocket>>,
    initial: Option<sni_sniff::quic::Initial>,
    held: Vec<Vec<u8>>,
    route: Option<Action>,
}
impl Datagrams {
    pub async fn send(
        &mut self,
        ep: &Active,
        user: &User,
        session: &Session,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<Option<Arc<tokio::net::UdpSocket>>> {
        if !self
            .peer
            .as_ref()
            .is_some_and(|(h, p)| h == host && *p == port)
        {
            *self = Self {
                peer: Some((host.into(), port)),
                ..Default::default()
            };
        }
        let dns = ep.network.current();
        let initial =
            dns.sniff && data.len() >= 1200 && data.first().is_some_and(|c| c & 0xc0 == 0xc0);
        let name = if initial || self.initial.is_some() {
            match self.initial.get_or_insert_with(Default::default).push(data) {
                sni_sniff::Sniff::NeedMore => {
                    ensure!(
                        self.held.len() < 8
                            && self.held.iter().map(Vec::len).sum::<usize>() + data.len()
                                <= MAX_PREFIX,
                        "QUIC Initial too large"
                    );
                    self.held.push(data.to_vec());
                    return Ok(None);
                }
                sni_sniff::Sniff::Done(hello) => hello.name,
                sni_sniff::Sniff::NotIt => {
                    ensure!(self.held.is_empty(), "incomplete QUIC Initial");
                    None
                }
            }
        } else {
            None
        };
        self.initial = None;
        if let Some(name) = name.as_deref() {
            ensure!(!blocked(user.blocked_services, name), "service unavailable")
        }
        if self.socket.is_none() || name.is_some() {
            let alias = name.as_deref().filter(|_| dns.sniff);
            let action = policy::route(&ep.config.group_routes, user, host, alias, Network::Udp);
            ensure!(!matches!(action, Action::Reject), "denied");
            if self.route.as_ref() != Some(action) {
                let addresses =
                    tokio::time::timeout(Duration::from_secs(8), dns.lookup(host, port))
                        .await
                        .context(crate::logging::Event::Dns)?
                        .context(crate::logging::Event::Dns)?;
                let mut socket = None;
                for address in addresses.into_iter().take(32) {
                    if let Ok(s) = outbound::udp(action, address, &ep.config.private_targets).await
                    {
                        socket = Some(Arc::new(s));
                        break;
                    }
                }
                ensure!(socket.is_some(), "UDP destination unavailable");
                self.socket = socket;
                self.route = Some(action.clone());
            }
        }
        let sock = self.socket.as_ref().unwrap();
        for bytes in self
            .held
            .drain(..)
            .map(Cow::Owned)
            .chain(std::iter::once(Cow::Borrowed(data)))
        {
            session.pace(0, bytes.len()).await;
            session.record(0, sock.send(&bytes).await?);
        }
        Ok(Some(sock.clone()))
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
