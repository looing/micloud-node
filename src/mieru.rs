//! Mieru v3 over a TCP underlay. Each authenticated stream carries independent
//! SOCKS requests. A session can never change its account or reuse a destination's decision.
use crate::{
    accounting::Session,
    inbound, outbound,
    policy::{self, Action, Network, User},
    runtime::Endpoint,
};
use anyhow::{Context, Result, bail, ensure};
use anytls::BoxTransport;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

const SETUP: Duration = Duration::from_secs(12);
const IDLE: Duration = Duration::from_secs(180);
const OPEN: u8 = 2;
const OPENED: u8 = 3;
const CLOSE: u8 = 4;
const CLOSED: u8 = 5;
const DATA: u8 = 6;
const REPLY: u8 = 7;
const ACK: u8 = 8;

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn hint(name: &str, nonce: &[u8; 24]) -> [u8; 4] {
    let hash = Sha256::new()
        .chain_update(name)
        .chain_update(&nonce[..16])
        .finalize();
    hash[..4].try_into().unwrap()
}

fn cipher(name: &str, time: u64) -> XChaCha20Poly1305 {
    let password = Sha256::new()
        .chain_update(name)
        .chain_update([0])
        .chain_update(name)
        .finalize();
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        64.try_into().unwrap(),
        &Sha256::digest(time.to_be_bytes()),
        &password,
        &mut key,
    );
    XChaCha20Poly1305::new((&key).into())
}
fn remember(nonce: [u8; 24]) -> Result<()> {
    static SEEN: LazyLock<Mutex<HashMap<[u8; 24], Instant>>> = LazyLock::new(Default::default);
    let mut seen = SEEN.lock().unwrap();
    if seen.len().is_multiple_of(512) {
        seen.retain(|_, at| at.elapsed() < Duration::from_secs(241));
    }
    ensure!(
        seen.len() < 65536 && !seen.contains_key(&nonce),
        "repeated Mieru login or cache full"
    );
    seen.insert(nonce, Instant::now());
    Ok(())
}
struct Direction {
    key: XChaCha20Poly1305,
    nonce: [u8; 24],
}
impl Direction {
    fn next(&mut self) -> [u8; 24] {
        let current = self.nonce;
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        current
    }
    fn open(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next();
        self.key
            .decrypt((&nonce).into(), buf)
            .map_err(|_| anyhow::anyhow!("invalid Mieru record"))
    }
    fn seal(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next();
        self.key
            .encrypt((&nonce).into(), buf)
            .map_err(|_| anyhow::anyhow!("could not seal Mieru record"))
    }
}
struct Frame {
    kind: u8,
    id: u32,
    seq: u32,
    body: Vec<u8>,
}
impl Frame {
    fn new(kind: u8, id: u32, seq: u32) -> Self {
        Self {
            kind,
            id,
            seq,
            body: Vec::new(),
        }
    }
    async fn read(
        header: &[u8],
        reader: &mut (impl AsyncRead + Unpin),
        rx: &mut Direction,
    ) -> Result<Self> {
        ensure!(header.len() == 32, "invalid record");
        let minute = u32::from_be_bytes(header[2..6].try_into()?);
        ensure!(
            minute.abs_diff((seconds() / 60) as u32) <= 1,
            "expired Mieru record"
        );
        let kind = header[0];
        let id = u32::from_be_bytes(header[6..10].try_into()?);
        let seq = u32::from_be_bytes(header[10..14].try_into()?);
        let (start, prefix, suffix) = match kind {
            OPEN | CLOSE | CLOSED => (15, 0, header[17]),
            DATA | ACK => (22, header[21], header[24]),
            _ => bail!("unsupported Mieru frame"),
        };
        let len = u16::from_be_bytes(header[start..start + 2].try_into()?) as usize;
        ensure!(kind == DATA || len <= 1024, "invalid control frame");
        let mut pad = [0; 255];
        reader.read_exact(&mut pad[..prefix as usize]).await?;
        let mut frame = Self::new(kind, id, seq);
        if len != 0 {
            let mut buf = vec![0; len + 16];
            reader.read_exact(&mut buf).await?;
            frame.body = rx.open(&buf)?;
        }
        reader.read_exact(&mut pad[..suffix as usize]).await?;
        Ok(frame)
    }
    async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        tx: &mut Direction,
    ) -> Result<()> {
        let mut header = [0; 32];
        header[0] = self.kind;
        header[2..6].copy_from_slice(&((seconds() / 60) as u32).to_be_bytes());
        header[6..10].copy_from_slice(&self.id.to_be_bytes());
        header[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if self.kind == REPLY {
            header[18..20].copy_from_slice(&128u16.to_be_bytes());
            header[22..24].copy_from_slice(&(self.body.len() as u16).to_be_bytes());
        }
        let mut wire = tx.seal(&header)?;
        if !self.body.is_empty() {
            wire.extend_from_slice(&tx.seal(&self.body)?);
        }
        writer.write_all(&wire).await?;
        Ok(())
    }
}

pub(crate) struct Request {
    first: Frame,
    rx: Direction,
}
pub(crate) async fn authenticate(
    io: &mut BoxTransport,
    ep: &Endpoint,
) -> Result<(Arc<User>, Request)> {
    let mut nonce = [0; 24];
    io.read_exact(&mut nonce).await?;
    let mut data = [0; 48];
    io.read_exact(&mut data).await?;
    let epoch = (seconds() + 60) / 120 * 120;
    for user in ep.accounts.by_id.values() {
        // A hint only selects candidate identities. It never authorizes a session.
        if hint(&user.uuid, &nonce) != nonce[20..] {
            continue;
        }
        for time in [epoch, epoch.saturating_sub(120), epoch + 120] {
            let mut rx = Direction {
                key: cipher(&user.uuid, time),
                nonce,
            };
            if let Ok(header) = rx.open(&data) {
                let first = Frame::read(&header, io, &mut rx).await?;
                ensure!(
                    first.kind == OPEN && first.seq == 0,
                    "expected Mieru session"
                );
                remember(nonce)?;
                return Ok((user.clone(), Request { first, rx }));
            }
        }
    }
    bail!("Mieru authentication failed")
}
impl Request {
    pub(crate) async fn serve(
        self,
        io: BoxTransport,
        ep: Arc<crate::runtime::Active>,
        user: Arc<User>,
        session: Arc<Session>,
    ) -> Result<()> {
        let (mut reader, mut writer) = tokio::io::split(io);
        let (output, mut outgoing) = mpsc::channel::<Frame>(32);
        let mut rx = self.rx;
        let mut nonce = [0; 24];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
        let tag = hint(&user.uuid, &nonce);
        nonce[20..].copy_from_slice(&tag);
        let mut tx = Direction {
            key: rx.key.clone(),
            nonce,
        };
        let send = async {
            writer.write_all(&nonce).await?;
            while let Some(f) = outgoing.recv().await {
                timeout(IDLE, f.write(&mut writer, &mut tx)).await??
            }
            Ok::<_, anyhow::Error>(())
        };
        let receive = async {
            let mut clients = HashMap::<u32, (u32, DuplexStream, tokio::task::AbortHandle)>::new();
            let mut streams = JoinSet::new();
            let mut frame = self.first;
            loop {
                while let Some(Ok(id)) = streams.try_join_next() {
                    if clients
                        .get(&id)
                        .is_some_and(|(_, _, handle)| handle.is_finished())
                    {
                        clients.remove(&id);
                    }
                }
                let id = frame.id;
                match frame.kind {
                    OPEN => {
                        ensure!(
                            frame.seq == 0 && !clients.contains_key(&id) && clients.len() < 256,
                            "invalid session open"
                        );
                        output.send(Frame::new(OPENED, id, 0)).await?;
                        let (mut client, server) = tokio::io::duplex(8192);
                        client.write_all(&frame.body).await?;
                        let (sender, ep, session, user) =
                            (output.clone(), ep.clone(), session.clone(), user.clone());
                        let handle = streams.spawn(async move {
                            let _ = serve_one(id, server, &sender, &ep, &user, &session).await;
                            let _ = sender.send(Frame::new(CLOSE, id, 0)).await;
                            id
                        });
                        clients.insert(id, (1, client, handle));
                    }
                    DATA => {
                        if let Some((seq, client, _)) = clients.get_mut(&id) {
                            ensure!(*seq == frame.seq, "invalid stream order");
                            *seq = seq.wrapping_add(1);
                            if timeout(IDLE, client.write_all(&frame.body)).await?.is_err() {
                                clients.remove(&id);
                            }
                        }
                    }
                    CLOSE | CLOSED => {
                        if let Some((_, _, handle)) = clients.remove(&id) {
                            handle.abort()
                        }
                        if frame.kind == CLOSE {
                            output.send(Frame::new(CLOSED, id, frame.seq)).await?;
                        }
                    }
                    ACK => {}
                    _ => bail!("unexpected frame"),
                }
                frame = timeout(IDLE, async {
                    let mut ciphertext = [0; 48];
                    reader.read_exact(&mut ciphertext).await?;
                    let header = rx.open(&ciphertext)?;
                    Frame::read(&header, &mut reader, &mut rx).await
                })
                .await??;
            }
        };
        tokio::select! {r=send=>r,r=receive=>r}
    }
}

async fn serve_one(
    id: u32,
    mut input: DuplexStream,
    sender: &mpsc::Sender<Frame>,
    ep: &crate::runtime::Active,
    user: &User,
    session: &Session,
) -> Result<()> {
    let (cmd, host, port) = timeout(SETUP, async {
        ensure!(input.read_u8().await? == 5, "expected SOCKS");
        let cmd = input.read_u8().await?;
        ensure!(
            (cmd == 1 || cmd == 3) && input.read_u8().await? == 0,
            "invalid command"
        );
        let (host, port) = inbound::target(&mut input, false).await?;
        Ok::<_, anyhow::Error>((cmd, host, port))
    })
    .await??;
    let mut seq = 1;
    let mut response = Frame::new(REPLY, id, seq);
    response.body = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let remote = if cmd == 1 {
        let action = policy::decide(&ep.config.group_routes, user, &host, Network::Tcp);
        match outbound::tcp(action, &host, port, &ep.config.private_targets).await {
            Ok(conn) => Some(conn),
            Err(err) => {
                response.body[1] = 2;
                sender.send(response).await?;
                return Err(err);
            }
        }
    } else {
        None
    };
    sender.send(response).await?;
    if let Some(socket) = remote {
        let (mut rd, wr) = socket.into_split();
        let download = async {
            let mut buf = vec![0; 8192];
            loop {
                let n = rd.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, anyhow::Error>(());
                }
                session.pace(1, n).await;
                seq = seq.wrapping_add(1);
                sender
                    .send(Frame {
                        kind: REPLY,
                        id,
                        seq,
                        body: buf[..n].to_vec(),
                    })
                    .await?;
                session.record(1, n);
            }
        };
        tokio::select! {
            r=inbound::transfer(input,wr,session,0)=>r,
            r=download=>r,
        }
    } else {
        let mut buf = vec![0; 65535];
        loop {
            ensure!(
                timeout(IDLE, input.read_u8()).await?? == 0,
                "bad packet prefix"
            );
            let len = input.read_u16().await? as usize;
            input.read_exact(&mut buf[..len]).await?;
            ensure!(
                input.read_u8().await? == 255 && len >= 3 && buf[..3] == [0; 3],
                "bad UDP frame"
            );
            let mut payload = &buf[3..len];
            let (host, port) = inbound::target(&mut payload, false).await?;
            let action = policy::decide(&ep.config.group_routes, user, &host, Network::Udp);
            ensure!(!matches!(action, Action::Reject), "denied");
            let peer = tokio::net::lookup_host((host.as_str(), port))
                .await?
                .next()
                .context("no UDP target")?;
            let socket = outbound::udp(action, peer, &ep.config.private_targets).await?;
            session.pace(0, payload.len()).await;
            session.record(0, socket.send(payload).await?);
            let mut body = vec![0; 6];
            match peer.ip() {
                std::net::IpAddr::V4(ip) => {
                    body.push(1);
                    body.extend_from_slice(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    body.push(4);
                    body.extend_from_slice(&ip.octets());
                }
            }
            body.extend_from_slice(&port.to_be_bytes());
            let n = timeout(SETUP, socket.recv(&mut buf[..65507])).await??;
            session.pace(1, n).await;
            body.extend_from_slice(&buf[..n]);
            let size = u16::try_from(body.len() - 3)?;
            body[1..3].copy_from_slice(&size.to_be_bytes());
            body.push(255);
            for chunk in body.chunks(8192) {
                seq = seq.wrapping_add(1);
                sender
                    .send(Frame {
                        kind: REPLY,
                        id,
                        seq,
                        body: chunk.to_vec(),
                    })
                    .await?;
            }
            session.record(1, n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn record_and_replay() {
        let mut rx = Direction {
            key: cipher("test", 120),
            nonce: [255; 24],
        };
        rx.nonce[0] = 0;
        let mut tx = Direction {
            key: rx.key.clone(),
            nonce: rx.nonce,
        };
        let good = tx.seal(b"data").unwrap();
        assert_eq!(rx.open(&good).unwrap(), b"data");
        assert_eq!(rx.nonce[0], 1);
        assert!(rx.open(&good).is_err());
        let mut nonce = [0; 24];
        SystemRandom::new().fill(&mut nonce).unwrap();
        remember(nonce).unwrap();
        assert!(remember(nonce).is_err());
    }
}
