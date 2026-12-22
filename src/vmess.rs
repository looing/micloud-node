//! VMess AEAD. Legacy alter-IDs and unauthenticated payload ciphers are not negotiated.
use crate::{
    accounting::Session,
    inbound::target,
    outbound,
    policy::{self, Action, Network, User},
    runtime::Endpoint,
};
use aes::{
    Aes128Dec,
    cipher::{BlockDecrypt, KeyInit},
};
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, AeadInPlace, Payload},
};
use anyhow::{Context, Result, ensure};
use anytls::BoxTransport;
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest, Sha256};
use sha3::{
    Shake128, Shake128Reader,
    digest::{ExtendableOutput, XofReader},
};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// VMess uses nested HMAC, where the parent MAC is the hash function of its child.
fn kdf(data: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let Some((&label, parent)) = path.split_last() else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
        mac.update(data);
        return mac.finalize().into_bytes().into();
    };
    debug_assert!(label.len() <= 64);
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (i, v) in label.iter().enumerate() {
        inner[i] ^= v;
        outer[i] ^= v;
    }
    let digest = kdf(&[&inner[..], data].concat(), parent);
    kdf(&[&outer[..], &digest[..]].concat(), parent)
}

pub(crate) struct Identity {
    uid: u64,
    cmd: [u8; 16],
    auth: Aes128Dec,
}
impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.uid == other.uid && self.cmd == other.cmd
    }
}
impl Identity {
    pub fn new(user: &User) -> Result<Self> {
        let id = uuid::Uuid::parse_str(&user.uuid)?;
        let cmd: [u8; 16] = Md5::new()
            .chain_update(id.as_bytes())
            .chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
            .finalize()
            .into();
        let auth = Aes128Dec::new_from_slice(&kdf(&cmd, &[b"AES Auth ID Encryption"])[..16])?;
        Ok(Self {
            uid: user.id,
            cmd,
            auth,
        })
    }
    fn matches(&self, auth: [u8; 16], now: u64) -> bool {
        let mut block = auth.into();
        self.auth.decrypt_block(&mut block);
        let time = u64::from_be_bytes(block[..8].try_into().unwrap());
        now.abs_diff(time) <= 120 && crc32fast::hash(&block[..12]).to_be_bytes() == block[12..]
    }
}

fn remember(auth: [u8; 16]) -> Result<()> {
    static SEEN: LazyLock<Mutex<HashMap<[u8; 16], Instant>>> = LazyLock::new(Default::default);
    let mut seen = SEEN.lock().unwrap();
    let now = Instant::now();
    if seen.len() >= 131072 || (seen.len().is_multiple_of(512) && !seen.is_empty()) {
        seen.retain(|_, t| now.duration_since(*t) < Duration::from_secs(241));
    }
    ensure!(
        seen.len() < 131072 && !seen.contains_key(&auth),
        "replayed or full"
    );
    seen.insert(auth, now);
    Ok(())
}

pub(crate) async fn authenticate(
    io: &mut BoxTransport,
    ep: &Endpoint,
) -> Result<(Arc<User>, Request)> {
    let mut auth = [0; 16];
    let mut size = [0; 18];
    let mut random = [0; 8];
    io.read_exact(&mut auth).await?;
    io.read_exact(&mut size).await?;
    io.read_exact(&mut random).await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let account = ep
        .accounts
        .vmess
        .iter()
        .find(|id| id.matches(auth, now))
        .context("invalid VMess identity")?;
    let open = |data: &[u8], key: &[u8], iv: &[u8]| -> Result<Vec<u8>> {
        let derive = |label: &[u8]| kdf(&account.cmd, &[label, &auth, &random]);
        Aes128Gcm::new_from_slice(&derive(key)[..16])?
            .decrypt(
                (&derive(iv)[..12]).into(),
                Payload {
                    msg: data,
                    aad: &auth,
                },
            )
            .map_err(|_| anyhow::anyhow!("invalid header authentication"))
    };
    let size = open(
        &size,
        b"VMess Header AEAD Key_Length",
        b"VMess Header AEAD Nonce_Length",
    )?;
    let len = u16::from_be_bytes(size[..].try_into()?) as usize;
    ensure!((46..=512).contains(&len), "bad header length");
    let mut data = vec![0; len + 16];
    io.read_exact(&mut data).await?;
    let header = open(&data, b"VMess Header AEAD Key", b"VMess Header AEAD Nonce")?;
    let check = header[..len - 4].iter().fold(2166136261u32, |acc, v| {
        (acc ^ *v as u32).wrapping_mul(16777619)
    });
    ensure!(
        header[0] == 1 && check.to_be_bytes() == header[len - 4..],
        "invalid VMess header"
    );
    let method = header[35] & 15;
    let option = header[34];
    ensure!(
        (method == 3 || method == 4) && option & 1 != 0 && option & !13 == 0,
        "unsupported VMess options"
    );
    let network = match header[37] {
        1 => Network::Tcp,
        2 => Network::Udp,
        _ => anyhow::bail!("unsupported command"),
    };
    let mut address = &header[38..];
    let (host, port) = target(&mut address, true).await?;
    ensure!(
        address.len() == (header[35] >> 4) as usize + 4,
        "bad header padding"
    );
    remember(auth)?;
    let iv = &header[1..17];
    let key = &header[17..33];
    let resp_key = &Sha256::digest(key)[..16];
    let resp_iv = &Sha256::digest(iv)[..16];
    let seal = |data: &[u8], k: &[u8], v: &[u8]| -> Result<Vec<u8>> {
        Aes128Gcm::new_from_slice(&kdf(resp_key, &[k])[..16])?
            .encrypt((&kdf(resp_iv, &[v])[..12]).into(), data)
            .map_err(|_| anyhow::anyhow!("response encoding"))
    };
    let mut response = seal(
        &[0, 4],
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
    )?;
    response.extend(seal(
        &[header[33], 0, 0, 0],
        b"AEAD Resp Header Key",
        b"AEAD Resp Header IV",
    )?);
    Ok((
        ep.accounts.by_id[&account.uid].clone(),
        Request {
            host,
            port,
            network,
            response,
            up: Frames::new(key, iv, method, option)?,
            down: Frames::new(resp_key, resp_iv, method, option)?,
        },
    ))
}

pub(crate) struct Request {
    host: String,
    port: u16,
    network: Network,
    response: Vec<u8>,
    up: Frames,
    down: Frames,
}

enum Cipher {
    Aes(Box<Aes128Gcm>),
    Chacha(ChaCha20Poly1305),
}
struct Frames {
    cipher: Cipher,
    nonce: [u8; 12],
    seq: u32,
    mask: Shake128Reader,
    option: u8,
}
impl Frames {
    fn new(key: &[u8], iv: &[u8], method: u8, option: u8) -> Result<Self> {
        let cipher = if method == 3 {
            Cipher::Aes(Box::new(Aes128Gcm::new_from_slice(key)?))
        } else {
            let a = Md5::digest(key);
            let b = Md5::digest(a);
            Cipher::Chacha(ChaCha20Poly1305::new_from_slice(&[a, b].concat())?)
        };
        let mut shake = Shake128::default();
        sha3::digest::Update::update(&mut shake, iv);
        Ok(Self {
            cipher,
            nonce: iv[..12].try_into()?,
            seq: 0,
            mask: shake.finalize_xof(),
            option,
        })
    }
    fn advance(&mut self) -> Result<(usize, u16)> {
        let seq = u16::try_from(self.seq).context("VMess frame limit")?;
        self.nonce[..2].copy_from_slice(&seq.to_be_bytes());
        self.seq += 1;
        let mut next = || {
            let mut b = [0; 2];
            self.mask.read(&mut b);
            u16::from_be_bytes(b)
        };
        let padding = if self.option & 8 != 0 {
            next() as usize % 64
        } else {
            0
        };
        let mask = if self.option & 4 != 0 { next() } else { 0 };
        Ok((padding, mask))
    }
    async fn read(&mut self, io: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
        let (padding, mask) = self.advance()?;
        let len = (io.read_u16().await? ^ mask) as usize;
        ensure!(
            (padding + 16..=16512).contains(&len),
            "invalid frame length"
        );
        let mut data = vec![0; len];
        io.read_exact(&mut data).await?;
        data.truncate(len - padding);
        match &self.cipher {
            Cipher::Aes(c) => c.decrypt_in_place((&self.nonce).into(), b"", &mut data),
            Cipher::Chacha(c) => c.decrypt_in_place((&self.nonce).into(), b"", &mut data),
        }
        .map_err(|_| anyhow::anyhow!("invalid payload"))?;
        Ok(data)
    }
    async fn write(&mut self, io: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
        let (padding, mask) = self.advance()?;
        let mut packet = data.to_vec();
        match &self.cipher {
            Cipher::Aes(c) => c.encrypt_in_place((&self.nonce).into(), b"", &mut packet),
            Cipher::Chacha(c) => c.encrypt_in_place((&self.nonce).into(), b"", &mut packet),
        }
        .map_err(|_| anyhow::anyhow!("payload encoding"))?;
        let size = packet.len() + padding;
        while packet.len() < size {
            packet.extend(uuid::Uuid::new_v4().as_bytes())
        }
        io.write_u16((size as u16) ^ mask).await?;
        io.write_all(&packet[..size]).await?;
        io.flush().await?;
        Ok(())
    }
}

impl Request {
    pub async fn serve(
        mut self,
        mut io: BoxTransport,
        ep: &crate::runtime::Active,
        user: &User,
        session: &Session,
    ) -> Result<()> {
        let action = policy::decide(&ep.config.group_routes, user, &self.host, self.network);
        ensure!(!matches!(action, Action::Reject), "denied");
        io.write_all(&self.response).await?;
        let (mut read, mut write) = tokio::io::split(io);
        if self.network == Network::Udp {
            let dest = tokio::net::lookup_host((self.host.as_str(), self.port))
                .await?
                .next()
                .context("no address")?;
            let sock = outbound::udp(action, dest, &ep.config.private_targets).await?;
            let upload = async {
                loop {
                    let data = self.up.read(&mut read).await?;
                    if data.is_empty() {
                        return Ok::<_, anyhow::Error>(());
                    }
                    session.pace(0, data.len()).await;
                    session.record(0, sock.send(&data).await?);
                }
            };
            let download = async {
                let mut buf = vec![0; 16384];
                loop {
                    let n = tokio::time::timeout(Duration::from_secs(90), sock.recv(&mut buf))
                        .await??;
                    session.pace(1, n).await;
                    self.down.write(&mut write, &buf[..n]).await?;
                    session.record(1, n);
                }
            };
            return tokio::select! {r=upload=>r,r=download=>r};
        }
        let remote =
            outbound::tcp(action, &self.host, self.port, &ep.config.private_targets).await?;
        let (mut rd, mut wr) = remote.into_split();
        let upload = async {
            let mut checked = crate::inspect::Upload::new(session);
            loop {
                let bytes = self.up.read(&mut read).await?;
                if bytes.is_empty() {
                    wr.shutdown().await?;
                    return Ok::<_, anyhow::Error>(());
                }
                checked.send(&mut wr, &bytes).await?;
            }
        };
        let download = async {
            let mut buf = vec![0; 8192];
            loop {
                let n = rd.read(&mut buf).await?;
                session.pace(1, n).await;
                self.down.write(&mut write, &buf[..n]).await?;
                session.record(1, n);
                if n == 0 {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn replay() {
        let auth = *uuid::Uuid::new_v4().as_bytes();
        super::remember(auth).unwrap();
        assert!(super::remember(auth).is_err());
    }
}
