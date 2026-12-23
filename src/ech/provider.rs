//! Adapter for the same ring primitives as rustls. ECH itself uses the
//! Rust hpke crate. No session tickets, client auth, or early data.
use super::{Entry, X25519};
use hpke::{
    Deserializable, Kem, OpModeR,
    aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305},
    kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf},
};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::sync::Arc;
use verilith_tls::crypto::{AeadKey, HpKey, Provider};
use verilith_x509::{AlgId, Spki, Time};

#[derive(Clone)]
pub(super) struct Crypto {
    pub key: Arc<dyn rustls::sign::SigningKey>,
    pub entries: Arc<Vec<Entry>>,
}
pub(super) struct Key(LessSafeKey);
pub(super) struct Hp(aead::quic::HeaderProtectionKey);
impl HpKey for Hp {
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        self.0.new_mask(sample).expect("QUIC sample")
    }
}
impl AeadKey for Key {
    fn seal_in_place(&self, n: &[u8; 12], aad: &[u8; 5], buf: &mut Vec<u8>, start: usize) {
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*n),
                Aad::from(aad),
                &mut buf[start..],
            )
            .expect("TLS record");
        buf.extend_from_slice(tag.as_ref());
    }
    fn open_in_place(&self, n: &[u8; 12], aad: &[u8; 5], buf: &mut [u8]) -> Option<usize> {
        self.0
            .open_in_place(Nonce::assume_unique_for_key(*n), Aad::from(aad), buf)
            .ok()
            .map(|b| b.len())
    }
    fn seal_after(&self, n: &[u8; 12], buf: &mut Vec<u8>, aad_start: usize, start: usize) {
        let (head, body) = buf.split_at_mut(start);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*n),
                Aad::from(&head[aad_start..]),
                body,
            )
            .expect("QUIC record");
        buf.extend_from_slice(tag.as_ref());
    }
    fn open_after(&self, n: &[u8; 12], buf: &mut [u8], start: usize) -> Option<usize> {
        let (head, body) = buf.split_at_mut(start);
        self.0
            .open_in_place(Nonce::assume_unique_for_key(*n), Aad::from(head), body)
            .ok()
            .map(|b| b.len())
    }
}

fn open<A: Aead, K: Kdf>(entry: &Entry, enc: &[u8], aad: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let encapsulated = <X25519 as Kem>::EncappedKey::from_bytes(enc).ok()?;
    let mut ctx = hpke::setup_receiver::<A, K, X25519>(
        &OpModeR::Base,
        &entry.key,
        &encapsulated,
        &entry.info,
    )
    .ok()?;
    ctx.open(payload, aad).ok()
}
fn decrypt<K: Kdf>(
    entry: &Entry,
    aead: u16,
    enc: &[u8],
    aad: &[u8],
    payload: &[u8],
) -> Option<Vec<u8>> {
    match aead {
        1 => open::<AesGcm128, K>(entry, enc, aad, payload),
        2 => open::<AesGcm256, K>(entry, enc, aad, payload),
        3 => open::<ChaCha20Poly1305, K>(entry, enc, aad, payload),
        _ => None,
    }
}
impl Provider for Crypto {
    type Key = Key;
    type Hp = Hp;
    fn hp_key(&self, suite: u16, key: &[u8]) -> Hp {
        use aead::quic::*;
        Hp(HeaderProtectionKey::new(
            match suite {
                0x1301 => &AES_128,
                0x1302 => &AES_256,
                0x1303 => &CHACHA20,
                _ => unreachable!(),
            },
            key,
        )
        .expect("QUIC key"))
    }
    fn aead_key(&self, suite: u16, key: &[u8]) -> Key {
        let alg = match suite {
            0x1301 => &aead::AES_128_GCM,
            0x1302 => &aead::AES_256_GCM,
            0x1303 => &aead::CHACHA20_POLY1305,
            _ => unreachable!(),
        };
        Key(LessSafeKey::new(
            UnboundKey::new(alg, key).expect("TLS key"),
        ))
    }
    #[allow(deprecated)]
    fn key_exchange(
        &mut self,
        group: u16,
        peer: &[u8],
        share: &mut Vec<u8>,
        shared: &mut [u8; 64],
    ) -> Option<usize> {
        let g = rustls::crypto::ring::default_provider()
            .kx_groups
            .into_iter()
            .find(|g| u16::from(g.name()) == group)?;
        let k = g.start_and_complete(peer).ok()?;
        let secret = k.secret.secret_bytes();
        shared.get_mut(..secret.len())?.copy_from_slice(secret);
        share.extend_from_slice(&k.pub_key);
        Some(secret.len())
    }
    fn sign(&mut self, scheme: u16, msg: &[u8], out: &mut Vec<u8>) -> bool {
        if let Some(sig) = self
            .key
            .choose_scheme(&[scheme.into()])
            .and_then(|s| s.sign(msg).ok())
        {
            out.extend(sig);
            return true;
        }
        false
    }
    fn random(&mut self, out: &mut [u8; 32]) {
        SystemRandom::new().fill(out).expect("TLS entropy")
    }
    fn tickets(&self) -> bool {
        false
    }
    fn seal_ticket(&mut self, _: &[u8], _: &mut Vec<u8>) -> bool {
        false
    }
    fn open_ticket(&self, _: &[u8], _: &mut Vec<u8>) -> bool {
        false
    }
    fn claim_early(&mut self, _: &[u8], _: &[u8], _: u32, _: u64, _: u32) -> bool {
        false
    }
    fn verify_cert_sig(&self, _: &AlgId, _: &Spki, _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn verify_tls_sig(&self, _: u16, _: &Spki, _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn now(&mut self) -> u64 {
        time::OffsetDateTime::now_utc().unix_timestamp() as u64
    }
    fn now_utc(&mut self) -> Time {
        let t = time::OffsetDateTime::now_utc();
        Time {
            year: t.year() as u16,
            month: t.month() as u8,
            day: t.day(),
            hour: t.hour(),
            minute: t.minute(),
            second: t.second(),
        }
    }
    fn ech_open(
        &mut self,
        id: u8,
        kdf: u16,
        aead: u16,
        enc: &[u8],
        aad: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        let [a, b] = kdf.to_be_bytes();
        let [c, d] = aead.to_be_bytes();
        for key in self
            .entries
            .iter()
            .filter(|k| k.id == id && k.suites.contains(&[a, b, c, d]))
        {
            let bytes = match kdf {
                1 => decrypt::<HkdfSha256>(key, aead, enc, aad, payload),
                2 => decrypt::<HkdfSha384>(key, aead, enc, aad, payload),
                3 => decrypt::<HkdfSha512>(key, aead, enc, aad, payload),
                _ => None,
            };
            if let Some(inner) = bytes {
                *out = inner;
                return true;
            }
        }
        false
    }
}
