//! VLESS Encryption wraps the byte stream *before* UUID authentication.
//! Share the server's ticket state across connections and account refreshes.
use anyhow::{Context, Result, ensure};
use anytls::BoxTransport;
use rust_xhttp::vless::encryption::{
    EncryptedReader, EncryptionConfig, HandshakeError, HeaderXor, RecordCipher, Server,
};
use std::sync::Arc;
use tokio::{io::AsyncWriteExt, sync::Mutex};

pub(crate) fn build(text: &str) -> Result<Option<Arc<Server>>> {
    if matches!(text, "" | "none") {
        return Ok(None);
    }
    ensure!(text.len() <= 16384, "VLESS decryption too long");
    let cfg = EncryptionConfig::parse(text).context("invalid VLESS decryption")?;
    ensure!(
        cfg.keys.len() <= 8 && (cfg.lifetime_to == 0 || cfg.lifetime_to >= cfg.lifetime_from),
        "invalid VLESS key count or lifetime range"
    );
    ensure!(
        cfg.padding.is_empty(),
        "custom VLESS Encryption padding is unsupported"
    );
    Ok(Some(Server::new(cfg)))
}

pub(crate) async fn accept(
    io: BoxTransport,
    server: &Server,
    direct: Arc<std::sync::atomic::AtomicBool>,
) -> Result<BoxTransport> {
    let (mut rd, wr) = tokio::io::split(io);
    let writer = Mutex::new(wr);
    let hs = server
        .handshake(&mut rd, |data| {
            let writer = &writer;
            async move {
                writer
                    .lock()
                    .await
                    .write_all(&data)
                    .await
                    .map_err(|_| HandshakeError::Send)
            }
        })
        .await?;
    let rd = EncryptedReader::new(rd, hs.decrypt, hs.inbound_xor).with_vision(direct);
    let codec = Records {
        cipher: hs.encrypt,
        xor: hs.outbound_xor,
    };
    let wr = tokio_util::codec::FramedWrite::new(writer.into_inner(), codec);
    Ok(Box::new(tokio::io::join(
        rd,
        tokio_util::io::SinkWriter::new(wr),
    )))
}

// No background pump may read past a Vision boundary or survive revocation.
// Explicit flushes from the caller propagate through all transport layers.
struct Records {
    cipher: RecordCipher,
    xor: Option<HeaderXor>,
}

impl tokio_util::codec::Encoder<&[u8]> for Records {
    type Error = std::io::Error;
    fn encode(&mut self, data: &[u8], buf: &mut bytes::BytesMut) -> std::io::Result<()> {
        for chunk in data.chunks(8192) {
            let mut record = self.cipher.seal(chunk).map_err(std::io::Error::other)?;
            if let Some(xor) = &mut self.xor {
                xor.apply(&mut record).map_err(std::io::Error::other)?;
            }
            buf.extend_from_slice(&record);
        }
        Ok(())
    }
}
