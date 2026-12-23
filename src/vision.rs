//! Framing shared by Vision TCP and Mux. No background tasks outlive the session.
use crate::reality::{Switch, server_suite};
use anytls::BoxTransport;
use bytes::Bytes;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncReadExt, AsyncWrite};
use tokio_util::io::StreamReader;

pub(crate) fn wrap(
    io: BoxTransport,
    id: uuid::Uuid,
    switch: Arc<Switch>,
    encrypted: bool,
) -> BoxTransport {
    let (rd, wr) = tokio::io::split(io);
    let tls = Arc::new(AtomicBool::new(false));
    let seen = tls.clone();
    let read = switch.read.clone();
    let stream = futures_util::stream::try_unfold(
        (rd, true, true),
        move |(mut rd, mut first, mut padded)| {
            let read = read.clone();
            let seen = seen.clone();
            async move {
                loop {
                    if !padded {
                        let mut buf = bytes::BytesMut::with_capacity(16384);
                        if rd.read_buf(&mut buf).await? == 0 {
                            return Ok::<_, io::Error>(None);
                        }
                        return Ok(Some((buf.freeze(), (rd, false, false))));
                    }
                    if first {
                        let mut header = [0u8; 16];
                        rd.read_exact(&mut header).await?;
                        if header != *id.as_bytes() {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        first = false;
                    }
                    let mut h = [0; 5];
                    rd.read_exact(&mut h).await?;
                    if h[0] > 2 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let len = u16::from_be_bytes([h[1], h[2]]) as usize;
                    let padding = u16::from_be_bytes([h[3], h[4]]) as usize;
                    let mut data = vec![0; len];
                    rd.read_exact(&mut data).await?;
                    if padding > 0 {
                        let n = tokio::io::copy(
                            &mut (&mut rd).take(padding as u64),
                            &mut tokio::io::sink(),
                        )
                        .await?;
                        if n != padding as u64 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                    }
                    if data.starts_with(&[22, 3]) && data.get(5) == Some(&1) {
                        seen.store(true, Ordering::Release)
                    }
                    if h[0] != 0 {
                        padded = false;
                        read.store(h[0] == 2, Ordering::Release);
                    }
                    if !data.is_empty() {
                        return Ok(Some((Bytes::from(data), (rd, first, padded))));
                    }
                }
            }
        },
    );
    let writer = Writer {
        inner: wr,
        id: Some(id),
        switch,
        tls,
        encrypted,
        pending: Vec::new(),
        offset: 0,
        padding: true,
        transition: false,
        hello: Vec::new(),
        tls13: false,
        remaining: 8,
    };
    Box::new(tokio::io::join(StreamReader::new(Box::pin(stream)), writer))
}

struct Writer<W> {
    inner: W,
    id: Option<uuid::Uuid>,
    switch: Arc<Switch>,
    tls: Arc<AtomicBool>,
    encrypted: bool,
    pending: Vec<u8>,
    offset: usize,
    padding: bool,
    transition: bool,
    hello: Vec<u8>,
    tls13: bool,
    remaining: usize,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        if self.transition {
            // All encrypted bytes, including the mode-2 frame, must be on the
            // wire before a raw write is allowed to reach the socket.
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.switch.write.store(true, Ordering::Release);
            self.transition = false;
        }
        self.offset = 0;
        self.pending.clear();
        Poll::Ready(Ok(()))
    }
    fn mode(&mut self, data: &[u8]) -> u8 {
        // The encryption codec has its own record boundary. Keep its outer TLS intact.
        if self.encrypted {
            return 1;
        }
        self.remaining = self.remaining.saturating_sub(1);
        if !self.tls13
            && self.hello.len() < 16389
            && (!self.hello.is_empty() || data.first() == Some(&22))
        {
            self.hello.extend_from_slice(data);
            if self.hello.len() >= 5 {
                let h = &self.hello;
                let n = u16::from_be_bytes([h[3], h[4]]) as usize;
                if h[0] != 22 || n > 16384 {
                    return 1;
                }
                if h.len() >= 5 + n {
                    self.tls13 = matches!(server_suite(&h[5..5 + n]), Some(0x1301..=0x1304));
                    self.hello.clear();
                    self.tls.store(true, Ordering::Release);
                }
            }
        }
        if data.len() > 6 && data.starts_with(&[23, 3, 3]) && self.tls.load(Ordering::Acquire) {
            return if self.tls13 { 2 } else { 1 };
        }
        if self.remaining <= 1 { 1 } else { 0 }
    }
}
impl<W: AsyncWrite + Unpin> AsyncWrite for Writer<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        if !self.padding || data.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, data);
        }
        let n = data.len().min(8192);
        let mode = self.mode(&data[..n]);
        let mut random = [0; 2];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
            .map_err(|_| io::Error::other("padding entropy"))?;
        let pad = if self.encrypted {
            0
        } else if n < 900 && self.tls.load(Ordering::Acquire) {
            900 - n + u16::from_be_bytes(random) as usize % 500
        } else {
            random[0] as usize
        };
        if let Some(id) = self.id.take() {
            self.pending.extend_from_slice(id.as_bytes())
        }
        self.pending.push(mode);
        self.pending.extend_from_slice(&(n as u16).to_be_bytes());
        self.pending.extend_from_slice(&(pad as u16).to_be_bytes());
        self.pending.extend_from_slice(&data[..n]);
        let end = self.pending.len() + pad;
        self.pending.resize(end, 0);
        self.padding = mode == 0;
        self.transition = mode == 2;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    async fn read_frame(rd: &mut tokio::io::DuplexStream) -> (u8, Vec<u8>) {
        let mode = rd.read_u8().await.unwrap();
        let n = rd.read_u16().await.unwrap() as usize;
        let pad = rd.read_u16().await.unwrap() as usize;
        let mut data = vec![0; n + pad];
        rd.read_exact(&mut data).await.unwrap();
        data.truncate(n);
        (mode, data)
    }
    #[tokio::test]
    async fn direction_changes_only_after_final_frame_flush() {
        for (version, expected) in [(4, 2), (3, 1)] {
            let (mut peer, wire) = tokio::io::duplex(32768);
            let switch = Arc::<Switch>::default();
            let id = uuid::Uuid::new_v4();
            let mut io = wrap(Box::new(wire), id, switch.clone(), false);
            let mut hello = vec![22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
            hello.extend([0; 32]);
            hello.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, version]);
            io.write_all(&hello[..11]).await.unwrap();
            io.write_all(&hello[11..]).await.unwrap();
            io.flush().await.unwrap();
            let mut uuid = [0; 16];
            peer.read_exact(&mut uuid).await.unwrap();
            assert_eq!(uuid, *id.as_bytes());
            assert_eq!(read_frame(&mut peer).await, (0, hello[..11].to_vec()));
            assert_eq!(read_frame(&mut peer).await, (0, hello[11..].to_vec()));
            let app = [23, 3, 3, 0, 3, 1, 2, 3];
            io.write_all(&app).await.unwrap();
            assert!(!switch.write.load(Ordering::Acquire));
            io.flush().await.unwrap();
            assert_eq!(read_frame(&mut peer).await, (expected, app.to_vec()));
            assert_eq!(switch.write.load(Ordering::Acquire), expected == 2);
            assert!(!switch.read.load(Ordering::Acquire));
            peer.write_all(&uuid).await.unwrap();
            peer.write_all(&[2, 0, 2, 0, 1, 1, 2, 0, 3, 4])
                .await
                .unwrap();
            let mut read = [0; 4];
            io.read_exact(&mut read).await.unwrap();
            assert_eq!(read, [1, 2, 3, 4]);
            assert!(switch.read.load(Ordering::Acquire));
        }
    }
    #[tokio::test]
    async fn truncated_padding_never_switches_transport() {
        let (mut peer, wire) = tokio::io::duplex(1024);
        let switch = Arc::<Switch>::default();
        let id = uuid::Uuid::new_v4();
        let mut io = wrap(Box::new(wire), id, switch.clone(), false);
        peer.write_all(id.as_bytes()).await.unwrap();
        peer.write_all(&[2, 0, 1, 0, 4, b'x', 0]).await.unwrap();
        peer.shutdown().await.unwrap();
        assert!(io.read_u8().await.is_err());
        assert!(!switch.read.load(Ordering::Acquire));
    }
}
