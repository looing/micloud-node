//! HTTP transports share the same authenticated byte-stream handler as TCP.
//! A split upload is scoped to a listener generation, source IP and session id.
use crate::{accounting::Ledger, inbound, runtime::Endpoint};
use anyhow::{Context, Result, bail, ensure};
use anytls::BoxTransport;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{StreamExt, stream};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use rust_xhttp::xhttp::{self, RequestKind};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, WriteHalf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::timeout,
};
use tokio_util::io::{ReaderStream, StreamReader};

type Body = UnsyncBoxBody<Bytes, io::Error>;
type Reply = Response<Body>;
type Key = (IpAddr, String);

enum Upload {
    Packet(u64, Bytes, OwnedSemaphorePermit),
    Body(Body, oneshot::Sender<()>),
}
struct Slot {
    send: mpsc::Sender<Upload>,
    recv: Option<mpsc::Receiver<Upload>>,
    stream: Option<bool>,
}
pub struct Hub {
    pub h3: bool,
    network: String,
    mode: String,
    hosts: Vec<String>,
    path: String,
    max_post: usize,
    backlog: usize,
    pad: (u32, u32),
    padding: xhttp::ResponsePadding,
    sse: bool,
    slots: Mutex<HashMap<Key, Slot>>,
    budget: Arc<Semaphore>,
}

fn range(value: &Value, default: (u32, u32)) -> Result<(u32, u32)> {
    if value.is_null() {
        return Ok(default);
    }
    let text = if let Some(s) = value.as_str() {
        s.to_owned()
    } else {
        value.to_string()
    };
    let (a, b) = text.split_once('-').unwrap_or((&text, &text));
    let (a, b) = (a.parse()?, b.parse()?);
    ensure!(a > 0 && a <= b, "invalid XHTTP range");
    Ok((a, b))
}
fn empty(status: StatusCode) -> Reply {
    let mut r = Response::new(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync());
    *r.status_mut() = status;
    r
}
impl Hub {
    pub fn new(network: &str, s: &Value, h3: bool) -> Result<Self> {
        ensure!(
            s.is_object() || s.is_null() || s.as_array().is_some_and(Vec::is_empty),
            "invalid networkSettings"
        );
        let mode = s["mode"].as_str().unwrap_or("auto");
        let mut path = s["path"]
            .as_str()
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap()
            .to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if network == "xhttp" {
            ensure!(
                matches!(mode, "" | "auto" | "stream-one" | "stream-up" | "packet-up"),
                "invalid XHTTP mode"
            );
            if !path.ends_with('/') {
                path.push('/');
            }
        }
        if network == "grpc" {
            let name = s["serviceName"]
                .as_str()
                .or(s["service_name"].as_str())
                .unwrap_or("GunService");
            ensure!(
                !name.contains(['?', '#', '|', ' ']),
                "invalid gRPC serviceName"
            );
            path = if name.starts_with('/') {
                name.into()
            } else {
                format!("/{name}/Tun")
            };
        }
        let hosts = match &s["host"] {
            Value::Null => Vec::new(),
            Value::String(h) => vec![h.clone()],
            Value::Array(a) => a
                .iter()
                .map(|v| v.as_str().context("invalid HTTP host").map(String::from))
                .collect::<Result<_>>()?,
            _ => bail!("invalid HTTP host"),
        };
        let extra = &s["extra"];
        ensure!(
            extra.is_object() || extra.is_null() || extra.as_array().is_some_and(Vec::is_empty),
            "invalid XHTTP extra"
        );
        let e = if extra.is_object() { extra } else { s };
        for (k, allowed) in [
            ("sessionPlacement", "path"),
            ("seqPlacement", "path"),
            ("uplinkDataPlacement", "body"),
            ("uplinkHTTPMethod", "POST"),
        ] {
            ensure!(
                e[k].as_str()
                    .is_none_or(|v| v.is_empty() || v == allowed || v == "auto"),
                "unsupported XHTTP {k}"
            );
        }
        ensure!(
            e["xPaddingObfsMode"] != true,
            "unsupported XHTTP padding placement"
        );
        let pad = range(&e["xPaddingBytes"], (100, 1000))?;
        let max_post = range(&e["scMaxEachPostBytes"], (1000000, 1000000))?.1 as usize;
        let backlog = e["scMaxBufferedPosts"].as_u64().unwrap_or(30) as usize;
        ensure!(
            pad.1 <= 8192 && max_post <= 8 * 1024 * 1024 && (1..=256).contains(&backlog),
            "invalid XHTTP limits"
        );
        ensure!(
            network == "xhttp" || (s["http3"] != true && e["http3"] != true),
            "HTTP/3 requires XHTTP"
        );
        Ok(Self {
            h3,
            network: network.into(),
            mode: mode.into(),
            hosts,
            path,
            max_post,
            backlog,
            pad,
            padding: xhttp::ResponsePadding::new(pad.0, pad.1),
            sse: e["noSSEHeader"] != true,
            slots: Mutex::default(),
            budget: Arc::new(Semaphore::new(32 * 1024 * 1024)),
        })
    }
    pub fn alpn(&self) -> Vec<Vec<u8>> {
        if self.network == "xhttp" {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"h2".to_vec()]
        }
    }
    pub async fn serve(
        self: Arc<Self>,
        io: BoxTransport,
        ip: IpAddr,
        mut changes: watch::Receiver<Arc<Endpoint>>,
        ledger: Ledger,
    ) -> Result<()> {
        let rx = changes.clone();
        let hub = self.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let signal = started.clone();
        let service = service_fn(move |r: Request<Incoming>| {
            signal.notify_one();
            let (hub, changes, ledger) = (hub.clone(), rx.clone(), ledger.clone());
            async move {
                let reply = hub
                    .request(
                        r.map(|b| b.map_err(io::Error::other).boxed_unsync()),
                        ip,
                        changes,
                        ledger,
                    )
                    .await
                    .unwrap_or_else(|_| empty(StatusCode::BAD_REQUEST));
                Ok::<_, Infallible>(reply)
            }
        });
        let mut b = auto::Builder::new(TokioExecutor::new());
        b.http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(12))
            .max_buf_size(32768);
        b.http2()
            .max_concurrent_streams(128)
            .max_header_list_size(32768);
        let connection = b.serve_connection(TokioIo::new(io), service);
        tokio::pin!(connection);
        let first = timeout(Duration::from_secs(15), started.notified());
        tokio::pin!(first);
        let mut waiting = true;
        loop {
            tokio::select! {
                result=&mut first,if waiting=>{result.context("HTTP request timeout")?;waiting=false;},
                r=&mut connection=>return r.map_err(|_|anyhow::anyhow!("HTTP transport closed")),
                result=changes.changed()=>{
                    result?;
                    ensure!(changes.borrow_and_update().xhttp.as_ref().is_some_and(|h|Arc::ptr_eq(h,&self)),"HTTP listener changed");
                }
            }
        }
    }
    // All three HTTP versions share the same session map, admission checks,
    // flow control and packet reordering. Stream DATA without staging a POST.
    pub async fn serve_h3(
        self: Arc<Self>,
        incoming: quinn::Incoming,
        ip: IpAddr,
        mut changes: watch::Receiver<Arc<Endpoint>>,
        ledger: Ledger,
    ) -> Result<()> {
        ensure!(self.h3, "HTTP/3 disabled");
        let mut conn = timeout(Duration::from_secs(15), async {
            let quic = incoming.await?;
            Ok::<_, anyhow::Error>(
                h3::server::builder()
                    .max_field_section_size(32768)
                    .build::<_, Bytes>(h3_quinn::Connection::new(quic))
                    .await?,
            )
        })
        .await??;
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = changes.changed() => {
                    changed?;
                    ensure!(changes.borrow_and_update().xhttp.as_ref().is_some_and(|h|Arc::ptr_eq(h,&self)), "HTTP listener changed");
                }
                _ = tasks.join_next(), if !tasks.is_empty()=>{}
                request = conn.accept(), if tasks.len()<128 => {
                    let Some(resolver) = request? else {break};
                    let (hub,rx,ledger) = (self.clone(),changes.clone(),ledger.clone());
                    tasks.spawn(async move {
                        let (req,stream) = timeout(Duration::from_secs(12),resolver.resolve_request()).await??;
                        let (mut send,recv) = stream.split();
                        let data = stream::try_unfold(recv, |mut recv|async move{
                            let frame = match recv.recv_data().await.map_err(io::Error::other)? {
                                Some(mut b)=>Frame::data(b.copy_to_bytes(b.remaining())),
                                None=>return Ok::<_,io::Error>(None),
                            };
                            Ok(Some((frame,recv)))
                        });
                        let req = req.map(|_|StreamBody::new(data).boxed_unsync());
                        let reply=hub.request(req,ip,rx,ledger).await.unwrap_or_else(|_|empty(StatusCode::BAD_REQUEST));
                        let (parts,mut body)=reply.into_parts();
                        send.send_response(Response::from_parts(parts,())).await?;
                        while let Some(frame)=body.frame().await {
                            if let Ok(data)=frame?.into_data() {send.send_data(data).await?;}
                        }
                        send.finish().await?;
                        Ok::<_,anyhow::Error>(())
                    });
                }
            }
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
    fn slot(
        self: &Arc<Self>,
        key: &Key,
        stream: Option<bool>,
    ) -> Result<(mpsc::Sender<Upload>, Option<mpsc::Receiver<Upload>>)> {
        let mut slots = self.slots.lock().unwrap();
        if !slots.contains_key(key) {
            ensure!(slots.len() < 2048, "XHTTP session capacity");
            let (send, recv) = mpsc::channel(self.backlog);
            slots.insert(
                key.clone(),
                Slot {
                    send: send.clone(),
                    recv: Some(recv),
                    stream: None,
                },
            );
            let weak = Arc::downgrade(self);
            let key = key.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if let Some(hub) = weak.upgrade() {
                    let mut slots = hub.slots.lock().unwrap();
                    if slots
                        .get(&key)
                        .is_some_and(|s| s.recv.is_some() && s.send.same_channel(&send))
                    {
                        slots.remove(&key);
                    }
                }
            });
        }
        let slot = slots.get_mut(key).unwrap();
        let rx = match stream {
            None => Some(slot.recv.take().context("duplicate download")?),
            Some(kind) => {
                ensure!(
                    slot.stream.is_none() || (!kind && slot.stream == Some(false)),
                    "mixed or duplicate upload"
                );
                slot.stream = Some(kind);
                None
            }
        };
        Ok((slot.send.clone(), rx))
    }
    async fn request(
        self: &Arc<Self>,
        r: Request<Body>,
        ip: IpAddr,
        mut changes: watch::Receiver<Arc<Endpoint>>,
        ledger: Ledger,
    ) -> Result<Reply> {
        let uri = r.uri();
        let grpc = self.network == "grpc";
        let split = self.network == "xhttp";
        let path_ok = if split {
            xhttp::path_matches(&self.path, uri)
        } else {
            uri.path() == self.path || (grpc && uri.path() == format!("{}Multi", self.path))
        };
        if !path_ok
            || (!self.hosts.is_empty()
                && !self
                    .hosts
                    .iter()
                    .any(|h| xhttp::host_matches(h, r.headers(), uri)))
        {
            return Ok(empty(StatusCode::NOT_FOUND));
        }
        if !split {
            ensure!(
                r.version() == Version::HTTP_2 && r.method() == Method::POST,
                "expected HTTP/2 POST"
            );
            if grpc {
                ensure!(
                    r.headers()
                        .get("content-type")
                        .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc")),
                    "invalid gRPC request"
                );
            }
        }
        let mut reply = empty(StatusCode::OK);
        let mut body = None;
        let mut queue = None;
        let mut key = None;
        if split {
            reply
                .headers_mut()
                .insert("x-padding", self.padding.header_value());
            if r.method() == Method::OPTIONS {
                return Ok(reply);
            }
            ensure!(
                r.method() == Method::GET || r.method() == Method::POST,
                "invalid method"
            );
            ensure!(
                xhttp::is_padding_len_valid(
                    xhttp::extract_padding_len(r.headers(), uri),
                    self.pad.0,
                    self.pad.1
                ),
                "bad XHTTP padding"
            );
            let meta = xhttp::extract_meta_from_path(&self.path, uri);
            ensure!(
                meta.session_id.len() <= 128
                    && uri.path()[self.path.len()..]
                        .trim_end_matches('/')
                        .split('/')
                        .count()
                        <= 2,
                "invalid session"
            );
            let auto = matches!(self.mode.as_str(), "auto" | "");
            match xhttp::classify(r.method(), &meta) {
                RequestKind::StreamOne
                    if (auto || self.mode == "stream-one") && r.method() == Method::POST =>
                {
                    body = Some(r.into_body())
                }
                RequestKind::StreamDownload { session_id } if self.mode != "stream-one" => {
                    let id = (ip, session_id);
                    queue = self.slot(&id, None)?.1;
                    key = Some(id);
                }
                RequestKind::PacketUpload { session_id, seq }
                    if (auto || self.mode == "packet-up") && r.method() == Method::POST =>
                {
                    let permit = self
                        .budget
                        .clone()
                        .try_acquire_many_owned(self.max_post as u32)?;
                    let packet = timeout(
                        Duration::from_secs(15),
                        Limited::new(r.into_body(), self.max_post).collect(),
                    )
                    .await?
                    .map_err(|_| anyhow::anyhow!("POST too large"))?
                    .to_bytes();
                    ensure!(!packet.is_empty(), "empty POST");
                    let mut permit = permit;
                    drop(permit.split(self.max_post - packet.len()));
                    let tx = self.slot(&(ip, session_id), Some(false))?.0;
                    tx.try_send(Upload::Packet(seq, packet, permit))
                        .map_err(|_| anyhow::anyhow!("full queue"))?;
                    return Ok(reply);
                }
                RequestKind::StreamUp { session_id } if auto || self.mode == "stream-up" => {
                    let tx = self.slot(&(ip, session_id), Some(true))?.0;
                    let (done, wait) = oneshot::channel();
                    tx.try_send(Upload::Body(r.into_body(), done))
                        .map_err(|_| anyhow::anyhow!("full queue"))?;
                    *reply.body_mut() = StreamBody::new(stream::once(async move {
                        let _ = wait.await;
                        Ok(Frame::data(Bytes::new()))
                    }))
                    .boxed_unsync();
                    return Ok(reply);
                }
                _ => bail!("unexpected XHTTP mode"),
            }
            reply
                .headers_mut()
                .insert("x-accel-buffering", "no".parse()?);
            reply
                .headers_mut()
                .insert("cache-control", "no-store".parse()?);
            if self.sse {
                reply
                    .headers_mut()
                    .insert("content-type", "text/event-stream".parse()?);
            }
        } else {
            body = Some(r.into_body());
            if grpc {
                reply
                    .headers_mut()
                    .insert("content-type", "application/grpc".parse()?);
            }
        }
        let ep = changes.borrow_and_update().clone();
        ensure!(
            ep.xhttp.as_ref().is_some_and(|h| Arc::ptr_eq(h, self)),
            "stale HTTP connection"
        );
        let (app, pipe) = tokio::io::duplex(65536);
        let (rd, wr) = tokio::io::split(pipe);
        let hub = self.clone();
        let (mut cancel, held) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let session = ep.stats.clone().observe(inbound::serve_inner(
                Box::new(app),
                ip,
                changes,
                ledger,
                ep,
                Arc::default(),
            ));
            let upload = async {
                if let Some(q) = queue {
                    packets(q, wr, hub.backlog).await
                } else {
                    read_body(body.unwrap(), wr, grpc).await
                }
            };
            tokio::pin!(session);
            tokio::select! {
                _=cancel.closed()=>{},
                _=&mut session=>{},
                res=upload=>if res.is_ok(){tokio::select!{_=cancel.closed()=>{},_=&mut session=>{}}}
            }
            if let Some(k) = key {
                hub.slots.lock().unwrap().remove(&k);
            }
        });
        let output = ReaderStream::new(rd).map(move |v| {
            let _ = &held;
            v.map(|b| Frame::data(if grpc { grpc_frame(b) } else { b }))
        });
        let trailer = stream::iter(grpc.then(|| {
            let mut h = http::HeaderMap::new();
            h.insert("grpc-status", http::HeaderValue::from_static("0"));
            Ok(Frame::trailers(h))
        }));
        *reply.body_mut() = StreamBody::new(output.chain(trailer)).boxed_unsync();
        Ok(reply)
    }
}

async fn packets(
    mut rx: mpsc::Receiver<Upload>,
    mut wr: WriteHalf<DuplexStream>,
    limit: usize,
) -> Result<()> {
    let mut order = BTreeMap::new();
    let mut next = 0;
    while let Some(upload) = rx.recv().await {
        match upload {
            Upload::Body(body, _done) => return read_body(body, wr, false).await,
            Upload::Packet(seq, bytes, permit) => {
                ensure!(
                    seq >= next && seq - next < limit as u64 && !order.contains_key(&seq),
                    "out of window"
                );
                order.insert(seq, (bytes, permit));
                while let Some((b, _permit)) = order.remove(&next) {
                    wr.write_all(&b).await?;
                    next += 1;
                }
            }
        }
    }
    Ok(())
}

fn grpc_frame(b: Bytes) -> Bytes {
    let mut field = BytesMut::with_capacity(11 + b.len());
    field.put_u8(0);
    field.put_u32(0);
    field.put_u8(10);
    let mut n = b.len();
    while n >= 128 {
        field.put_u8(n as u8 | 128);
        n >>= 7;
    }
    field.put_u8(n as u8);
    field.extend_from_slice(&b);
    let size = (field.len() - 5) as u32;
    field[1..5].copy_from_slice(&size.to_be_bytes());
    field.freeze()
}
async fn read_body(body: Body, mut wr: WriteHalf<DuplexStream>, grpc: bool) -> Result<()> {
    let mut rd = StreamReader::new(body.into_data_stream().map(|v| v.map_err(io::Error::other)));
    if grpc {
        let mut data = Vec::new();
        let mut flag = [0];
        while rd.read(&mut flag).await? != 0 {
            let n = rd.read_u32().await? as usize;
            ensure!(flag[0] == 0 && n <= 4 * 1024 * 1024, "invalid gRPC frame");
            data.resize(n, 0);
            rd.read_exact(&mut data).await?;
            let mut frame = data.as_slice();
            while !frame.is_empty() {
                ensure!(frame.read_u8().await? == 10, "expected Hunk");
                let mut len = 0usize;
                for shift in (0..=28).step_by(7) {
                    let byte = frame.read_u8().await?;
                    len |= ((byte & 127) as usize) << shift;
                    if byte < 128 {
                        break;
                    }
                    ensure!(shift < 28, "bad protobuf length");
                }
                ensure!(len <= frame.len(), "incomplete Hunk");
                wr.write_all(&frame[..len]).await?;
                frame = &frame[len..];
            }
        }
    } else {
        tokio::io::copy(&mut rd, &mut wr).await?;
    }
    wr.shutdown().await?;
    Ok(())
}
