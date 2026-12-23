use anyhow::{Context, Result, ensure};
use anytls::BoxTransport;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Request, Response},
        protocol::{Message, WebSocketConfig},
    },
};

fn matches(value: &Value, text: &str) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s == text,
        Value::Array(a) => a.is_empty() || a.iter().any(|s| s == text),
        _ => false,
    }
}
fn response(header: &Value) -> Result<Vec<u8>> {
    let s = &header["response"];
    let v = s["version"].as_str().unwrap_or("1.1");
    let status = s["status"].as_str().unwrap_or("200");
    let reason = s["reason"].as_str().unwrap_or("OK");
    ensure!(
        matches!(v, "1.0" | "1.1")
            && status.len() == 3
            && status.bytes().all(|c| c.is_ascii_digit())
            && !reason.contains(['\r', '\n']),
        "invalid TCP HTTP status"
    );
    let mut out = format!("HTTP/{v} {status} {reason}\r\n");
    if let Some(map) = s["headers"].as_object() {
        for (k, v) in map {
            http::HeaderName::from_bytes(k.as_bytes())?;
            let value = v
                .as_str()
                .or_else(|| v[0].as_str())
                .context("invalid TCP HTTP response header")?;
            http::HeaderValue::from_str(value)?;
            out.push_str(&format!("{k}: {value}\r\n"));
        }
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}
pub fn check(s: &Value) -> Result<()> {
    let header = &s["header"];
    ensure!(
        matches!(header["type"].as_str(), None | Some("none" | "http" | "")),
        "unknown TCP header"
    );
    if header["type"] == "http" {
        response(header)?;
    }
    Ok(())
}
pub async fn http(mut io: BoxTransport, header: &Value) -> Result<BoxTransport> {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        ensure!(buf.len() < 16384, "HTTP header too long");
        buf.push(io.read_u8().await?);
    }
    let mut lines = std::str::from_utf8(&buf)?.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split_whitespace();
    let req = &header["request"];
    let method = first.next().context("missing HTTP method")?;
    let path = first.next().context("missing HTTP path")?;
    let version = first.next().context("missing HTTP version")?;
    ensure!(
        method == req["method"].as_str().unwrap_or("GET")
            && matches(&req["path"], path)
            && matches!(version, "HTTP/1.0" | "HTTP/1.1")
            && first.next().is_none(),
        "invalid TCP HTTP request"
    );
    let host = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or("", |(_, v)| v.trim());
    ensure!(
        matches(&req["headers"]["Host"], host),
        "unexpected HTTP host"
    );
    io.write_all(&response(header)?).await?;
    Ok(io)
}

struct WsSettings {
    path: String,
    early: usize,
    header: Option<http::HeaderName>,
    host: String,
}
fn ws_config(s: &Value) -> Result<WsSettings> {
    let mut path = s["path"].as_str().unwrap_or("/").to_owned();
    if !path.starts_with('/') {
        path.insert(0, '/')
    }
    ensure!(
        !path.contains(['?', '#']) && path.len() <= 4096,
        "invalid WebSocket path"
    );
    let early = s
        .get("max_early_data")
        .or_else(|| s.get("maxEarlyData"))
        .map(|n| n.as_u64().context("invalid WebSocket early-data limit"))
        .transpose()?
        .unwrap_or(0);
    ensure!(early <= 32768, "WebSocket early data too large");
    let header = s
        .get("early_data_header_name")
        .or_else(|| s.get("earlyDataHeaderName"))
        .map(|v| v.as_str().context("invalid early data header"))
        .transpose()?
        .filter(|h| !h.is_empty())
        .map(|h| h.parse::<http::HeaderName>())
        .transpose()?;
    let host = s["headers"]
        .as_object()
        .and_then(|h| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")))
        .map(|(_, v)| v)
        .or_else(|| s.get("host"))
        .and_then(|v| v.as_str().or_else(|| v.get(0)?.as_str()))
        .unwrap_or("")
        .to_owned();
    Ok(WsSettings {
        path,
        early: early as usize,
        header,
        host,
    })
}
pub fn check_ws(s: &Value) -> Result<()> {
    ws_config(s).map(drop)
}
impl WsSettings {
    fn decode(&self, r: &Request) -> Result<Vec<u8>, u16> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        if !rust_xhttp::xhttp::host_matches(&self.host, r.headers(), r.uri()) {
            return Err(404);
        }
        let path = r.uri().path();
        let data = if let Some(name) = &self.header {
            if path != self.path {
                return Err(404);
            }
            r.headers()
                .get(name)
                .map(|h| h.as_bytes())
                .unwrap_or_default()
        } else if self.early > 0 {
            path.strip_prefix(&self.path).ok_or(404u16)?.as_bytes()
        } else {
            if path != self.path {
                return Err(404);
            }
            return Ok(vec![]);
        };
        if data.len() > (self.early * 4).div_ceil(3) {
            return Err(400);
        }
        let result = URL_SAFE_NO_PAD.decode(data).map_err(|_| 400u16)?;
        if result.len() > self.early {
            return Err(400);
        }
        Ok(result)
    }
}
pub async fn websocket(io: BoxTransport, s: &Value) -> Result<BoxTransport> {
    let settings = ws_config(s)?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(4 * 1024 * 1024))
        .max_frame_size(Some(4 * 1024 * 1024));
    let mut early = vec![];
    #[allow(clippy::result_large_err)]
    let ws = accept_hdr_async_with_config(
        io,
        |r: &Request, resp: Response| {
            early = settings
                .decode(r)
                .map_err(|status| http::Response::builder().status(status).body(None).unwrap())?;
            Ok(resp)
        },
        Some(config),
    )
    .await?;
    let (app, pipe) = tokio::io::duplex(65536);
    let (mut rd, mut wr) = tokio::io::split(pipe);
    let (mut sink, mut source) = ws.split();
    // Keep reads and writes independent under backpressure. Ping and close
    // responses are queued by tungstenite and must be flushed by the writer.
    tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let upload = async {
            wr.write_all(&early).await?;
            while let Some(Ok(frame)) = source.next().await {
                match frame {
                    Message::Binary(b) => wr.write_all(&b).await?,
                    Message::Ping(_) => {
                        let _ = tx.try_send(());
                    }
                    Message::Pong(_) => {}
                    _ => break,
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            let mut buf = [0; 16384];
            loop {
                tokio::select! {
                    n=rd.read(&mut buf)=>{
                        let n=n?;
                        if n==0{break}
                        sink.send(Message::binary(buf[..n].to_vec())).await?;
                    }
                    _=rx.recv()=>sink.flush().await?,
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {_=upload=>{},_=download=>{}}
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), sink.close()).await;
    });
    Ok(Box::new(app))
}

#[cfg(test)]
mod ws_tests {
    use super::*;
    use serde_json::json;

    fn req(path: &str, header: &str) -> Request {
        http::Request::builder()
            .uri(path)
            .header("host", "example.org")
            .header("sec-websocket-protocol", header)
            .body(())
            .unwrap()
    }
    #[test]
    fn early_data_limits_path_header_and_host() {
        let cfg = ws_config(&json!({"path":"p","max_early_data":3})).unwrap();
        assert_eq!(cfg.decode(&req("/pYWJj", "")).unwrap(), b"abc");
        assert_eq!(cfg.decode(&req("/pYWJjZA", "")), Err(400));
        assert_eq!(cfg.decode(&req("/p!", "")), Err(400));
        assert_eq!(cfg.decode(&req("/x", "")), Err(404));
        let cfg=ws_config(&json!({"path":"/p","maxEarlyData":3,"earlyDataHeaderName":"Sec-WebSocket-Protocol","headers":{"Host":"example.org"}})).unwrap();
        assert_eq!(cfg.decode(&req("/p", "YWJj")).unwrap(), b"abc");
        assert_eq!(cfg.decode(&req("/p", "YWJjZA")), Err(400));
        assert_eq!(cfg.decode(&req("/pYWJj", "")), Err(404));
        let mut bad = req("/p", "YWJj");
        bad.headers_mut()
            .insert("host", "other.example".parse().unwrap());
        assert_eq!(cfg.decode(&bad), Err(404));
        assert!(check_ws(&json!({"maxEarlyData":999999})).is_err());
        assert!(check_ws(&json!({"earlyDataHeaderName":"bad header"})).is_err());
    }
}
