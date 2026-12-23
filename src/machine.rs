mod legacy;

use crate::policy::{Rule, User};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};
use sysinfo::{Disks, Networks, System};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MachineApi {
    #[default]
    Snapshot,
    Legacy,
}

impl std::str::FromStr for MachineApi {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value {
            "snapshot" => Ok(Self::Snapshot),
            "legacy" => Ok(Self::Legacy),
            _ => anyhow::bail!("MICLOUD_MACHINE_API must be snapshot or legacy"),
        }
    }
}

#[derive(Clone)]
pub struct Machine {
    api: MachineApi,
    pub id: u32,
    base: Url,
    token: String,
    client: Client,
    runtime: std::sync::Arc<std::sync::Mutex<Option<Value>>>,
    backlog: std::sync::Arc<std::sync::Mutex<[u64; 4]>>,
    applied: std::sync::Arc<std::sync::Mutex<Option<Vec<u32>>>>,
}

#[derive(Deserialize, Clone)]
pub struct Snapshot {
    pub machine_id: u32,
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub forwards: Vec<crate::forward::Forward>,
    pub users: HashMap<u32, Vec<User>>,
}

#[derive(Deserialize, Clone)]
pub struct Node {
    pub id: u32,
    pub user_set: u32,
    pub config: Config,
    #[serde(default)]
    pub relay_listeners: Vec<RelayListener>,
}

#[derive(Deserialize, Clone)]
pub struct RelayListener {
    pub port: u16,
    pub group_ids: Vec<i32>,
}

impl Node {
    // Separate entry policies reuse the landing's identity, credentials and accounting.
    pub(crate) fn listeners(self) -> impl Iterator<Item = (u32, u32, Config)> {
        let mut out = Vec::with_capacity(self.relay_listeners.len() + 1);
        for listener in self.relay_listeners {
            let mut config = self.config.clone();
            config.server_port = listener.port;
            config.relay_groups = Some(listener.group_ids);
            out.push((self.id, self.user_set, config));
        }
        out.push((self.id, self.user_set, self.config));
        out.into_iter()
    }
}

#[derive(Deserialize, Clone, PartialEq)]
pub struct Config {
    // Taken out before comparing connection policies; an admin-only edit must not kick users.
    #[serde(default)]
    pub config_revision: u32,
    pub protocol: String,
    #[serde(default)]
    pub version: u8,
    #[serde(default)]
    pub obfs: String,
    #[serde(default, rename = "obfs-password", alias = "obfs_password")]
    pub obfs_password: String,
    pub server_port: u16,
    #[serde(skip)]
    pub(crate) relay_groups: Option<Vec<i32>>,
    #[serde(skip)]
    pub(crate) private_targets: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub group_routes: Vec<Rule>,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub tls: u8,
    #[serde(default, alias = "paddingScheme")]
    pub padding_scheme: Vec<String>,
    #[serde(default, rename = "networkSettings")]
    pub transport: Value,
    #[serde(default, rename = "transport")]
    pub mieru_transport: String,
    #[serde(default)]
    pub traffic_pattern: String,
    #[serde(default)]
    pub tls_settings: Value,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub decryption: String,
    #[serde(default)]
    pub cert_config: Option<Certificate>,
    #[serde(default)]
    pub multiplex: Option<Value>,
}

impl Config {
    pub fn xhttp_h3(&self) -> Result<bool> {
        if !matches!(self.network.as_str(), "xhttp" | "splithttp") {
            return Ok(false);
        }
        if let Some(flag) = self
            .transport
            .get("http3")
            .or_else(|| self.transport["extra"].get("http3"))
        {
            return flag.as_bool().context("XHTTP http3 must be boolean");
        }
        Ok([&self.transport["alpn"], &self.tls_settings["alpn"]]
            .iter()
            .any(|v| {
                v.as_array().is_some_and(|a| a.iter().any(|p| p == "h3"))
                    || v.as_str()
                        .is_some_and(|list| list.split(',').any(|p| p.trim() == "h3"))
            }))
    }
}

#[derive(Deserialize, Clone, PartialEq, Default)]
#[serde(default)]
pub struct Certificate {
    pub cert_mode: String,
    pub domain: String,
    pub email: String,
    pub http_port: String,
    pub dns_provider: String,
    pub dns_env: HashMap<String, String>,
    pub cert_content: String,
    pub key_content: String,
}

impl Snapshot {
    pub fn validate(&mut self, machine: u32) -> Result<()> {
        ensure!(machine > 0 && self.machine_id == machine, "wrong machine");
        let mut ids = HashSet::new();
        let mut ports = HashSet::new();
        for node in &mut self.nodes {
            ensure!(
                node.id > 0 && ids.insert(node.id) && self.users.contains_key(&node.user_set),
                "invalid node or missing users"
            );
            ensure!(
                node.config.server_port > 0 && ports.insert(node.config.server_port),
                "invalid or duplicate listener"
            );
            for listener in &mut node.relay_listeners {
                ensure!(
                    listener.port > 0 && ports.insert(listener.port),
                    "invalid or duplicate relay port"
                );
                ensure!(
                    listener.group_ids.iter().all(|id| *id >= 0),
                    "invalid relay group"
                );
                listener.group_ids.sort_unstable();
                listener.group_ids.dedup();
            }
            for r in &mut node.config.group_routes {
                r.validate()?
            }
        }
        for f in &self.forwards {
            ensure!(
                f.id > 0
                    && ids.insert(f.id)
                    && f.listen != 0
                    && ports.insert(f.listen)
                    && f.port != 0
                    && !f.host.trim().is_empty(),
                "invalid forward or duplicate port"
            );
        }
        for users in self.users.values() {
            let mut ids = HashSet::new();
            let mut keys = HashSet::new();
            for u in users {
                ensure!(
                    u.id > 0
                        && ids.insert(u.id)
                        && u.blocked_services < 16
                        && u.speed_limit >= 0.
                        && !u.uuid.is_empty()
                        && keys.insert(&u.uuid),
                    "invalid or duplicate account"
                );
            }
        }
        Ok(())
    }
}

const SNAPSHOT_LIMIT: usize = 64 * 1024 * 1024;

// Bound the complete refresh, including all per-node requests on old gateways.
// Only expose input positions in errors. A malformed reply can contain secrets.
async fn receive<T: serde::de::DeserializeOwned>(
    req: reqwest::RequestBuilder,
    remaining: &mut usize,
) -> Result<T> {
    let budget = std::sync::atomic::AtomicUsize::new(*remaining);
    let result = receive_shared(req, &budget).await;
    *remaining = budget.into_inner();
    result
}

async fn receive_shared<T: serde::de::DeserializeOwned>(
    req: reqwest::RequestBuilder,
    budget: &std::sync::atomic::AtomicUsize,
) -> Result<T> {
    use std::sync::atomic::Ordering::Relaxed;
    let mut res = req.send().await?.error_for_status()?;
    ensure!(
        res.status().is_success(),
        "unexpected Gateway status {}",
        res.status()
    );
    let mut buf = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(
            budget
                .fetch_update(Relaxed, Relaxed, |n| n.checked_sub(chunk.len()))
                .is_ok(),
            "Gateway response budget exceeded"
        );

        buf.extend(chunk);
    }
    serde_json::from_slice(&buf)
        .map_err(|e| anyhow::anyhow!("invalid Gateway response at {}:{}", e.line(), e.column()))
}

impl Machine {
    pub fn new(id: u32, gateway: &str, token: String) -> Result<Self> {
        Self::with_api(id, gateway, token, MachineApi::default())
    }
    pub fn with_api(id: u32, gateway: &str, token: String, api: MachineApi) -> Result<Self> {
        let base = Url::parse(gateway)?;
        ensure!(
            id > 0 && !token.trim().is_empty(),
            "missing machine credentials"
        );
        ensure!(
            base.scheme() == "https"
                || (base.scheme() == "http"
                    && matches!(base.host_str(), Some("127.0.0.1" | "[::1]"))),
            "HTTPS required"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none()
                && base.path() == "/",
            "gateway must be an origin"
        );
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(25))
            .build()?;
        Ok(Self {
            api,
            id,
            base,
            token,
            client,
            runtime: Default::default(),
            applied: Default::default(),
            backlog: Default::default(),
        })
    }
    fn url(&self, path: &str) -> Url {
        let mut u = self.base.clone();
        u.set_path(&format!("/api/v2/server/{path}"));
        u.query_pairs_mut()
            .append_pair("machine_id", &self.id.to_string());
        u
    }
    // Inventory/auth errors are machine-wide. Per-node reads are isolated.
    pub async fn refresh(&self) -> Result<(Snapshot, HashMap<u32, &'static str>)> {
        if self.api == MachineApi::Legacy {
            return self.refresh_legacy().await;
        }
        let mut remaining = SNAPSHOT_LIMIT;
        let s: Snapshot = receive(
            self.client
                .get(self.url("machine/snapshot"))
                .bearer_auth(&self.token),
            &mut remaining,
        )
        .await?;
        ensure!(s.machine_id == self.id, "wrong machine");
        Ok((s, HashMap::new()))
    }
    pub async fn snapshot(&self) -> Result<Snapshot> {
        let mut remaining = SNAPSHOT_LIMIT;
        let mut s: Snapshot = match self.api {
            MachineApi::Snapshot => {
                let request = self
                    .client
                    .get(self.url("machine/snapshot"))
                    .bearer_auth(&self.token);
                receive(request, &mut remaining).await?
            }
            MachineApi::Legacy => {
                timeout(
                    Duration::from_secs(45),
                    self.legacy_snapshot(&mut remaining),
                )
                .await??
            }
        };
        s.validate(self.id)?;
        Ok(s)
    }
    pub async fn report(&self, report: &impl serde::Serialize) -> Result<()> {
        let req = self.client.post(self.url("report"));
        let req = match self.api {
            MachineApi::Snapshot => req.bearer_auth(&self.token).json(report),
            MachineApi::Legacy => self.legacy_report(req, report)?,
        };
        let mut remaining = 64 * 1024;
        let ack: Value = receive(req, &mut remaining).await?;
        ensure!(ack["data"] == true, "missing billing acknowledgement");
        Ok(())
    }

    // A snapshot download is not a successful bind. Publish only confirmed listeners.
    pub fn set_backlog(&self, value: [u64; 4]) {
        *self.backlog.lock().unwrap() = value;
    }
    pub fn applied(&self, ids: Option<Vec<u32>>) {
        *self.applied.lock().unwrap() = ids;
    }
    pub fn report_runtime(&self, report: Value) {
        *self.runtime.lock().unwrap() = Some(report);
    }
    pub async fn monitor(&self, events: mpsc::Sender<()>) {
        let mut sample = Monitor::new();
        while !events.is_closed() {
            if let Err(e) = self.watch(&events, &mut sample).await {
                eprintln!("monitor disconnected: {}", crate::logging::reason(&e))
            }
            sleep(Duration::from_secs(5)).await;
        }
    }
    async fn watch(&self, events: &mpsc::Sender<()>, sample: &mut Monitor) -> Result<()> {
        let mut url = self.url("machine/agent");
        url.set_scheme(if self.base.scheme() == "https" {
            "wss"
        } else {
            "ws"
        })
        .unwrap();
        let mut req = url.as_str().into_client_request()?;
        req.headers_mut()
            .insert("Authorization", format!("Bearer {}", self.token).parse()?);
        let (mut ws, _) = timeout(Duration::from_secs(15), connect_async(req)).await??;
        let mut versions = Value::Null;
        loop {
            let mut metrics = sample.sample();
            metrics["remoteOps"] = json!(false);
            let [pending, bytes, age, held] = *self.backlog.lock().unwrap();
            metrics["billingPending"] = json!(pending);
            metrics["billingBytes"] = json!(bytes);
            metrics["billingAge"] = json!(age);
            metrics["billingHeld"] = json!(held);
            metrics["applied"] = json!(*self.applied.lock().unwrap());
            metrics["runtime"] = json!(*self.runtime.lock().unwrap());
            let mut payload = metrics.to_string();
            // Retain the existing monitor channel even for oversized inventories.
            if payload.len() > 65536 {
                metrics["runtime"] = Value::Null;
                payload = metrics.to_string();
            }
            let message = Message::Text(payload.into());
            timeout(Duration::from_secs(10), ws.send(message)).await??;
            let frame = timeout(Duration::from_secs(15), ws.next())
                .await?
                .ok_or_else(|| anyhow::anyhow!("gateway closed"))??;
            if let Message::Text(text) = frame
                && let Ok(data) = serde_json::from_str::<Value>(&text)
                && data["versions"].is_array()
                && data["versions"] != versions
            {
                versions = data["versions"].clone();
                let _ = events.try_send(());
            }
            sleep(Duration::from_secs(10)).await;
        }
    }
}

struct Monitor {
    sys: System,
    nets: Networks,
    disks: Disks,
    last: Instant,
}
impl Monitor {
    fn new() -> Self {
        Self {
            sys: System::new(),
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            last: Instant::now(),
        }
    }
    fn sample(&mut self) -> Value {
        let sys = &mut self.sys;
        sys.refresh_cpu_all();
        sys.refresh_memory();
        self.disks.refresh(true);
        self.nets.refresh(true);
        let elapsed = self.last.elapsed().as_secs_f64().max(1.);
        self.last = Instant::now();
        let (mut rx, mut tx, mut down, mut up) = (0u64, 0u64, 0u64, 0u64);
        for (name, n) in &self.nets {
            if name == "lo" {
                continue;
            }
            rx += n.total_received();
            tx += n.total_transmitted();
            down += n.received();
            up += n.transmitted();
        }
        let disk = self
            .disks
            .iter()
            .find(|d| d.mount_point() == std::path::Path::new("/"))
            .or(self.disks.first());
        let (total, used) = disk
            .map(|d| {
                (
                    d.total_space(),
                    d.total_space().saturating_sub(d.available_space()),
                )
            })
            .unwrap_or_default();
        json!({"watch":true,"agentVersion":concat!("rust/",env!("CARGO_PKG_VERSION")),
            "cpu":sys.global_cpu_usage().clamp(0.,100.),"cpuCores":sys.cpus().len(),"loadOne":System::load_average().one,
            "memTotal":sys.total_memory(),"memUsed":sys.used_memory(),"swapTotal":sys.total_swap(),"swapUsed":sys.used_swap(),
            "diskTotal":total,"diskUsed":used,"netIn":rx,"netOut":tx,"netInSpeed":down as f64/elapsed,"netOutSpeed":up as f64/elapsed,
            "uptime":System::uptime(),"osId":System::distribution_id(),"osVersion":System::os_version().unwrap_or_default(),
            "arch":std::env::consts::ARCH,"kernelVersion":System::kernel_version().unwrap_or_default(),
            "cpuModel":sys.cpus().first().map(|c|c.brand()).unwrap_or_default()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn machine_snapshot_uses_header() {
        assert!(Machine::new(1, "http://gateway.invalid", "secret".into()).is_err());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m = Machine::new(
            7,
            &format!("http://{}", l.local_addr().unwrap()),
            "secret".into(),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut data = [0; 2048];
            let len = c.read(&mut data).await.unwrap();
            let text = std::str::from_utf8(&data[..len]).unwrap().to_lowercase();
            assert!(text.starts_with("get /api/v2/server/machine/snapshot?machine_id=7 http/1.1"));
            assert!(text.contains("authorization: bearer secret"));
            c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"machine_id\":7,\"nodes\":[],\"users\":{}}").await.unwrap();
        });
        let mut snap = m.snapshot().await.unwrap();
        server.await.unwrap();
        assert!(snap.validate(8).is_err());
        let node = json!({"id":1,"user_set":2,"config":{"protocol":"vless","server_port":1234}});
        snap.nodes
            .push(serde_json::from_value(node.clone()).unwrap());
        assert!(snap.validate(7).is_err());
        snap.users.insert(2, vec![]);
        snap.validate(7).unwrap();
        snap.nodes.push(serde_json::from_value(node).unwrap());
        assert!(snap.validate(7).is_err());
    }
    #[tokio::test]
    async fn watch_notifies_and_sends_metrics() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m = Machine::new(
            7,
            &format!("http://{}", listener.local_addr().unwrap()),
            "key".into(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        m.applied(Some(vec![5, 11]));
        m.report_runtime(json!({"nodes":[{"id":5,"protocol":"vmess"}]}));
        let client = tokio::spawn(async move { m.monitor(tx).await });
        let (c, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(c).await.unwrap();
        let sample: Value =
            serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert!(sample["memTotal"].as_u64().unwrap() > 0 && sample["watch"] == true);
        assert_eq!(sample["runtime"]["nodes"][0]["protocol"], "vmess");
        assert_eq!(sample["applied"], json!([5, 11]));
        ws.send(Message::Text(r#"{"versions":["4","8"]}"#.into()))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .is_some()
        );
        client.abort();
    }
}
