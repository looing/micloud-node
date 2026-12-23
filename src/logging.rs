//! Only fixed event names and numeric counters cross the logging boundary.
//! No payloads, addresses, destinations, account IDs or raw connection errors.
use crate::accounting::Ledger;
use anyhow::{Result, bail, ensure};
use std::{
    collections::HashMap,
    env, fmt,
    io::{self, Write},
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

pub struct Settings {
    level: Level,
    access: bool,
    interval: Duration,
}
impl Settings {
    pub fn info_enabled(&self) -> bool {
        self.level >= Level::Info
    }

    pub fn from_env() -> Result<Self> {
        fn value(key: &str, default: &str) -> Result<String> {
            match env::var(key) {
                Ok(s) => Ok(s),
                Err(env::VarError::NotPresent) => Ok(default.into()),
                Err(_) => bail!("invalid {key}"),
            }
        }
        Self::parse(
            &value("MICLOUD_LOG_LEVEL", "warn")?,
            &value("MICLOUD_LOG_ACCESS", "false")?,
            &value("MICLOUD_LOG_SUMMARY_INTERVAL", "60")?,
        )
    }
    fn parse(level: &str, access: &str, interval: &str) -> Result<Self> {
        let level = match level.to_ascii_lowercase().as_str() {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            _ => bail!("invalid MICLOUD_LOG_LEVEL (error/warn/info/debug)"),
        };
        let access = match access.to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => bail!("invalid MICLOUD_LOG_ACCESS"),
        };
        let secs = interval.parse::<u64>().unwrap_or_default();
        ensure!(
            (5..=3600).contains(&secs),
            "MICLOUD_LOG_SUMMARY_INTERVAL must be 5..3600 seconds"
        );
        Ok(Self {
            level,
            access,
            interval: Duration::from_secs(secs),
        })
    }
    pub fn start(self, ledger: Ledger) -> Result<Worker> {
        let (tx, rx) = mpsc::sync_channel(128);
        let (finish, finished) = mpsc::channel();
        let interval = self.interval;

        let logger = Logger {
            settings: self,
            tx: tx.clone(),
            budget: AtomicU64::new(LIMIT),
            retries: AtomicU64::new(8),
            omitted: AtomicU64::new(0),
        };
        ensure!(LOGGER.set(logger).is_ok(), "logger already running");
        std::thread::Builder::new()
            .name("node-log".into())
            .spawn(move || {
                let mut start = Instant::now();
                loop {
                    let stop = match rx.recv_timeout(interval.saturating_sub(start.elapsed())) {
                        Ok(Message::Sample(id, protocol, event)) => {
                            let label = if event == Event::Authenticated {
                                "ACCESS"
                            } else {
                                "DEBUG"
                            };
                            let _ = writeln!(
                                io::stderr(),
                                "{label} node={id} protocol={protocol} event={event}"
                            );
                            false
                        }
                        Ok(Message::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => true,
                        Err(mpsc::RecvTimeoutError::Timeout) => false,
                    };
                    if stop || start.elapsed() >= interval {
                        let elapsed = start.elapsed().as_secs().max(1);
                        start = Instant::now();
                        let log = LOGGER.get().unwrap();
                        log.budget.store(LIMIT, Relaxed);
                        log.retries.store(8, Relaxed);
                        let omitted = log.omitted.swap(0, Relaxed);
                        if omitted > 0 {
                            let _ = writeln!(io::stderr(), "billing retry suppressed: {omitted}");
                        }
                        flush(&ledger, elapsed);
                        if stop {
                            break;
                        }
                    }
                }
                let _ = finish.send(());
            })?;
        Ok(Worker { tx, finished })
    }
}
pub struct Worker {
    tx: SyncSender<Message>,
    finished: mpsc::Receiver<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        if self.tx.try_send(Message::Stop).is_ok() {
            let _ = self.finished.recv_timeout(Duration::from_millis(500));
        }
    }
}

// Shared sample quota per interval. A noisy source cannot fill the journal.
const LIMIT: u64 = 64;
enum Message {
    Sample(u32, &'static str, Event),
    Stop,
}
struct Logger {
    settings: Settings,
    tx: SyncSender<Message>,
    budget: AtomicU64,
    retries: AtomicU64,
    omitted: AtomicU64,
}
static LOGGER: OnceLock<Logger> = OnceLock::new();
type Registry = HashMap<(u32, &'static str), Arc<Stats>>;
static STATS: LazyLock<Mutex<Registry>> = LazyLock::new(Default::default);

macro_rules! events {
    ($($name:ident => $label:literal),+ $(,)?)=>{
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub(crate) enum Event {$($name),+}
        const EVENTS:&[Event]=&[$(Event::$name),+];
        impl fmt::Display for Event {
            fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
                f.write_str(match self{$(Self::$name=>$label),+})
            }
        }
    }
}
events! {
    AuthFailed=>"auth_failed", RealityForward=>"reality_forward", Handshake=>"handshake_failed",
    HandshakeTimeout=>"handshake_timeout", Denied=>"denied", DeviceLimit=>"device_limit",
    Dns=>"dns_failed",ConnectTimeout=>"connect_timeout",Connect=>"connect_failed",
    Io=>"io_failed", Accept=>"accept_failed", Suppressed=>"samples_suppressed",
    Authenticated=>"authenticated", Closed=>"closed",
}

fn classify(err: &anyhow::Error) -> Event {
    use Event::*;
    if let Some(event) = err.downcast_ref::<Event>() {
        return *event;
    }
    if err.is::<tokio::time::error::Elapsed>() {
        return HandshakeTimeout;
    }
    if let Some(e) = err.downcast_ref::<io::Error>() {
        use io::ErrorKind::*;
        match e.kind() {
            TimedOut => return ConnectTimeout,
            ConnectionReset | ConnectionAborted | UnexpectedEof | BrokenPipe => return Closed,
            _ => {}
        }
    }
    match err.downcast_ref::<&'static str>().copied() {
        Some(
            "invalid credentials"
            | "unauthorized"
            | "invalid VMess identity"
            | "invalid header authentication"
            | "Mieru authentication failed"
            | "unauthorized relay",
        ) => AuthFailed,
        Some(
            "denied"
            | "access denied"
            | "private destination"
            | "service unavailable"
            | "late domain requires a different route",
        ) => Denied,
        Some("device limit") => DeviceLimit,
        Some(
            "authorization changed"
            | "idle connection"
            | "target changed"
            | "empty handshake"
            | "upload closed",
        ) => Closed,
        Some(
            "invalid VLESS flow" | "invalid version" | "invalid delimiter" | "invalid VMess header",
        ) => Handshake,
        Some("UDP destination unavailable") => Connect,
        _ => Io,
    }
}

pub(crate) struct Stats {
    id: u32,
    protocol: &'static str,
    level: Level,
    access: bool,
    counts: [AtomicU64; EVENTS.len()],
    up: AtomicU64,
    down: AtomicU64,
}

pub(crate) fn node(id: u32, protocol: &str) -> Arc<Stats> {
    let protocol = match protocol {
        "vless" => "vless",
        "vmess" => "vmess",
        "anytls" => "anytls",
        "hysteria" => "hysteria",
        "trojan" => "trojan",
        "mieru" => "mieru",
        "forward_tcp" => "forward_tcp",
        "forward_udp" => "forward_udp",
        _ => "other",
    };
    let settings = LOGGER.get().map(|l| &l.settings);
    STATS
        .lock()
        .unwrap()
        .entry((id, protocol))
        .or_insert_with(|| {
            Arc::new(Stats {
                id,
                protocol,
                level: settings.map_or(Level::Warn, |s| s.level),
                access: settings.is_some_and(|s| s.access),
                counts: Default::default(),
                up: AtomicU64::new(0),
                down: AtomicU64::new(0),
            })
        })
        .clone()
}
impl Stats {
    pub(crate) fn event(&self, e: Event) {
        if self.level == Level::Error && e != Event::Accept {
            return;
        }
        let success = e == Event::Authenticated;
        if (success || e == Event::Closed) && self.level < Level::Info && !(success && self.access)
        {
            return;
        }
        self.counts[e as usize].fetch_add(1, Relaxed);
        let sample = if success {
            self.access
        } else {
            self.level == Level::Debug
        };
        if !sample {
            return;
        }
        let Some(log) = LOGGER.get() else { return };
        if log
            .budget
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_err()
            || log
                .tx
                .try_send(Message::Sample(self.id, self.protocol, e))
                .is_err()
        {
            self.counts[Event::Suppressed as usize].fetch_add(1, Relaxed);
        }
    }
    pub(crate) fn result<T>(&self, r: &Result<T>) {
        if self.level != Level::Error
            && let Err(e) = r
        {
            self.event(classify(e))
        }
    }
    pub(crate) async fn observe<T>(
        self: Arc<Self>,
        f: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let r = f.await;
        self.result(&r);
        r
    }
    fn lines(&self, ledger: &Ledger, secs: u64) -> Vec<String> {
        use std::fmt::Write;
        let mut warn = String::new();
        let mut info = String::new();
        let mut error = String::new();
        for &event in EVENTS {
            let n = self.counts[event as usize].swap(0, Relaxed);
            if n == 0 {
                continue;
            }
            let buf = match event {
                Event::Authenticated | Event::Closed => &mut info,
                Event::Accept => &mut error,
                _ => &mut warn,
            };
            let _ = write!(buf, " {event}={n}");
        }
        let mut lines = Vec::new();
        for (label, values) in [("ERROR", error), ("WARN", warn)] {
            if !values.is_empty() {
                lines.push(format!(
                    "{label} node={} protocol={} window_s={secs}{values}",
                    self.id, self.protocol
                ))
            }
        }
        if self.level >= Level::Info && !self.protocol.starts_with("forward_") {
            let (active, users) = ledger.activity(self.id);
            let (up, down) = (self.up.swap(0, Relaxed), self.down.swap(0, Relaxed));
            lines.push(format!("INFO node={} protocol={} window_s={secs} active_connections={active} online_users={users} staged_up_bytes={up} staged_down_bytes={down}{info}",self.id,self.protocol));
        }
        lines
    }
}

// Account only once after the new batch was successfully spooled. No packet-path work.
pub(crate) fn staged<'a>(id: u32, bytes: impl Iterator<Item = &'a [u64; 2]>) {
    if !LOGGER
        .get()
        .is_some_and(|l| l.settings.level >= Level::Info)
    {
        return;
    }
    let (up, down) = bytes.fold((0u64, 0u64), |(u, d), b| {
        (u.saturating_add(b[0]), d.saturating_add(b[1]))
    });
    let registry = STATS.lock().unwrap();
    if let Some(s) = registry
        .values()
        .find(|s| s.id == id && !s.protocol.starts_with("forward_"))
    {
        s.up.fetch_add(up, Relaxed);
        s.down.fetch_add(down, Relaxed);
    }
}
fn flush(ledger: &Ledger, secs: u64) {
    let nodes = {
        let mut registry = STATS.lock().unwrap();
        let mut nodes = Vec::with_capacity(registry.len());
        registry.retain(|_, s| {
            let live = Arc::strong_count(s) > 1;
            nodes.push(s.clone());
            live
        });
        nodes
    };
    for node in nodes {
        for line in node.lines(ledger, secs) {
            let _ = writeln!(io::stderr(), "{line}");
        }
    }
}

// Keep URLs, response bodies, credentials and spool identifiers out of journald.
pub fn reason(err: &anyhow::Error) -> String {
    use tokio_tungstenite::tungstenite::Error as Ws;
    if let Some(e) = err.downcast_ref::<reqwest::Error>() {
        if let Some(status) = e.status() {
            return format!("HTTP {status}");
        }
        if e.is_timeout() {
            return "timeout".into();
        }
        if e.is_connect() {
            return "connect failed".into();
        }
        return "request failed".into();
    }
    if let Some(e) = err.downcast_ref::<Ws>() {
        return match e {
            Ws::Http(response) => format!("HTTP {}", response.status()),
            Ws::Tls(_) => "TLS certificate or handshake failure".into(),
            Ws::Io(io) => io.kind().to_string(),
            _ => "WebSocket disconnected".into(),
        };
    }
    if let Some(e) = err.downcast_ref::<io::Error>() {
        return match e.kind() {
            io::ErrorKind::StorageFull => "no space left".into(),
            io::ErrorKind::AddrInUse => "address already in use".into(),
            _ => e.kind().to_string(),
        };
    }
    if err.is::<tokio::time::error::Elapsed>() {
        return "timeout".into();
    }
    match err.downcast_ref::<&'static str>().copied() {
        Some(
            s @ ("missing billing acknowledgement"
            | "invalid billing spool"
            | "reports pending retry"
            | "gateway closed"),
        ) => s.into(),
        _ => "operation failed".into(),
    }
}

pub(crate) fn report_error(node: Option<u32>, err: &anyhow::Error) {
    if let Some(log) = LOGGER.get()
        && log
            .retries
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_err()
    {
        log.omitted.fetch_add(1, Relaxed);
        return;
    }
    match node {
        Some(id) => eprintln!("report {id}: {}", reason(err)),
        None => eprintln!("billing retry failed: {}", reason(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_validation() {
        for level in ["error", "warn", "INFO", "debug"] {
            assert!(Settings::parse(level, "false", "60").is_ok())
        }
        for (l, a, s) in [
            ("trace", "true", "60"),
            ("info", "yes", "60"),
            ("warn", "false", "0"),
            ("warn", "true", "3601"),
        ] {
            assert!(Settings::parse(l, a, s).is_err());
        }
    }
    #[test]
    fn only_safe_categories_and_reset() {
        use anyhow::Context;
        let stats = node(90001, "private-value");
        let ledger = Ledger::default();
        let auth = None::<()>.context("invalid credentials").unwrap_err();
        assert_eq!(classify(&auth), Event::AuthFailed);
        assert_eq!(classify(&anyhow::anyhow!("denied")), Event::Denied);
        assert_eq!(
            classify(&anyhow::anyhow!("sensitive data").context(Event::Dns)),
            Event::Dns
        );
        stats.result::<()>(&Err(auth));
        stats.result::<()>(&Err(anyhow::anyhow!("secret 127.0.0.1")));
        stats.event(Event::Denied);
        stats.event(Event::Denied);
        let lines = stats.lines(&ledger, 60);
        assert_eq!(
            lines,
            ["WARN node=90001 protocol=other window_s=60 auth_failed=1 denied=2 io_failed=1"]
        );
        assert!(stats.lines(&ledger, 60).is_empty());
    }
}
