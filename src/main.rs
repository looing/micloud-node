use anyhow::{Context, Result};
use micloud_node::{
    machine::{Machine, MachineApi},
    runtime::Runtime,
};
use std::{env, path::PathBuf, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, sleep},
};

#[cfg(unix)]
async fn shutdown() {
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
}
#[cfg(not(unix))]
async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let check = match (args.next().as_deref(), args.next()) {
        (None, None) => false,
        (Some("--check"), None) => true,
        (Some("--version"), None) => {
            println!("micloud-node-rs {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => anyhow::bail!("usage: micloud-node [--version | --check]"),
    };
    let logs = micloud_node::logging::Settings::from_env()?;
    let var = |k| env::var(k).with_context(|| format!("missing {k}"));
    let api = match env::var("MICLOUD_MACHINE_API") {
        Ok(value) => value.parse()?,
        Err(env::VarError::NotPresent) => MachineApi::default(),
        Err(_) => anyhow::bail!("invalid MICLOUD_MACHINE_API"),
    };
    let machine = Machine::with_api(
        var("MICLOUD_MACHINE_ID")?.parse()?,
        &var("MICLOUD_GATEWAY")?,
        var("MICLOUD_TOKEN")?,
        api,
    )?;
    eprintln!("machine {} using {api:?} API", machine.id);
    let trust = env::var("MICLOUD_TRUSTED_PROXIES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let mut runtime = Runtime::new(
        env::var("MICLOUD_BIND")
            .unwrap_or_else(|_| "0.0.0.0".into())
            .parse()?,
        trust,
    )?;
    runtime.private_targets = env::var("MICLOUD_PRIVATE_TARGETS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .context("invalid MICLOUD_PRIVATE_TARGETS")?;
    anyhow::ensure!(
        runtime.private_targets.iter().all(|n| n.prefix_len() > 0),
        "cannot allow all private destinations"
    );
    if let Some(source) = env::var_os("MICLOUD_NETWORK_CONFIG") {
        runtime
            .configure_network(
                source
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid MICLOUD_NETWORK_CONFIG"))?,
                !check,
            )
            .await?;
        eprintln!("network config valid");
    }
    if check {
        let snapshot = machine.snapshot().await?;
        anyhow::ensure!(
            api != MachineApi::Legacy || !snapshot.nodes.is_empty(),
            "no legacy landing nodes on this machine"
        );
        for node in &snapshot.nodes {
            let c = &node.config;
            let transport = match (c.protocol.as_str(), c.tls) {
                (_, 2) => "REALITY",
                ("anytls" | "trojan" | "hysteria", _) | (_, 1) => "TLS",
                _ => "default",
            };
            let vision = if c.flow == "xtls-rprx-vision" {
                " Vision"
            } else {
                ""
            };
            let ech = if c.tls_settings["ech"]["enabled"] == true {
                " ECH"
            } else {
                ""
            };
            let encryption = if matches!(c.decryption.as_str(), "" | "none") {
                ""
            } else {
                " VLESS Encryption"
            };
            let network = match c.network.as_str() {
                "xhttp" | "splithttp" if c.xhttp_h3()? => " XHTTP HTTP/3",
                "xhttp" | "splithttp" => " XHTTP",
                "grpc" => " gRPC",
                "h2" | "http" => " HTTP/2",
                "ws" | "websocket" => " WebSocket",
                _ if c.transport["header"]["type"] == "http" => " TCP+HTTP",
                _ if c.obfs == "salamander" => " Salamander",
                _ => "",
            };
            let cert = match c.cert_config.as_ref().map(|v| v.cert_mode.as_str()) {
                Some("dns") => " DNS-01",
                Some("http") => " HTTP-01",
                _ => "",
            };
            eprintln!(
                "checking node {} {} {transport}{vision}{network}{encryption}{ech}{cert} port {} users {}",
                node.id,
                c.protocol,
                c.server_port,
                snapshot.users[&node.user_set].len()
            );
        }
        runtime.check(snapshot)?;
        println!("configuration valid (check only, no listeners, monitoring or billing)");
        return Ok(());
    }
    let log_listeners = logs.info_enabled();
    let _logging = logs.start(runtime.ledger.clone())?;
    let spool = PathBuf::from(env::var("MICLOUD_STATE").unwrap_or_else(|_| "micloud-state".into()));
    let (tx, mut events) = mpsc::channel(1);
    let monitor = machine.clone();
    tokio::spawn(async move { monitor.monitor(tx).await });
    let (active, rx) = watch::channel(Vec::<u32>::new());
    let (finish, mut done) = tokio::sync::oneshot::channel::<()>();
    let gateway = machine.clone();
    let ledger = runtime.ledger.clone();
    let reports = tokio::spawn(async move {
        loop {
            let stopped =
                tokio::select! {_=sleep(Duration::from_secs(30))=>false,_=&mut done=>true};
            let ids = rx.borrow().clone();
            if let Err(err) = ledger.flush(&gateway, &ids, &spool).await {
                eprintln!("billing: {}", micloud_node::logging::reason(&err))
            }
            gateway.set_backlog(ledger.backlog());
            if stopped {
                break;
            }
        }
    });
    let mut last = Instant::now();
    let mut healthy = false;
    let mut previous = Vec::new();
    let mut prior_errors = std::collections::HashMap::new();
    let mut applied_at = 0u64;
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    };
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        let result = tokio::select! {_= &mut stop=>break, r=machine.refresh()=>r};
        let fetched = result.is_ok();
        let mut failure = "";
        let mut errors = std::collections::HashMap::new();
        let applied = match result {
            Ok((s, bad)) => {
                let forward_ids: Vec<_> = s.forwards.iter().map(|f| f.id).collect();
                runtime.reconcile(s, bad).await.map(|failed| {
                    errors = failed;
                    let confirmed = runtime
                        .ids()
                        .into_iter()
                        .chain(forward_ids)
                        .filter(|id| !errors.contains_key(id))
                        .collect();
                    machine.applied(Some(confirmed))
                })
            }
            Err(e) => Err(e),
        };
        let delay = match applied {
            Ok(()) => {
                last = Instant::now();
                let ids = runtime.ids();
                // The upgrade script consumes the exact readiness marker. Never
                // advertise a partially loaded inventory as a successful upgrade.
                let ready = errors.is_empty() && (api != MachineApi::Legacy || !ids.is_empty());
                if ready && (!healthy || ids != *active.borrow()) {
                    eprintln!("configuration applied, active landing nodes {ids:?}");
                } else if !ready && (healthy || errors != prior_errors || ids != *active.borrow()) {
                    eprintln!("configuration incomplete, active landing nodes {ids:?}");
                }
                healthy = ready;
                active.send_replace(ids);
                if errors.is_empty() { 60 } else { 10 }
            }
            Err(err) => {
                failure = if !fetched {
                    "fetch"
                } else if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
                {
                    "port_busy"
                } else {
                    "apply"
                };
                eprintln!("configuration: {err:#}");
                healthy = false;
                machine.applied(None);
                let revoked = err
                    .downcast_ref::<reqwest::Error>()
                    .and_then(|e| e.status())
                    .is_some_and(|s| matches!(s.as_u16(), 401 | 403));
                if revoked || last.elapsed() > Duration::from_secs(180) {
                    runtime.stop();
                    active.send_replace(Vec::new());
                }
                10
            }
        };
        let checked_at = clock();
        let running = runtime.running();
        if healthy && (running != previous || applied_at == 0) {
            applied_at = checked_at;
        }
        if log_listeners && running != previous {
            for row in &running {
                if !previous.contains(row) {
                    eprintln!(
                        "listener active node={} protocol={} network={} security={} vision={} port={} revision={}",
                        row.id,
                        row.protocol,
                        row.network,
                        row.security,
                        row.vision,
                        row.port,
                        row.revision
                    );
                }
            }
            for old in &previous {
                if !running.iter().any(|row| row.id == old.id) {
                    eprintln!("listener stopped node={} port={}", old.id, old.port);
                }
            }
        }
        previous = running;
        if errors != prior_errors {
            for (id, reason) in &errors {
                if prior_errors.get(id) != Some(reason) {
                    eprintln!("node {id} configuration failed: {reason}")
                }
            }
            prior_errors = errors.clone();
        }
        let details = runtime.status(checked_at, &errors);
        machine.report_runtime(serde_json::json!({
            "checkedAt":checked_at, "appliedAt":applied_at, "error":failure, "nodes":previous,"details":details
        }));
        tokio::select! {_= &mut stop=>break,_=sleep(Duration::from_secs(delay))=>{},Some(())=events.recv()=>{}}
    }
    runtime.stop();
    let _ = finish.send(());
    reports.await?;
    Ok(())
}
