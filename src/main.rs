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
    if check {
        let snapshot = machine.snapshot().await?;
        anyhow::ensure!(
            api != MachineApi::Legacy || !snapshot.nodes.is_empty(),
            "no legacy landing nodes on this machine"
        );
        for node in &snapshot.nodes {
            let c = &node.config;
            let transport = match (c.protocol.as_str(), c.tls) {
                ("vless", 2) => "REALITY",
                ("anytls", _) | (_, 1) => "TLS",
                _ => "default",
            };
            let vision = if c.flow == "xtls-rprx-vision" {
                " Vision"
            } else {
                ""
            };
            eprintln!(
                "checking node {} {} {transport}{vision} port {} users {}",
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
                eprintln!("billing: {err}")
            }
            if stopped {
                break;
            }
        }
    });
    let mut last = Instant::now();
    let mut healthy = false;
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        let result = tokio::select! {_= &mut stop=>break, r=machine.snapshot()=>r};
        let applied = match result {
            Ok(s) => {
                let ids = s
                    .nodes
                    .iter()
                    .map(|n| n.id)
                    .chain(s.forwards.iter().map(|f| f.id))
                    .collect();
                runtime.apply(s).await.map(|_| machine.applied(Some(ids)))
            }
            Err(e) => Err(e),
        };
        let delay = match applied {
            Ok(()) => {
                last = Instant::now();
                let ids = runtime.ids();
                if !healthy || ids != *active.borrow() {
                    eprintln!("configuration applied, active landing nodes {ids:?}");
                }
                healthy = true;
                active.send_replace(ids);
                60
            }
            Err(err) => {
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
        tokio::select! {_= &mut stop=>break,_=sleep(Duration::from_secs(delay))=>{},Some(())=events.recv()=>{}}
    }
    runtime.stop();
    let _ = finish.send(());
    reports.await?;
    Ok(())
}
