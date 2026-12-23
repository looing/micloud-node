use crate::{machine::Machine, policy::User};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{fs, time::Instant};

type Online = HashMap<u64, HashMap<IpAddr, u32>>;
type Traffic = HashMap<u64, [u64; 2]>;

#[derive(Default)]
struct State {
    online: HashMap<u32, Online>,
    traffic: HashMap<u32, Traffic>,
    next: HashMap<u64, [Instant; 2]>,
}

#[derive(Clone, Default)]
pub struct Ledger(Arc<Mutex<State>>);

pub struct Session {
    ledger: Ledger,
    node: u32,
    uid: u64,
    ip: IpAddr,
    speed: f64,
    pub(crate) blocked_services: u8,
    started: Instant,
    last_activity: std::sync::atomic::AtomicU64,
}

#[derive(Serialize, Deserialize)]
struct Report {
    node_id: u32,
    machine_id: u32,
    billing_batch: String,
    traffic: Traffic,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<HashMap<u64, u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alive: Option<HashMap<u64, Vec<IpAddr>>>,
}

impl Ledger {
    pub(crate) fn activity(&self, id: u32) -> (u64, usize) {
        let state = self.0.lock().unwrap();
        let Some(users) = state.online.get(&id) else {
            return (0, 0);
        };
        (
            users
                .values()
                .flat_map(|ips| ips.values())
                .map(|n| u64::from(*n))
                .sum(),
            users.len(),
        )
    }
    pub fn open(&self, node: u32, user: &User, ip: IpAddr) -> Result<Session> {
        let mut s = self.0.lock().unwrap();
        let ip = ip.to_canonical();
        if user.device_limit > 0 {
            let active: std::collections::HashSet<_> = s
                .online
                .values()
                .filter_map(|m| m.get(&user.id))
                .flat_map(|ips| ips.keys())
                .collect();
            ensure!(
                active.contains(&ip) || active.len() < user.device_limit as usize,
                "device limit"
            );
        }
        *s.online
            .entry(node)
            .or_default()
            .entry(user.id)
            .or_default()
            .entry(ip)
            .or_default() += 1;
        Ok(Session {
            ledger: self.clone(),
            node,
            uid: user.id,
            ip,
            speed: user.speed_limit,
            blocked_services: user.blocked_services,
            started: Instant::now(),
            last_activity: Default::default(),
        })
    }

    fn take(&self, node: u32, machine: u32) -> Report {
        let mut s = self.0.lock().unwrap();
        let traffic = s.traffic.remove(&node).unwrap_or_default();
        let batch = if traffic.is_empty() {
            String::new()
        } else {
            uuid::Uuid::new_v4().simple().to_string()
        };
        let mut online = HashMap::new();
        let mut alive = HashMap::new();
        if let Some(users) = s.online.get(&node) {
            for (&uid, ips) in users {
                online.insert(uid, ips.values().sum());
                alive.insert(uid, ips.keys().copied().collect());
            }
        }
        Report {
            node_id: node,
            machine_id: machine,
            billing_batch: batch,
            traffic,
            online: Some(online),
            alive: Some(alive),
        }
    }

    fn restore(&self, r: Report) {
        let mut s = self.0.lock().unwrap();
        let t = s.traffic.entry(r.node_id).or_default();
        for (uid, p) in r.traffic {
            let a = t.entry(uid).or_default();
            a[0] += p[0];
            a[1] += p[1];
        }
    }

    // Persist *all* fresh traffic before the first network operation. An older
    // unacknowledged batch must never prevent later intervals from reaching disk.
    async fn stage(&self, machine: u32, nodes: &[u32], dir: &Path) -> Result<Vec<Report>> {
        let mut ids = nodes.to_vec();
        ids.extend(self.0.lock().unwrap().traffic.keys().copied());
        ids.sort_unstable();
        ids.dedup();
        let mut current = Vec::with_capacity(ids.len());
        for id in ids {
            let mut report = self.take(id, machine);
            if !report.traffic.is_empty() {
                // Online snapshots are ephemeral, never replay or spool the clients' IPs.
                let live = (report.online.take(), report.alive.take());
                let path = dir.join(format!("{}.json", report.billing_batch));
                let tmp = path.with_extension("tmp");
                let persist = async {
                    use tokio::io::AsyncWriteExt;
                    let data = serde_json::to_vec(&report)?;
                    let mut f = fs::File::create(&tmp).await?;
                    f.write_all(&data).await?;
                    f.sync_all().await?;
                    drop(f);
                    fs::rename(tmp, &path).await?;
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if let Err(e) = persist {
                    self.restore(report);
                    return Err(e);
                }
                crate::logging::staged(id, report.traffic.values());
                (report.online, report.alive) = live;
            }
            current.push(report);
        }
        Ok(current)
    }

    pub async fn flush(&self, machine: &Machine, nodes: &[u32], dir: &Path) -> Result<()> {
        let dir = dir.join(machine.id.to_string());
        fs::create_dir_all(&dir).await?;
        let current = self.stage(machine.id, nodes, &dir).await?;
        // Bound network time even if one gateway stops replying on a many-node machine.
        tokio::time::timeout(
            Duration::from_secs(26),
            Self::deliver(machine, &dir, current),
        )
        .await?
    }

    async fn deliver(machine: &Machine, dir: &Path, current: Vec<Report>) -> Result<()> {
        let mut pending = fs::read_dir(dir).await?;
        let mut failed = false;
        let fresh: std::collections::HashSet<_> =
            current.iter().map(|r| r.billing_batch.as_str()).collect();
        while let Some(entry) = pending.next_entry().await? {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if fresh.contains(id) {
                continue;
            }
            let load = async {
                let mut report: Report = serde_json::from_slice(&fs::read(&path).await?)?;
                ensure!(
                    report.machine_id == machine.id
                        && !id.is_empty()
                        && report.billing_batch == id
                        && !report.traffic.is_empty(),
                    "invalid billing spool"
                );
                report.online = None;
                report.alive = None;
                machine.report(&report).await?;
                fs::remove_file(&path).await?;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(err) = load {
                crate::logging::report_error(None, &err);
                failed = true;
            }
        }
        for report in current {
            if let Err(err) = machine.report(&report).await {
                crate::logging::report_error(Some(report.node_id), &err);
                failed = true;
            } else if !report.traffic.is_empty() {
                fs::remove_file(dir.join(format!("{}.json", report.billing_batch))).await?;
            }
        }
        ensure!(!failed, "reports pending retry");
        Ok(())
    }
}

impl Session {
    // Reserve a time slot shared by this user across all listeners, per direction.
    pub async fn pace(&self, direction: usize, bytes: usize) {
        if self.speed <= 0. {
            return;
        }
        let due = {
            let mut s = self.ledger.0.lock().unwrap();
            let now = Instant::now();
            let next = &mut s.next.entry(self.uid).or_insert([now; 2])[direction];
            let due = now.max(*next);
            *next = due
                + Duration::from_secs_f64(bytes as f64 * 8. / (self.speed * 1_000_000.).max(1.));
            due
        };
        tokio::time::sleep_until(due).await;
    }
    pub(crate) async fn idle(&self) {
        let mut at = 0;
        loop {
            tokio::time::sleep_until(self.started + Duration::from_secs(at + 300)).await;
            let latest = self
                .last_activity
                .load(std::sync::atomic::Ordering::Relaxed);
            if latest == at {
                return;
            }
            at = latest;
        }
    }

    pub fn record(&self, direction: usize, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.last_activity.store(
            self.started.elapsed().as_secs(),
            std::sync::atomic::Ordering::Relaxed,
        );
        self.ledger
            .0
            .lock()
            .unwrap()
            .traffic
            .entry(self.node)
            .or_default()
            .entry(self.uid)
            .or_default()[direction] += bytes as u64;
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let mut s = self.ledger.0.lock().unwrap();
        let users = s.online.get_mut(&self.node).unwrap();
        let ips = users.get_mut(&self.uid).unwrap();
        let count = ips.get_mut(&self.ip).unwrap();
        *count -= 1;
        if *count == 0 {
            ips.remove(&self.ip);
        }
        if ips.is_empty() {
            users.remove(&self.uid);
        }
        if users.is_empty() {
            s.online.remove(&self.node);
        }
        if !s.online.values().any(|a| a.contains_key(&self.uid)) {
            s.next.remove(&self.uid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unacked_batch_cannot_block_durable_accounting() {
        let root = std::env::temp_dir().join(format!("micloud-retry-{}", uuid::Uuid::new_v4()));
        let dir = root.join("3");
        fs::create_dir_all(&dir).await.unwrap();
        let ledger = Ledger::default();
        let u = User {
            id: 42,
            uuid: "u".into(),
            group_ids: vec![],
            speed_limit: 0.,
            device_limit: 0,
            blocked_services: 0,
        };
        let conn = ledger.open(1, &u, "192.0.2.1".parse().unwrap()).unwrap();
        let mut files = vec![];
        for size in [500, 900] {
            conn.record(1, size);
            let staged = ledger.stage(3, &[1, 1], &dir).await.unwrap();
            assert_eq!(staged.len(), 1);
            assert!(staged[0].alive.is_some());
            files.push(dir.join(format!("{}.json", staged[0].billing_batch)));
        }
        assert_ne!(files[0], files[1]);
        for (file, amount) in files.into_iter().zip([500, 900]) {
            let r: Report = serde_json::from_slice(&fs::read(&file).await.unwrap()).unwrap();
            assert_eq!(r.traffic[&42], [0, amount]);
            assert!(r.online.is_none() && r.alive.is_none());
            fs::remove_file(file).await.unwrap();
        }
        fs::remove_dir(&dir).await.unwrap();
        conn.record(0, 72);
        assert!(ledger.stage(3, &[1], &dir).await.is_err());
        assert_eq!(ledger.take(1, 3).traffic[&42], [72, 0]);
        fs::remove_dir(root).await.unwrap();
    }
    #[test]
    fn devices_and_billing() {
        let l = Ledger::default();
        let u = User {
            id: 42,
            uuid: "u".into(),
            group_ids: vec![],
            speed_limit: 1.,
            device_limit: 1,
            blocked_services: 3,
        };
        let ip = "::ffff:127.0.0.1".parse().unwrap();
        let other = "192.0.2.1".parse().unwrap();
        let a = l.open(1, &u, ip).unwrap();
        let b = l.open(2, &u, "127.0.0.1".parse().unwrap()).unwrap();
        assert!(l.open(2, &u, other).is_err());
        a.record(0, 100);
        a.record(1, 900);
        let r = l.take(1, 3);
        assert_eq!(r.traffic[&42], [100, 900]);
        assert_eq!(r.billing_batch.len(), 32);
        let data = serde_json::to_vec(&r).unwrap();
        assert_eq!(
            serde_json::from_slice::<Report>(&data)
                .unwrap()
                .billing_batch,
            r.billing_batch
        );
        assert!(l.take(1, 3).traffic.is_empty());
        l.restore(r);
        assert_eq!(l.take(1, 3).traffic[&42], [100, 900]);
        drop(a);
        assert!(l.open(1, &u, other).is_err());
        drop(b);
        assert!(l.open(1, &u, other).is_ok());
    }
}
