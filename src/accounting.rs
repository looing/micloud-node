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

use futures_util::{StreamExt, stream};
use std::sync::atomic::{AtomicU64, Ordering};
type Counter = Arc<[AtomicU64; 2]>;
const MAX_AGE: u64 = 6 * 86400;
fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn eligible(created: u64, now: u64) -> bool {
    created > 0 && created <= now + 300 && now.saturating_sub(created) < MAX_AGE
}
type Online = HashMap<u64, HashMap<IpAddr, u32>>;
type Traffic = HashMap<u64, [u64; 2]>;

#[derive(Default)]
struct State {
    online: HashMap<u32, Online>,
    traffic: HashMap<u32, HashMap<u64, Counter>>,
    retries: HashMap<String, (Instant, u32)>,
    pending: [u64; 4],
    next: HashMap<u64, [Instant; 2]>,
}

#[derive(Clone, Default)]
pub struct Ledger(Arc<Mutex<State>>);

pub struct Session {
    ledger: Ledger,
    bytes: Counter,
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
    #[serde(default)]
    billing_created: u64,
    traffic: Traffic,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<HashMap<u64, u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alive: Option<HashMap<u64, Vec<IpAddr>>>,
}

impl Ledger {
    pub fn backlog(&self) -> [u64; 4] {
        self.0.lock().unwrap().pending
    }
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
            bytes: s
                .traffic
                .entry(node)
                .or_default()
                .entry(user.id)
                .or_default()
                .clone(),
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
        let mut traffic = Traffic::new();
        if let Some(map) = s.traffic.get_mut(&node) {
            map.retain(|uid, c| {
                let pair = [
                    c[0].swap(0, Ordering::Relaxed),
                    c[1].swap(0, Ordering::Relaxed),
                ];
                if pair != [0, 0] {
                    traffic.insert(*uid, pair);
                }
                Arc::strong_count(c) > 1
            });
            if map.is_empty() {
                s.traffic.remove(&node);
            }
        }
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
            billing_created: timestamp(),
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
            for i in 0..2 {
                a[i].fetch_add(p[i], Ordering::Relaxed);
            }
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
        // Reserve time for both lanes. All non-empty fresh batches are durable already.
        let fresh: std::collections::HashSet<_> =
            current.iter().map(|r| r.billing_batch.clone()).collect();
        let send = stream::iter(current)
            .map(|r| self.send(machine, &dir, r))
            .buffer_unordered(4)
            .fold(false, |failed, ok| async move { failed || !ok });
        let failed = tokio::time::timeout(Duration::from_secs(16), send)
            .await
            .unwrap_or(true);
        self.0.lock().unwrap().retries.retain(|_, (due, _)| {
            Instant::now().saturating_duration_since(*due) < Duration::from_secs(3600)
        });
        let mut pending = fs::read_dir(&dir).await?;
        let mut stats = [0u64; 4];
        let now = timestamp();
        let mut queue = std::collections::BinaryHeap::new();
        while let Some(entry) = pending.next_entry().await? {
            let path = entry.path();
            let ext = path.extension().and_then(|x| x.to_str());
            if ext == Some("hold") {
                stats[3] += 1;
                continue;
            }
            if ext != Some("json") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|x| x.to_str()) else {
                continue;
            };
            let meta = entry.metadata().await?;
            let at = meta
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            stats[0] += 1;
            stats[1] += meta.len();
            stats[2] = stats[2].max(now.saturating_sub(at));
            if fresh.contains(id)
                || self
                    .0
                    .lock()
                    .unwrap()
                    .retries
                    .get(id)
                    .is_some_and(|(due, _)| *due > Instant::now())
            {
                continue;
            }
            queue.push((at, path));
            if queue.len() > 24 {
                queue.pop();
            }
        }
        self.0.lock().unwrap().pending = stats;
        let queue = queue.into_sorted_vec();
        let retry = stream::iter(queue.into_iter().take(24))
            .map(|(at, path)| async move {
                let data = fs::read(&path).await?;
                let mut report = match serde_json::from_slice::<Report>(&data) {
                    Ok(r)
                        if r.machine_id == machine.id
                            && !r.traffic.is_empty()
                            && !r.billing_batch.is_empty()
                            && path.file_stem().unwrap() == r.billing_batch.as_str() =>
                    {
                        r
                    }
                    _ => {
                        fs::rename(&path, path.with_extension("hold")).await?;
                        eprintln!("billing: invalid batch isolated");
                        return Ok::<_, anyhow::Error>(false);
                    }
                };
                if report.billing_created == 0 {
                    // Old files predate explicit timestamps. Preserve their original disk age.
                    report.billing_created = at;
                }
                report.online = None;
                report.alive = None;
                Ok(self.send(machine, path.parent().unwrap(), report).await)
            })
            .buffer_unordered(3)
            .fold(false, |bad, result| async move {
                bad || !matches!(result, Ok(true))
            });
        let delayed = tokio::time::timeout(Duration::from_secs(10), retry)
            .await
            .unwrap_or(true);
        ensure!(!failed && !delayed, "reports pending retry");
        Ok(())
    }

    async fn send(&self, machine: &Machine, dir: &Path, report: Report) -> bool {
        let id = &report.billing_batch;
        let path = dir.join(format!("{id}.json"));
        let mut hold = !eligible(report.billing_created, timestamp());
        if !hold {
            match tokio::time::timeout(Duration::from_secs(6), machine.report(&report)).await {
                Ok(Ok(())) => {
                    self.0.lock().unwrap().retries.remove(id);
                    return id.is_empty() || fs::remove_file(path).await.is_ok();
                }
                Ok(Err(err)) => {
                    crate::logging::report_error(Some(report.node_id), &err);
                    hold = err
                        .downcast_ref::<reqwest::Error>()
                        .and_then(|e| e.status())
                        .is_some_and(|s| matches!(s.as_u16(), 410 | 422));
                }
                Err(_) => {}
            }
        }
        if id.is_empty() {
            return false;
        }
        if hold {
            eprintln!(
                "billing: node {} batch held for manual review",
                report.node_id
            );
            if fs::rename(&path, path.with_extension("hold")).await.is_ok() {
                self.0.lock().unwrap().retries.remove(id);
            }
        } else {
            let mut s = self.0.lock().unwrap();
            let (due, n) = s.retries.entry(id.clone()).or_insert((Instant::now(), 0));
            *n = (*n + 1).min(7);
            *due = Instant::now() + Duration::from_secs(15 << *n);
        }
        false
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
        self.bytes[direction].fetch_add(bytes as u64, Ordering::Relaxed);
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
    fn concurrent_flush_neither_loses_nor_duplicates_bytes() {
        let ledger = Ledger::default();
        let u = User {
            id: 42,
            uuid: "test".into(),
            group_ids: vec![],
            speed_limit: 0.,
            device_limit: 0,
            blocked_services: 0,
        };
        let mut total = [0u64; 2];
        std::thread::scope(|scope| {
            let mut writers = Vec::new();
            for _ in 0..8 {
                let s = ledger.open(1, &u, "127.0.0.1".parse().unwrap()).unwrap();
                writers.push(scope.spawn(move || {
                    for _ in 0..50000 {
                        s.record(0, 3);
                        s.record(1, 7);
                    }
                }));
            }
            while writers.iter().any(|h| !h.is_finished()) {
                if let Some([a, b]) = ledger.take(1, 1).traffic.get(&42) {
                    total[0] += a;
                    total[1] += b;
                }
                std::thread::yield_now();
            }
        });
        if let Some([a, b]) = ledger.take(1, 1).traffic.get(&42) {
            total[0] += a;
            total[1] += b;
        }
        assert_eq!(total, [1200000, 2800000]);
        assert!(ledger.take(1, 1).traffic.is_empty());
    }
    #[tokio::test]
    async fn expired_and_corrupt_batches_stay_on_disk_without_delivery() {
        let now = timestamp();
        assert!(eligible(now - MAX_AGE + 1, now));
        assert!(!eligible(now - MAX_AGE, now));
        assert!(!eligible(now + 301, now));
        let root = std::env::temp_dir().join(format!("micloud-hold-{}", uuid::Uuid::new_v4()));
        let dir = root.join("7");
        fs::create_dir_all(&dir).await.unwrap();
        let m = Machine::new(7, "http://127.0.0.1:1", "fixture".into()).unwrap();
        let ledger = Ledger::default();
        let mut old = ledger.take(1, 7);
        old.billing_created = now - MAX_AGE;
        old.billing_batch = uuid::Uuid::new_v4().simple().to_string();
        old.traffic.insert(42, [100, 900]);
        let file = dir.join(format!("{}.json", old.billing_batch));
        let bytes = serde_json::to_vec(&old).unwrap();
        fs::write(&file, &bytes).await.unwrap();
        fs::write(dir.join("broken.json"), b"{").await.unwrap();
        assert!(ledger.flush(&m, &[], &root).await.is_err());
        assert_eq!(fs::read(file.with_extension("hold")).await.unwrap(), bytes);
        ledger.flush(&m, &[], &root).await.unwrap();
        assert_eq!(ledger.backlog(), [0, 0, 0, 2]);
        fs::remove_dir_all(root).await.unwrap();
    }
    #[tokio::test]
    async fn fresh_and_replayed_batches_keep_ids_and_do_not_replay_online() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m = Machine::new(
            7,
            &format!("http://{}", server.local_addr().unwrap()),
            "fixture".into(),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!("micloud-replay-{}", uuid::Uuid::new_v4()));
        let dir = root.join("7");
        fs::create_dir_all(&dir).await.unwrap();
        let ledger = Ledger::default();
        let u = User {
            id: 42,
            uuid: "test".into(),
            group_ids: vec![],
            speed_limit: 0.,
            device_limit: 0,
            blocked_services: 0,
        };
        let conn = ledger.open(1, &u, "127.0.0.1".parse().unwrap()).unwrap();
        conn.record(1, 100);
        let old = ledger.stage(7, &[1], &dir).await.unwrap().pop().unwrap();
        conn.record(0, 200);
        let handler = tokio::spawn(async move {
            for fresh in [true, false] {
                let (socket, _) = server.accept().await.unwrap();
                let mut rd = tokio::io::BufReader::new(socket);
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    assert!(rd.read_line(&mut line).await.unwrap() > 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                        len = n.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; len];
                rd.read_exact(&mut body).await.unwrap();
                let report: Report = serde_json::from_slice(&body).unwrap();
                assert_eq!(report.online.is_some(), fresh);
                assert_eq!(report.alive.is_some(), fresh);
                assert_eq!(report.billing_batch == old.billing_batch, !fresh);
                assert_eq!(report.traffic[&42], if fresh { [200, 0] } else { [0, 100] });
                rd.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"data\":true}").await.unwrap();
            }
        });
        ledger.flush(&m, &[1], &root).await.unwrap();
        handler.await.unwrap();
        assert!(
            fs::read_dir(&dir)
                .await
                .unwrap()
                .next_entry()
                .await
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(root).await.unwrap();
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
