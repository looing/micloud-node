//! Compatibility with the pre-snapshot *machine* API only. Authentication
//! never falls back to node tokens, query credentials or another API.
use super::{Config, Machine, Node, Snapshot, User, receive};
use anyhow::{Context, Result, ensure};
use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Deserialize)]
struct Inventory {
    nodes: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: u32,
    #[serde(rename = "type")]
    protocol: String,
}

#[derive(Deserialize)]
struct Settings {
    #[serde(flatten)]
    config: Config,
    #[serde(default)]
    custom_outbounds: Value,
    #[serde(default)]
    custom_route_rules: Value,
}

fn unused(v: &Value) -> bool {
    v.is_null()
        || v.as_array().is_some_and(Vec::is_empty)
        || v.as_object().is_some_and(serde_json::Map::is_empty)
}

#[derive(Deserialize)]
struct Roster {
    users: Vec<Account>,
}

// Keep the native snapshot's blocked_services field mandatory. This gateway
// predates service-level entitlements and authorizes via group membership.
#[derive(Deserialize)]
struct Account {
    id: u64,
    uuid: String,
    #[serde(default)]
    group_ids: Vec<i32>,
    #[serde(default)]
    blocked_services: u8,
    speed_limit: f64,
    device_limit: u32,
}

impl From<Account> for User {
    fn from(a: Account) -> Self {
        Self {
            id: a.id,
            uuid: a.uuid,
            group_ids: a.group_ids,
            blocked_services: a.blocked_services,
            speed_limit: a.speed_limit,
            device_limit: a.device_limit,
        }
    }
}

impl Machine {
    pub(super) async fn refresh_legacy(&self) -> Result<(Snapshot, HashMap<u32, &'static str>)> {
        use futures_util::{StreamExt, stream};
        let auth = json!({"machine_id":self.id,"token":self.token});
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
        let mut remaining = super::SNAPSHOT_LIMIT;
        let inventory: Inventory = receive(
            self.client.post(self.url("machine/nodes")).json(&auth),
            &mut remaining,
        )
        .await
        .context("machine inventory")?;
        let mut errors = HashMap::new();
        ensure!(
            inventory
                .nodes
                .iter()
                .all(|n| n.id != 0 && errors.insert(n.id, "fetch").is_none()),
            "invalid inventory"
        );
        let mut result = Snapshot {
            machine_id: self.id,
            nodes: vec![],
            users: HashMap::new(),
            forwards: vec![],
        };
        let budget = std::sync::atomic::AtomicUsize::new(remaining);
        let mut reads = stream::iter(inventory.nodes)
            .map(|entry| async {
                let id = entry.id;
                (id, self.read_node(entry, &budget).await)
            })
            .buffer_unordered(3);
        while let Ok(Some((id, value))) = tokio::time::timeout_at(deadline, reads.next()).await {
            match value {
                Ok((config, accounts)) => {
                    errors.remove(&id);
                    Self::append(&mut result, id, config, accounts);
                }
                Err(e)
                    if e.downcast_ref::<reqwest::Error>()
                        .and_then(|e| e.status())
                        .is_some_and(|s| matches!(s.as_u16(), 401 | 403)) =>
                {
                    errors.insert(id, "denied");
                }
                _ => {}
            }
        }
        result.nodes.sort_by_key(|n| n.id);
        Ok((result, errors))
    }

    fn append(s: &mut Snapshot, id: u32, config: Config, accounts: Vec<User>) {
        let user_set = s
            .users
            .iter()
            .find(|(_, list)| **list == accounts)
            .map(|(&k, _)| k)
            .unwrap_or_else(|| {
                s.users.insert(id, accounts);
                id
            });
        s.nodes.push(Node {
            id,
            user_set,
            config,
            relay_listeners: vec![],
        });
    }

    async fn read_node(
        &self,
        entry: Entry,
        budget: &std::sync::atomic::AtomicUsize,
    ) -> Result<(Config, Vec<User>)> {
        let Entry { id, protocol } = entry;
        let auth = json!({"machine_id":self.id,"token":self.token});

        let get = |path| {
            let mut url = self.url(path);
            url.query_pairs_mut()
                .append_pair("node_id", &id.to_string());
            self.client
                .get(url)
                .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
                .json(&auth)
        };
        let settings: Settings = super::receive_shared(get("config"), budget)
            .await
            .with_context(|| format!("legacy config for node {id}"))?;
        ensure!(
            settings.config.protocol == protocol,
            "legacy protocol mismatch for node {id}"
        );
        ensure!(
            unused(&settings.custom_outbounds) && unused(&settings.custom_route_rules),
            "node {id} uses unsupported custom routing"
        );
        let roster: Roster = super::receive_shared(get("user"), budget)
            .await
            .with_context(|| format!("legacy users for node {id}"))?;
        let accounts: Vec<User> = roster.users.into_iter().map(User::from).collect();

        Ok((settings.config, accounts))
    }

    pub(super) async fn legacy_snapshot(&self, remaining: &mut usize) -> Result<Snapshot> {
        // The old middleware reads JSON on GET as well as POST. Keep machine
        // secrets out of access logs, and never let a proxy cache a roster.
        let auth = json!({"machine_id": self.id, "token": self.token});
        let inventory: Inventory = receive(
            self.client.post(self.url("machine/nodes")).json(&auth),
            remaining,
        )
        .await
        .context("legacy machine inventory")?;
        let mut seen = HashSet::new();
        ensure!(
            inventory
                .nodes
                .iter()
                .all(|n| n.id != 0 && seen.insert(n.id)),
            "invalid legacy inventory"
        );
        let mut s = Snapshot {
            machine_id: self.id,
            nodes: vec![],
            users: HashMap::new(),
            forwards: vec![],
        };
        let budget = std::sync::atomic::AtomicUsize::new(*remaining);
        for entry in inventory.nodes {
            let id = entry.id;
            let (config, accounts) = self.read_node(entry, &budget).await?;
            Self::append(&mut s, id, config, accounts);
        }
        *remaining = budget.into_inner();
        Ok(s)
    }

    pub(super) fn legacy_report<T: Serialize>(
        &self,
        req: RequestBuilder,
        report: &T,
    ) -> Result<RequestBuilder> {
        #[derive(Serialize)]
        struct Authenticated<'a, T> {
            token: &'a str,
            #[serde(flatten)]
            report: &'a T,
        }
        // Only the outgoing request carries credentials. Never change the
        // on-disk batch or its ID when retrying a lost acknowledgement.
        let body = serde_json::to_vec(&Authenticated {
            token: &self.token,
            report,
        })?;
        ensure!(
            body.len() <= 1 << 20,
            "legacy report exceeds 1 MiB authentication limit"
        );
        Ok(req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body))
    }
}
