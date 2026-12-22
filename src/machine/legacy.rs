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
        let mut users: HashMap<u32, Vec<User>> = HashMap::new();
        let mut nodes = Vec::new();
        for Entry { id, protocol } in inventory.nodes {
            let get = |path| {
                let mut url = self.url(path);
                url.query_pairs_mut()
                    .append_pair("node_id", &id.to_string());
                self.client
                    .get(url)
                    .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
                    .json(&auth)
            };
            let settings: Settings = receive(get("config"), remaining)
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
            let roster: Roster = receive(get("user"), remaining)
                .await
                .with_context(|| format!("legacy users for node {id}"))?;
            let accounts: Vec<User> = roster.users.into_iter().map(User::from).collect();
            // Reuse one index only if credentials, limits and permissions all match.
            let user_set = match users.iter().find(|(_, list)| **list == accounts) {
                Some((&set, _)) => set,
                None => {
                    users.insert(id, accounts);
                    id
                }
            };
            nodes.push(Node {
                id,
                user_set,
                config: settings.config,
                relay_listeners: vec![],
            });
        }
        Ok(Snapshot {
            machine_id: self.id,
            nodes,
            users,
            forwards: vec![],
        })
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
