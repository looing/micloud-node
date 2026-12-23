use crate::{
    accounting::Ledger,
    inbound,
    machine::{Config, Snapshot},
    policy::User,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use sha2::{Digest, Sha224};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

#[derive(Default, PartialEq)]
pub(crate) struct Accounts {
    pub by_id: HashMap<u64, Arc<User>>,
    pub vless: HashMap<[u8; 16], u64>,
    pub trojan: HashMap<[u8; 56], u64>,
    pub anytls: HashMap<[u8; 32], u64>,
    pub vmess: Vec<crate::vmess::Identity>,
}
impl Accounts {
    fn build(users: Vec<User>, configs: &[&Config]) -> Result<Self> {
        let mut index = Self::default();
        let needs = |name: &str| configs.iter().any(|c| c.protocol == name);
        let (vless, trojan, anytls) = (
            needs("vless"),
            needs("trojan"),
            needs("anytls") || needs("hysteria"),
        );
        let vmess = needs("vmess");
        for user in users {
            if vmess {
                index.vmess.push(crate::vmess::Identity::new(&user)?);
            }
            if vless {
                let id = uuid::Uuid::parse_str(&user.uuid).context("invalid VLESS credential")?;
                ensure!(
                    index.vless.insert(*id.as_bytes(), user.id).is_none(),
                    "duplicate UUID"
                )
            }
            if trojan {
                let key = format!("{:x}", Sha224::digest(user.uuid.as_bytes()));
                index.trojan.insert(key.as_bytes().try_into()?, user.id);
            }
            if anytls {
                index
                    .anytls
                    .insert(anytls::password_digest(&user.uuid), user.id);
            }
            index.by_id.insert(user.id, Arc::new(user));
        }
        Ok(index)
    }
}

// Long-lived connections keep their routing configuration and authenticated user,
// never the full account index from a retired machine snapshot.
pub(crate) struct Active {
    pub stats: Arc<crate::logging::Stats>,
    pub network: crate::network::Network,
    pub id: u32,
    pub config: Config,
    pub padding: String,
}

pub(crate) struct Endpoint {
    pub active: Arc<Active>,
    pub accounts: Arc<Accounts>,
    pub tls: Option<TlsAcceptor>,
    pub ech: Option<crate::ech::Acceptor>,
    pub encryption: Option<Arc<rust_xhttp::vless::encryption::Server>>,
    pub xhttp: Option<Arc<crate::xhttp::Hub>>,
    material: Option<[u8; 32]>,
    expires: Option<i64>,
    pub reality: Option<crate::reality::Reality>,
    pub trust: Arc<Vec<IpNet>>,
    pub expect_proxy: bool,
}

impl std::ops::Deref for Endpoint {
    type Target = Active;
    fn deref(&self) -> &Active {
        &self.active
    }
}

impl Endpoint {
    pub(crate) fn admits(&self, user: &User) -> bool {
        self.config.relay_groups.as_ref().is_none_or(|groups| {
            user.group_ids
                .iter()
                .any(|id| groups.binary_search(id).is_ok())
        })
    }

    fn build(
        id: u32,
        mut c: Config,
        accounts: Arc<Accounts>,
        trust: Arc<Vec<IpNet>>,
        network: crate::network::Network,
    ) -> Result<Self> {
        ensure!(
            matches!(
                c.protocol.as_str(),
                "trojan" | "anytls" | "vless" | "hysteria" | "vmess" | "mieru"
            ),
            "unsupported protocol {}",
            c.protocol
        );
        if c.flow == "none" {
            c.flow.clear();
        }
        let v2 = matches!(c.protocol.as_str(), "vless" | "vmess" | "trojan");
        ensure!(c.tls <= 1 || (v2 && c.tls == 2), "invalid TLS mode");
        ensure!(c.multiplex.is_none(), "multiplex is unsupported");
        let xhttp = match c.network.as_str() {
            "" | "tcp" | "raw" => {
                crate::transport::check(&c.transport)?;
                None
            }
            "ws" | "websocket" if v2 => {
                crate::transport::check_ws(&c.transport)?;
                None
            }
            "xhttp" | "splithttp" | "grpc" | "h2" | "http" if v2 => {
                let net = match c.network.as_str() {
                    "splithttp" => "xhttp",
                    "http" => "h2",
                    n => n,
                };
                Some(Arc::new(crate::xhttp::Hub::new(
                    net,
                    &c.transport,
                    c.xhttp_h3()?,
                )?))
            }
            _ => anyhow::bail!("unsupported network for this protocol"),
        };
        ensure!(
            c.protocol == "vless" || matches!(c.decryption.as_str(), "" | "none"),
            "decryption requires VLESS"
        );
        let encryption = crate::encryption::build(&c.decryption)?;
        let uses_tls = c.tls == 1
            || (c.tls == 0 && !matches!(c.protocol.as_str(), "vless" | "vmess" | "mieru"));
        let ech = c.tls_settings["ech"]["enabled"] == true;
        ensure!(
            !ech || (uses_tls && c.protocol != "hysteria"),
            "ECH requires TCP TLS"
        );
        if let Some(hub) = &xhttp {
            ensure!(
                !hub.h3 || (uses_tls && !ech),
                "XHTTP HTTP/3 requires TLS without ECH"
            );
        }
        ensure!(
            c.flow.is_empty()
                || (c.protocol == "vless"
                    && c.flow == "xtls-rprx-vision"
                    && (encryption.is_some()
                        || (c.tls != 0
                            && matches!(c.network.as_str(), "" | "tcp" | "raw")
                            && c.transport["header"]["type"] != "http"
                            && !ech))),
            "Vision requires VLESS Encryption or raw VLESS TLS/REALITY without ECH"
        );
        ensure!(
            c.transport["realIp"]["mode"]
                .as_str()
                .is_none_or(|m| m == "peer"),
            "unsupported realIp.mode (expected peer or trusted PROXY protocol)"
        );
        if c.protocol == "mieru" {
            ensure!(
                (c.mieru_transport.is_empty() || c.mieru_transport.eq_ignore_ascii_case("tcp"))
                    && c.traffic_pattern.is_empty()
                    && c.tls == 0,
                "expected Mieru TCP with default traffic pattern"
            );
        }
        if c.protocol == "hysteria" {
            ensure!(
                c.version == 2
                    && (c.obfs.is_empty()
                        || (c.obfs == "salamander" && c.obfs_password.len() >= 4)),
                "expected Hysteria 2, Salamander requires obfs-password (at least 4 bytes)"
            );
        }
        let expect_proxy = c.relay_groups.is_some() || c.transport["acceptProxyProtocol"] == true;
        ensure!(
            !expect_proxy || !trust.is_empty(),
            "PROXY protocol requires trusted sources"
        );
        let reality = if c.tls == 2 {
            Some(
                crate::reality::Reality::new(&c.tls_settings)
                    .context("REALITY needs server_name, private_key and short_id from Gateway")?,
            )
        } else {
            None
        };
        if ech {
            crate::ech::keys(&c.tls_settings["ech"])?;
        }
        if uses_tls {
            crate::acme::validate(c.cert_config.as_ref().context("missing TLS certificate")?)?;
        } else {
            c.cert_config = None;
        }
        // sing-anytls v0.0.11 default. The Rust crate's first range differs.
        let padding = if c.protocol == "anytls" && c.padding_scheme.is_empty() {
            "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000".to_owned()
        } else {
            c.padding_scheme.join("\n")
        };
        if !padding.is_empty() {
            ensure!(
                anytls::PaddingFactory::new(padding.as_bytes()).is_some(),
                "invalid padding"
            )
        }
        let mut endpoint = Self {
            active: Arc::new(Active {
                stats: crate::logging::node(id, &c.protocol),
                network,
                id,
                config: c,
                padding,
            }),
            accounts,
            tls: None,
            ech: None,
            xhttp,
            encryption,
            material: None,
            expires: None,
            reality,
            trust,
            expect_proxy,
        };
        if let Some(cert) = endpoint
            .config
            .cert_config
            .as_ref()
            .filter(|c| c.cert_mode == "content")
        {
            let pair = crate::acme::Pair::new(&cert.cert_content, &cert.key_content);
            endpoint.install(&pair)?;
        }
        Ok(endpoint)
    }
    fn install(&mut self, pair: &crate::acme::Pair) -> Result<()> {
        let (chain, key) = pair.parse()?;
        self.expires = chain.first().and_then(|der| {
            x509_parser::parse_x509_certificate(der)
                .ok()
                .map(|(_, cert)| cert.validity().not_after.timestamp() * 1000)
        });
        self.material = Some(sha2::Sha256::digest(pair.cert.as_bytes()).into());
        #[allow(deprecated)]
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key.clone_key())?;
        if let Some(hub) = &self.xhttp {
            server.alpn_protocols = hub.alpn();
        } else if matches!(self.config.network.as_str(), "ws" | "websocket") {
            server.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let ech = &self.config.tls_settings["ech"];
        if ech["enabled"] == true {
            self.ech = Some(crate::ech::Acceptor::new(
                ech,
                chain,
                key,
                server.alpn_protocols,
            )?);
        } else {
            self.tls = Some(TlsAcceptor::from(Arc::new(server)));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Running {
    pub id: u32,
    pub revision: u32,
    pub port: u16,
    pub protocol: String,
    pub network: String,
    pub security: &'static str,
    pub vision: bool,
}

struct Listener {
    revision: u32,
    policy: watch::Sender<Arc<Endpoint>>,
    handle: JoinHandle<()>,
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub struct Runtime {
    network: crate::network::Network,
    bind: IpAddr,
    trust: Arc<Vec<IpNet>>,
    pub private_targets: Vec<IpNet>,
    pub ledger: Ledger,
    listeners: HashMap<(u16, bool), Listener>,
    forwards: crate::forward::Forwards,
    certificates: crate::acme::Manager,
    failures: HashMap<u32, tokio::time::Instant>,
    changed: HashMap<u32, (Running, u64)>,
}
impl Runtime {
    pub async fn configure_network(&mut self, source: String, refresh: bool) -> Result<()> {
        self.network = crate::network::Network::load(source, refresh).await?;
        Ok(())
    }
    pub fn new(bind: IpAddr, trust: Vec<IpNet>) -> Result<Self> {
        ensure!(
            trust.iter().all(|n| n.prefix_len() > 0),
            "cannot trust all sources"
        );
        Ok(Self {
            bind,
            network: Default::default(),
            trust: Arc::new(trust),
            private_targets: Vec::new(),
            ledger: Ledger::default(),
            listeners: HashMap::new(),
            forwards: Default::default(),
            certificates: Default::default(),
            failures: Default::default(),
            changed: Default::default(),
        })
    }
    pub fn stop(&mut self) {
        self.listeners.clear();
        self.changed.clear();
        self.failures.clear();
        self.forwards = Default::default();
    }
    // Report the committed landing policy, never the pending snapshot or relay aliases.
    pub fn running(&self) -> Vec<Running> {
        let mut out = Vec::new();
        for (&(port, quic), listener) in &self.listeners {
            let ep = listener.policy.borrow();
            let c = &ep.config;
            if listener.handle.is_finished()
                || c.relay_groups.is_some()
                || quic != (c.protocol == "hysteria")
            {
                continue;
            }
            let network = match c.network.as_str() {
                _ if quic => "quic",
                "" | "tcp" | "raw" if c.transport["header"]["type"] == "http" => "tcp-http",
                "" | "raw" => "tcp",
                "websocket" => "ws",
                "http" => "h2",
                "xhttp" | "splithttp" if ep.xhttp.as_ref().is_some_and(|hub| hub.h3) => "xhttp-h3",
                "splithttp" => "xhttp",
                other => other,
            };
            out.push(Running {
                id: ep.id,
                port,
                revision: listener.revision,
                protocol: c.protocol.clone(),
                network: network.into(),
                security: if ep.reality.is_some() {
                    "reality"
                } else if ep.tls.is_some() || ep.ech.is_some() || quic {
                    "tls"
                } else {
                    "none"
                },
                vision: c.flow == "xtls-rprx-vision",
            });
        }
        out.sort_by_key(|row| row.id);
        out
    }
    pub fn ids(&self) -> Vec<u32> {
        let mut ids: Vec<_> = self
            .listeners
            .values()
            .map(|l| l.policy.borrow().id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
    // Exercise exactly the same account, policy, transport and TLS checks as
    // activation. The old agent can keep ownership of its sockets throughout.
    pub fn check(&self, snap: Snapshot) -> Result<()> {
        self.prepare(snap).map(drop)
    }
    fn prepare(&self, mut snap: Snapshot) -> Result<(Vec<Endpoint>, Vec<crate::forward::Forward>)> {
        snap.validate(snap.machine_id)?;
        let mut accounts = HashMap::new();
        for (set, users) in snap.users {
            let configs = snap
                .nodes
                .iter()
                .filter(|n| n.user_set == set)
                .map(|n| &n.config)
                .collect::<Vec<_>>();
            // Exact roster equality includes limits, entitlements and credentials.
            let cached = configs
                .first()
                .and_then(|c| {
                    self.listeners
                        .get(&(c.server_port, c.protocol == "hysteria"))
                })
                .map(|l| l.policy.borrow().accounts.clone())
                .filter(|a| {
                    let n = users.len();
                    a.by_id.len() == n
                        && configs.iter().all(|c| match c.protocol.as_str() {
                            "vmess" => a.vmess.len() == n,
                            "vless" => a.vless.len() == n,
                            "anytls" | "hysteria" => a.anytls.len() == n,
                            "trojan" => a.trojan.len() == n,
                            _ => true,
                        })
                        && users
                            .iter()
                            .all(|u| a.by_id.get(&u.id).is_some_and(|old| old.as_ref() == u))
                });
            accounts.insert(
                set,
                match cached {
                    Some(a) => a,
                    None => Arc::new(Accounts::build(users, &configs)?),
                },
            );
        }
        let mut endpoints = Vec::new();
        let mut errors = Vec::new();
        for (id, set, mut config) in snap
            .nodes
            .into_iter()
            .flat_map(crate::machine::Node::listeners)
        {
            config.private_targets.clone_from(&self.private_targets);
            let port = config.server_port;
            match Endpoint::build(
                id,
                config,
                accounts[&set].clone(),
                self.trust.clone(),
                self.network.clone(),
            ) {
                Ok(ep) => endpoints.push(ep),
                Err(e) => errors.push(format!("node {id} port {port}: {e:#}")),
            }
        }
        for ep in &endpoints {
            if let Some(cert) = ep
                .config
                .cert_config
                .as_ref()
                .filter(|c| c.cert_mode == "http")
            {
                let challenge = crate::acme::http_port(cert)?;
                if endpoints
                    .iter()
                    .any(|e| e.config.server_port == challenge && e.config.protocol != "hysteria")
                    || snap
                        .forwards
                        .iter()
                        .any(|f| !f.udp && f.listen == challenge)
                {
                    errors.push(format!(
                        "node {} port {}: ACME HTTP-01 port {challenge} conflicts with a listener",
                        ep.id, ep.config.server_port
                    ));
                }
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok((endpoints, snap.forwards))
    }
    pub async fn apply(&mut self, snap: Snapshot) -> Result<()> {
        self.commit(snap, None).await
    }

    pub fn status(&mut self, now: u64, errors: &HashMap<u32, &'static str>) -> serde_json::Value {
        let rows = self.running();
        self.changed
            .retain(|id, _| rows.iter().any(|r| r.id == *id));
        let mut times = HashMap::new();
        for row in rows {
            let id = row.id;
            let state = self.changed.entry(id).or_insert_with(|| (row.clone(), now));
            if state.0 != row {
                *state = (row, now)
            }
            times.insert(id, state.1);
        }
        let mut certs = HashMap::new();
        let mut active = HashMap::new();
        let mut renewing = HashMap::new();
        for listener in self.listeners.values() {
            let ep = listener.policy.borrow();
            if ep.config.relay_groups.is_some() {
                continue;
            }
            if let Some(exp) = ep.expires {
                certs.insert(ep.id, exp);
            }
            if let Some(c) = &ep.config.cert_config
                && c.cert_mode != "content"
                && let Some(status) = self.certificates.renewal(&c.domain)
            {
                renewing.insert(ep.id, status);
            }
            if !active.contains_key(&ep.id) {
                active.insert(ep.id, self.ledger.activity(ep.id).0);
            }
        }
        serde_json::json!({"errors":errors,"applied":times,"expiry":certs,"sessions":active,"renewal":renewing})
    }

    // Nodes that share an old or desired port must commit together (including swaps).
    pub async fn reconcile(
        &mut self,
        mut snap: Snapshot,
        mut errors: HashMap<u32, &'static str>,
    ) -> Result<HashMap<u32, &'static str>> {
        let mut ids = HashSet::new();
        ensure!(
            snap.machine_id > 0
                && snap
                    .nodes
                    .iter()
                    .all(|n| n.id > 0 && !errors.contains_key(&n.id) && ids.insert(n.id)),
            "invalid inventory"
        );
        // Common path: one index for a shared roster across all protocols. The
        // commit binds before publication, so a failure can be retried by group.
        if errors.is_empty()
            && snap.nodes.len() > snap.users.len()
            && self.apply(snap.clone()).await.is_ok()
        {
            self.failures.clear();
            return Ok(errors);
        }
        let mut ports: HashMap<u16, Vec<u32>> = HashMap::new();
        let mut graph: HashMap<u32, Vec<u16>> = HashMap::new();
        for node in &snap.nodes {
            let list = graph.entry(node.id).or_default();
            list.push(node.config.server_port);
            list.extend(node.relay_listeners.iter().map(|r| r.port));
        }
        // A duplicate target cannot displace an unrelated node already using it.
        let mut claims = HashMap::<u16, Vec<u32>>::new();
        for (&id, list) in &graph {
            for &port in list {
                claims.entry(port).or_default().push(id);
            }
        }
        for (port, group) in claims.iter().filter(|(_, g)| g.len() > 1) {
            let owner = self
                .listeners
                .iter()
                .find(|((p, _), _)| p == port)
                .map(|(_, l)| l.policy.borrow().id);
            for &id in group {
                if Some(id) != owner {
                    errors.insert(id, "port_busy");
                }
            }
        }
        snap.nodes.retain(|n| !errors.contains_key(&n.id));
        graph.retain(|id, _| !errors.contains_key(id));
        let occupied: HashSet<_> = graph.values().flatten().copied().collect();
        let mut forward_ids = HashSet::new();
        ensure!(
            snap.forwards.iter().all(|f| f.id > 0
                && !ids.contains(&f.id)
                && !errors.contains_key(&f.id)
                && forward_ids.insert(f.id)),
            "invalid forward identity"
        );
        self.forwards.retain_ids(&forward_ids);
        let mut rules = Snapshot {
            machine_id: snap.machine_id,
            forwards: std::mem::take(&mut snap.forwards),
            nodes: vec![],
            users: HashMap::new(),
        };
        let forward_ok = rules.validate(snap.machine_id).is_ok()
            && !rules.forwards.iter().any(|f| occupied.contains(&f.listen));
        self.listeners.retain(|&(port, _), l| {
            let id = l.policy.borrow().id;
            if let Some(connected) = graph.get_mut(&id) {
                connected.push(port);
                true
            } else {
                errors.get(&id).is_some_and(|e| *e != "denied")
            }
        });
        for (&id, list) in &graph {
            for &port in list {
                ports.entry(port).or_default().push(id);
            }
        }
        let mut nodes: HashMap<_, _> = snap.nodes.into_iter().map(|n| (n.id, n)).collect();
        let mut uses = HashMap::<u32, usize>::new();
        for n in nodes.values() {
            *uses.entry(n.user_set).or_default() += 1;
        }
        while let Some(&id) = nodes.keys().next() {
            let mut todo = vec![id];
            let mut group = HashSet::new();
            let mut part = Snapshot {
                machine_id: snap.machine_id,
                nodes: vec![],
                users: HashMap::new(),
                forwards: vec![],
            };
            while let Some(k) = todo.pop() {
                if !group.insert(k) {
                    continue;
                }
                let n = nodes.remove(&k).unwrap();
                for port in &graph[&k] {
                    if let Some(shared) = ports.remove(port) {
                        todo.extend(shared)
                    }
                }
                let set = n.user_set;
                let left = uses.get_mut(&set).unwrap();
                *left -= 1;
                if !part.users.contains_key(&set) && snap.users.contains_key(&set) {
                    let users = if *left == 0 {
                        snap.users.remove(&set).unwrap()
                    } else {
                        snap.users[&set].clone()
                    };
                    part.users.insert(set, users);
                }
                part.nodes.push(n);
            }
            if let Err(e) = self.commit(part, Some(&group)).await {
                let reason = if e
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|x| x.kind() == std::io::ErrorKind::AddrInUse)
                {
                    "port_busy"
                } else if e.downcast_ref::<crate::acme::Pending>().is_some() {
                    "certificate"
                } else {
                    "apply"
                };
                for k in group {
                    errors.insert(k, reason);
                }
            }
        }
        if !forward_ok
            || self
                .forwards
                .apply(self.bind, rules.forwards)
                .await
                .is_err()
        {
            for &id in &forward_ids {
                errors.insert(id, "apply");
            }
        }
        self.failures.retain(|id, _| errors.contains_key(id));
        for &id in errors.keys() {
            self.failures
                .entry(id)
                .or_insert_with(tokio::time::Instant::now);
        }
        self.listeners.retain(|_, l| {
            self.failures
                .get(&l.policy.borrow().id)
                .is_none_or(|at| at.elapsed().as_secs() < 180)
        });
        forward_ids.retain(|id| {
            self.failures
                .get(id)
                .is_none_or(|at| at.elapsed().as_secs() < 180)
        });
        self.forwards.retain_ids(&forward_ids);
        Ok(errors)
    }

    async fn commit(&mut self, snap: Snapshot, scope: Option<&HashSet<u32>>) -> Result<()> {
        let mut snap = snap;
        let revisions: HashMap<_, _> = snap
            .nodes
            .iter_mut()
            .map(|n| (n.id, std::mem::take(&mut n.config.config_revision)))
            .collect();
        let (endpoints, forwards) = self.prepare(snap)?;
        self.listeners.retain(|_, l| !l.handle.is_finished());
        enum Bound {
            Tcp(TcpListener),
            Quic(crate::hysteria::Server),
        }
        let mut prepared = HashMap::new();
        for mut ep in endpoints {
            let port = ep.config.server_port;
            let quic = ep.config.protocol == "hysteria";
            if let Some(cert) = ep
                .config
                .cert_config
                .as_ref()
                .filter(|c| c.cert_mode != "content")
            {
                let pair = self
                    .certificates
                    .resolve(cert)
                    .await
                    .with_context(|| format!("node {} port {port} ACME", ep.id))?;
                ep.install(&pair)?;
            }
            if let Some(listener) = self.listeners.get(&(port, quic)) {
                let old = listener.policy.borrow();
                if old.id == ep.id && old.config == ep.config {
                    ep.encryption.clone_from(&old.encryption);
                    ep.xhttp.clone_from(&old.xhttp);
                }
            }
            let ep = Arc::new(ep);
            let h3 = ep.xhttp.as_ref().is_some_and(|h| h.h3);
            for quic in std::iter::once(quic).chain(h3.then_some(true)) {
                if quic {
                    crate::hysteria::config(&ep)?;
                }
                let new = if let Some(old) = self.listeners.get(&(port, quic)) {
                    if scope.is_some_and(|set| !set.contains(&old.policy.borrow().id)) {
                        return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse).into());
                    }
                    None
                } else {
                    if quic {
                        Some(Bound::Quic(crate::hysteria::Server::bind(
                            (self.bind, port).into(),
                            &ep,
                        )?))
                    } else {
                        Some(Bound::Tcp(TcpListener::bind((self.bind, port)).await?))
                    }
                };
                ensure!(
                    prepared.insert((port, quic), (ep.clone(), new)).is_none(),
                    "duplicate listener on port {port}"
                );
            }
        }
        if scope.is_none() {
            self.forwards.apply(self.bind, forwards).await?;
        }
        // Bind every new port before retiring any of the active listeners.
        self.listeners.retain(|port, l| {
            prepared.contains_key(port)
                || scope.is_some_and(|set| !set.contains(&l.policy.borrow().id))
        });
        for (port, (endpoint, new)) in prepared {
            let revision = revisions[&endpoint.id];
            if let Some(listener) = new {
                let (policy, rx) = watch::channel(endpoint);
                let ledger = self.ledger.clone();
                let handle = match listener {
                    Bound::Quic(server) => tokio::spawn(server.run(rx, ledger)),
                    Bound::Tcp(listener) => tokio::spawn(async move {
                        let mut clients = JoinSet::new();
                        loop {
                            tokio::select! {
                                incoming=listener.accept()=>match incoming{
                                    Ok((socket,_))=>{clients.spawn(inbound::serve(socket,rx.clone(),ledger.clone()));}
                                    Err(_)=>{rx.borrow().stats.event(crate::logging::Event::Accept);tokio::time::sleep(std::time::Duration::from_millis(200)).await},
                                },
                                _=clients.join_next(),if !clients.is_empty()=>{}
                            }
                        }
                    }),
                };
                self.listeners.insert(
                    port,
                    Listener {
                        revision,
                        policy,
                        handle,
                    },
                );
            } else {
                let listener = self.listeners.get_mut(&port).expect("prepared listener");
                listener.revision = revision;
                listener.policy.send_if_modified(|old| {
                    if old.id == endpoint.id
                        && old.config == endpoint.config
                        && old.material == endpoint.material
                        && (Arc::ptr_eq(&old.accounts, &endpoint.accounts)
                            || old.accounts == endpoint.accounts)
                    {
                        return false;
                    }
                    *old = endpoint;
                    true
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;
    use serde_json::json;
    #[tokio::test]
    async fn expiry_only_removes_the_failing_listener() {
        let mut rt = Runtime::new("127.0.0.1".parse().unwrap(), vec![]).unwrap();
        let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = reserve.local_addr().unwrap().port();
        let b = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        drop(reserve);
        let snapshot = |bad: bool| {
            serde_json::from_value::<Snapshot>(json!({
            "machine_id":1,"users":{"1":[]},"nodes":[
                {"id":283,"user_set":1,"config":{"protocol":"vmess","server_port":a}},
                {"id":454,"user_set":1,"config":{"protocol":if bad {"invalid"} else {"vless"},"server_port":b}}
            ]
        })).unwrap()
        };
        rt.reconcile(snapshot(false), HashMap::new()).await.unwrap();
        let cached = rt.listeners[&(a, false)].policy.borrow().accounts.clone();
        rt.reconcile(snapshot(true), HashMap::new()).await.unwrap();
        assert_eq!(rt.ids(), vec![283, 454]);
        rt.failures.insert(
            454,
            tokio::time::Instant::now() - std::time::Duration::from_secs(181),
        );
        rt.reconcile(snapshot(true), HashMap::new()).await.unwrap();
        assert_eq!(rt.ids(), vec![283]);
        assert!(Arc::ptr_eq(
            &cached,
            &rt.listeners[&(a, false)].policy.borrow().accounts
        ));
        tokio::task::yield_now().await;
        assert!(
            rt.reconcile(snapshot(false), HashMap::new())
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(rt.ids(), vec![283, 454]);
    }
}
