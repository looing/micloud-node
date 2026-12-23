use crate::{
    accounting::Ledger,
    inbound,
    machine::{Config, Snapshot},
    policy::User,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use sha2::{Digest, Sha224};
use std::{collections::HashMap, net::IpAddr, sync::Arc};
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

struct Listener {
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
        })
    }
    pub fn stop(&mut self) {
        self.listeners.clear();
        self.forwards = Default::default();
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
            accounts.insert(set, Arc::new(Accounts::build(users, &configs)?));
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
        let (endpoints, forwards) = self.prepare(snap)?;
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
                let new = if self.listeners.contains_key(&(port, quic)) {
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
        self.forwards.apply(self.bind, forwards).await?;
        // Bind every new port before retiring any of the active listeners.
        self.listeners.retain(|port, _| prepared.contains_key(port));
        for (port, (endpoint, new)) in prepared {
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
                                    Err(_)=>tokio::time::sleep(std::time::Duration::from_millis(200)).await,
                                },
                                result=clients.join_next(),if !clients.is_empty()=>{
                                    #[cfg(feature="interop")]
                                    if let Some(Ok(Err(err)))=result{eprintln!("interop: {err:#}");}
                                    #[cfg(not(feature="interop"))] let _=result;
                                }
                            }
                        }
                    }),
                };
                self.listeners.insert(port, Listener { policy, handle });
            } else {
                let listener = &self.listeners[&port];
                listener.policy.send_if_modified(|old| {
                    if old.id == endpoint.id
                        && old.config == endpoint.config
                        && old.material == endpoint.material
                        && old.accounts == endpoint.accounts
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
