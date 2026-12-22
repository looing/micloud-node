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
    pub id: u32,
    pub config: Config,
    pub padding: String,
}

pub(crate) struct Endpoint {
    pub active: Arc<Active>,
    pub accounts: Arc<Accounts>,
    pub tls: Option<TlsAcceptor>,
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

    fn build(id: u32, c: Config, accounts: Arc<Accounts>, trust: Arc<Vec<IpNet>>) -> Result<Self> {
        ensure!(
            matches!(
                c.protocol.as_str(),
                "trojan" | "anytls" | "vless" | "hysteria" | "vmess" | "mieru"
            ),
            "unsupported protocol {}",
            c.protocol
        );
        ensure!(
            matches!(c.network.as_str(), "" | "tcp" | "raw")
                && (c.flow.is_empty()
                    || (c.protocol == "vless" && c.tls != 0 && c.flow == "xtls-rprx-vision"))
                && c.decryption.is_empty()
                && (c.tls <= 1 || (c.protocol == "vless" && c.tls == 2))
                && c.multiplex.is_none(),
            "unsupported transport"
        );
        ensure!(
            c.tls_settings["ech"]["enabled"] != true
                && c.transport["realIp"]["mode"]
                    .as_str()
                    .is_none_or(|m| m == "peer"),
            "unsupported TLS or IP policy"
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
                c.version == 2 && c.obfs.is_empty(),
                "expected Hysteria 2 without obfuscation"
            );
        }
        let expect_proxy = c.relay_groups.is_some() || c.transport["acceptProxyProtocol"] == true;
        ensure!(
            !expect_proxy || !trust.is_empty(),
            "PROXY protocol requires trusted sources"
        );
        let reality = if c.tls == 2 {
            Some(crate::reality::Reality::new(&c.tls_settings)?)
        } else {
            None
        };
        let tls = if c.tls == 1 || !matches!(c.protocol.as_str(), "vless" | "vmess" | "mieru") {
            let cert = c.cert_config.as_ref().context("missing TLS certificate")?;
            ensure!(cert.cert_mode == "content", "expected pushed certificate");
            let chain = rustls_pemfile::certs(&mut cert.cert_content.as_bytes())
                .collect::<std::io::Result<Vec<_>>>()?;
            let key = rustls_pemfile::private_key(&mut cert.key_content.as_bytes())?
                .context("missing key")?;
            // Keep the same ring provider as reqwest on both Windows and Linux.
            // Rustls deprecates this provider for its lack of post-quantum key exchange.
            #[allow(deprecated)]
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
            Some(TlsAcceptor::from(Arc::new(server)))
        } else {
            None
        };
        let padding = c.padding_scheme.join("\n");
        if !padding.is_empty() {
            ensure!(
                anytls::PaddingFactory::new(padding.as_bytes()).is_some(),
                "invalid padding"
            )
        }
        Ok(Self {
            active: Arc::new(Active {
                id,
                config: c,
                padding,
            }),
            accounts,
            tls,
            reality,
            trust,
            expect_proxy,
        })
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
    bind: IpAddr,
    trust: Arc<Vec<IpNet>>,
    pub private_targets: Vec<IpNet>,
    pub ledger: Ledger,
    listeners: HashMap<(u16, bool), Listener>,
    forwards: crate::forward::Forwards,
}
impl Runtime {
    pub fn new(bind: IpAddr, trust: Vec<IpNet>) -> Result<Self> {
        ensure!(
            trust.iter().all(|n| n.prefix_len() > 0),
            "cannot trust all sources"
        );
        Ok(Self {
            bind,
            trust: Arc::new(trust),
            private_targets: Vec::new(),
            ledger: Ledger::default(),
            listeners: HashMap::new(),
            forwards: Default::default(),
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
        for (id, set, mut config) in snap
            .nodes
            .into_iter()
            .flat_map(crate::machine::Node::listeners)
        {
            config.private_targets.clone_from(&self.private_targets);
            let port = config.server_port;
            let ep = Endpoint::build(id, config, accounts[&set].clone(), self.trust.clone())
                .with_context(|| format!("node {id} port {port}"))?;
            endpoints.push(ep);
        }
        Ok((endpoints, snap.forwards))
    }
    pub async fn apply(&mut self, snap: Snapshot) -> Result<()> {
        let (endpoints, forwards) = self.prepare(snap)?;
        enum Bound {
            Tcp(TcpListener),
            Quic(crate::hysteria::Server),
        }
        let mut prepared = HashMap::new();
        for ep in endpoints {
            let port = ep.config.server_port;
            let quic = ep.config.protocol == "hysteria";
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
            prepared.insert((port, quic), (Arc::new(ep), new));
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
