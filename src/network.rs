//! Node-local, opt-in network policy. One DNS cache per named upstream.
//! Bootstrap for the control plane stays on the OS resolver.
use anyhow::{Context, Result, ensure};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig},
    name_server::TokioConnectionProvider,
    proto::xfer::Protocol,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::watch};

const LIMIT: usize = 512 * 1024;
#[cfg(test)]
mod tests;
#[derive(Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Strategy {
    #[default]
    Auto,
    Ipv4First,
    Ipv6First,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    protocol: String,
    address: SocketAddr,
    server_name: Option<String>,
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    suffix: Vec<String>,
    resolver: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Settings {
    sniff: bool,
    strategy: Strategy,
    cache_size: Option<usize>,
    ttl_cap_secs: Option<u64>,
    resolvers: HashMap<String, Server>,
    default: Option<String>,
    rules: Vec<Rule>,
}

#[derive(Default)]
pub(crate) struct Policy {
    pub sniff: bool,
    strategy: Strategy,
    resolvers: HashMap<String, TokioResolver>,
    default: Option<String>,
    rules: Vec<Rule>,
}

fn domain(name: &str) -> Result<String> {
    let host = sni_sniff::host_name(name.as_bytes()).context("invalid DNS name")?;
    ensure!(
        name.trim_end_matches('.').eq_ignore_ascii_case(&host)
            && !name.ends_with("..")
            && host.split('.').all(|s| s.len() <= 63),
        "invalid DNS name"
    );
    Ok(host)
}

impl Policy {
    fn parse(bytes: &[u8], remote: bool) -> Result<Self> {
        Self::build(bytes, remote, |_| {})
    }
    fn build(
        bytes: &[u8],
        remote: bool,
        mut configure: impl FnMut(&mut hickory_resolver::config::ResolverOpts),
    ) -> Result<Self> {
        ensure!(bytes.len() <= LIMIT, "network config too large");
        let mut cfg: Settings = serde_json::from_slice(bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid network configuration at line {} column {}",
                e.line(),
                e.column()
            )
        })?;
        let size = cfg.cache_size.unwrap_or(1024);
        let ttl = cfg.ttl_cap_secs.unwrap_or(600);
        ensure!(
            size <= 65536
                && (1..=86400).contains(&ttl)
                && cfg.resolvers.len() <= 32
                && cfg.rules.len() <= 2048
                && size * cfg.resolvers.len() <= 131072,
            "invalid DNS limits"
        );
        if cfg.resolvers.is_empty() {
            ensure!(
                cfg.default.is_none()
                    && cfg.rules.is_empty()
                    && cfg.cache_size.is_none()
                    && cfg.ttl_cap_secs.is_none(),
                "DNS rules and caching require an upstream"
            );
        } else {
            ensure!(
                cfg.default
                    .as_ref()
                    .is_some_and(|s| cfg.resolvers.contains_key(s)),
                "missing default DNS resolver"
            );
        }
        for rule in &mut cfg.rules {
            ensure!(
                cfg.resolvers.contains_key(&rule.resolver)
                    && !(rule.domain.is_empty() && rule.suffix.is_empty()),
                "invalid DNS rule"
            );
            for name in rule.domain.iter_mut().chain(&mut rule.suffix) {
                *name = domain(name)?;
            }
        }
        let mut resolvers = HashMap::new();
        for (id, s) in cfg.resolvers {
            ensure!(
                !id.trim().is_empty()
                    && s.address.port() != 0
                    && !s.address.ip().is_unspecified()
                    && !s.address.ip().is_multicast(),
                "invalid DNS upstream"
            );
            ensure!(
                !remote || crate::outbound::permitted(s.address.ip(), &[]),
                "remote policy requires public DNS servers"
            );
            let protocol = match s.protocol.as_str() {
                "udp" => Protocol::Udp,
                "tcp" => Protocol::Tcp,
                "dot" => Protocol::Tls,
                "doh" => Protocol::Https,
                _ => anyhow::bail!("invalid DNS protocol"),
            };
            let mut server = NameServerConfig::new(s.address, protocol);
            if matches!(protocol, Protocol::Tls | Protocol::Https) {
                server.tls_dns_name = Some(domain(
                    s.server_name
                        .as_deref()
                        .context("missing DNS TLS server_name")?,
                )?);
            } else {
                ensure!(
                    s.server_name.is_none(),
                    "server_name requires encrypted DNS"
                );
            }
            if let Some(path) = s.path {
                ensure!(
                    protocol == Protocol::Https
                        && path.starts_with('/')
                        && !path.starts_with("//")
                        && !path.contains('#')
                        && path.parse::<http::uri::PathAndQuery>().is_ok(),
                    "invalid DoH path"
                );
                server.http_endpoint = Some(path);
            }
            let mut config = ResolverConfig::new();
            config.add_name_server(server);
            // Only retry truncated UDP answers over TCP to the same server.
            if protocol == Protocol::Udp {
                config.add_name_server(NameServerConfig::new(s.address, Protocol::Tcp));
            }
            let mut builder =
                TokioResolver::builder_with_config(config, TokioConnectionProvider::default());
            let opts = builder.options_mut();
            opts.timeout = Duration::from_secs(3);
            opts.attempts = 2;
            opts.use_hosts_file = ResolveHosts::Never;
            opts.cache_size = size;
            opts.positive_max_ttl = Some(Duration::from_secs(ttl));
            opts.negative_max_ttl = Some(Duration::from_secs(ttl.min(60)));
            opts.ip_strategy = match cfg.strategy {
                Strategy::Ipv4Only => LookupIpStrategy::Ipv4Only,
                Strategy::Ipv6Only => LookupIpStrategy::Ipv6Only,
                _ => LookupIpStrategy::Ipv4AndIpv6,
            };
            configure(opts);
            resolvers.insert(id, builder.build());
        }
        Ok(Self {
            sniff: cfg.sniff,
            strategy: cfg.strategy,
            resolvers,
            default: cfg.default,
            rules: cfg.rules,
        })
    }

    fn select(&self, name: &str) -> Option<&TokioResolver> {
        let id = self
            .rules
            .iter()
            .find(|r| {
                r.domain.iter().any(|v| v == name)
                    || r.suffix.iter().any(|s| {
                        name.strip_suffix(s)
                            .is_some_and(|p| p.is_empty() || p.ends_with('.'))
                    })
            })
            .map(|r| &r.resolver)
            .or(self.default.as_ref())?;
        self.resolvers.get(id)
    }

    pub async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        ensure!(port != 0, "invalid port");
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let mut addresses: Vec<SocketAddr> = if self.resolvers.is_empty() {
            tokio::net::lookup_host((host, port)).await?.collect()
        } else {
            let name = domain(host)?;
            let resolver = self.select(&name).context("missing DNS upstream")?;
            resolver
                .lookup_ip(format!("{name}."))
                .await?
                .iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        };
        match self.strategy {
            Strategy::Ipv4Only => addresses.retain(SocketAddr::is_ipv4),
            Strategy::Ipv6Only => addresses.retain(SocketAddr::is_ipv6),
            Strategy::Ipv4First => addresses.sort_by_key(SocketAddr::is_ipv6),
            Strategy::Ipv6First => addresses.sort_by_key(SocketAddr::is_ipv4),
            Strategy::Auto => {}
        }
        ensure!(!addresses.is_empty(), "no usable DNS answers");
        // Try the alternate family second, even with many same-family answers.
        if let Some(i) = addresses
            .iter()
            .position(|a| a.is_ipv4() != addresses[0].is_ipv4())
        {
            addresses[1..=i].rotate_right(1);
        }
        Ok(addresses)
    }
}

async fn read(source: &str) -> Result<Vec<u8>> {
    read_with(source, reqwest::Client::builder()).await
}
async fn read_with(source: &str, client: reqwest::ClientBuilder) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if std::path::Path::new(source).is_absolute() {
        let file = tokio::fs::File::open(source)
            .await
            .context("open network config")?;
        ensure!(
            file.metadata().await?.is_file(),
            "expected network config file"
        );
        file.take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
    } else {
        let url = reqwest::Url::parse(source).context("expected absolute path or HTTPS URL")?;
        ensure!(
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "expected HTTPS URL without credentials"
        );
        let mut response = client
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?
            .get(url)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "network policy request failed"
        );
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(
                bytes.len() + chunk.len() <= LIMIT,
                "network config too large"
            );
            bytes.extend_from_slice(&chunk);
        }
    }
    ensure!(bytes.len() <= LIMIT, "network config too large");
    Ok(bytes)
}

#[derive(Clone)]
pub(crate) struct Network(watch::Receiver<Arc<Policy>>);
impl Default for Network {
    fn default() -> Self {
        Self(watch::channel(Arc::default()).1)
    }
}
impl Network {
    pub fn current(&self) -> Arc<Policy> {
        self.0.borrow().clone()
    }
    pub async fn load(source: String, refresh: bool) -> Result<Self> {
        let remote = !std::path::Path::new(&source).is_absolute();
        let mut last = read(&source).await?;
        let (tx, rx) = watch::channel(Arc::new(Policy::parse(&last, remote)?));
        if refresh {
            tokio::spawn(async move {
                loop {
                    tokio::select! {_=tx.closed()=>return,_=tokio::time::sleep(Duration::from_secs(300))=>{}}
                    let result = async {
                        let bytes = read(&source).await?;
                        replace(&tx, &mut last, bytes, remote)?;
                        Ok::<_, anyhow::Error>(())
                    }
                    .await;
                    if result.is_err() {
                        eprintln!("network config refresh failed, keeping previous settings");
                    }
                }
            });
        }
        Ok(Self(rx))
    }
}

fn replace(
    tx: &watch::Sender<Arc<Policy>>,
    last: &mut Vec<u8>,
    bytes: Vec<u8>,
    remote: bool,
) -> Result<()> {
    if bytes != *last {
        tx.send_replace(Arc::new(Policy::parse(&bytes, remote)?));
        *last = bytes;
        eprintln!("network config updated");
    }
    Ok(())
}
