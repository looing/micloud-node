//! ACME is activated only after a complete offline snapshot check.
//! Keep account keys and each certificate/key pair in separate atomic files.
use crate::machine::Certificate;
use anyhow::{Context, Result, bail, ensure};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{sleep, timeout},
};

#[derive(Serialize, Deserialize)]
pub struct Pair {
    pub cert: String,
    key: String,
}
impl Pair {
    pub fn new(cert: &str, key: &str) -> Self {
        Self {
            cert: cert.into(),
            key: key.into(),
        }
    }
    pub fn parse(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let chain = rustls_pemfile::certs(&mut self.cert.as_bytes())
            .collect::<std::io::Result<Vec<_>>>()?;
        ensure!(!chain.is_empty(), "empty certificate chain");
        let key =
            rustls_pemfile::private_key(&mut self.key.as_bytes())?.context("missing TLS key")?;
        Ok((chain, key))
    }
    #[allow(deprecated)]
    fn fresh(&self, domain: &str) -> Result<bool> {
        let (chain, key) = self.parse()?;
        let leaf = rustls::server::ParsedCertificate::try_from(&chain[0])?;
        let name = domain.replace("*.", "test.");
        rustls::client::verify_server_name(&leaf, &ServerName::try_from(name)?)?;
        let (_, cert) = x509_parser::parse_x509_certificate(&chain[0])
            .map_err(|_| anyhow::anyhow!("invalid X509 certificate"))?;
        let v = cert.validity();
        ensure!(v.is_valid(), "certificate expired or not yet valid");
        let lifetime = v.not_after.timestamp() - v.not_before.timestamp();
        let remaining = v.not_after.timestamp() - time::OffsetDateTime::now_utc().unix_timestamp();
        rustls::sign::CertifiedKey::from_der(
            chain,
            key,
            &rustls::crypto::ring::default_provider(),
        )?
        .keys_match()?;
        Ok(remaining > std::cmp::min(30 * 86400, lifetime / 3))
    }
}
fn token(c: &Certificate) -> Result<&str> {
    [
        "CLOUDFLARE_DNS_API_TOKEN",
        "CF_API_TOKEN",
        "CLOUDFLARE_API_TOKEN",
    ]
    .iter()
    .find_map(|k| {
        c.dns_env
            .get(*k)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    })
    .context("Cloudflare requires CLOUDFLARE_DNS_API_TOKEN")
}
pub(crate) fn http_port(c: &Certificate) -> Result<u16> {
    let port = if c.http_port.is_empty() {
        80
    } else {
        c.http_port.parse::<u16>().context("bad ACME http_port")?
    };
    ensure!(port != 0, "zero ACME http_port");
    Ok(port)
}
pub fn validate(c: &Certificate) -> Result<()> {
    match c.cert_mode.as_str() {
        "content" => return Ok(()),
        "dns" => {
            ensure!(
                matches!(
                    c.dns_provider.to_ascii_lowercase().as_str(),
                    "cloudflare" | "cf"
                ),
                "unsupported DNS-01 provider (expected cloudflare)"
            );
            token(c)?;
        }
        "http" => {
            http_port(c)?;
            ensure!(!c.domain.starts_with("*."), "wildcard requires DNS-01");
        }
        _ => bail!("expected cert_mode content, dns or http"),
    }
    let domain = c.domain.trim_start_matches("*.");
    ensure!(
        domain.contains('.')
            && !domain.ends_with('.')
            && !c.domain.starts_with("*.*.")
            && rustls::pki_types::DnsName::try_from(domain).is_ok(),
        "invalid ACME domain"
    );
    ensure!(
        c.email.is_empty() || (c.email.contains('@') && !c.email.contains(char::is_whitespace)),
        "invalid ACME email"
    );
    Ok(())
}
async fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = path.with_extension(uuid::Uuid::new_v4().to_string());
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&temp).await?;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    drop(file);
    fs::rename(temp, path).await?;
    Ok(())
}
#[derive(Debug)]
pub struct Pending;
impl std::fmt::Display for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate not ready")
    }
}
impl std::error::Error for Pending {}
impl Default for Manager {
    fn default() -> Self {
        Self {
            next: Default::default(),
            jobs: Default::default(),
            gate: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}
pub struct Manager {
    next: HashMap<String, Instant>,
    jobs: HashMap<String, tokio::task::JoinHandle<Result<()>>>,
    gate: std::sync::Arc<tokio::sync::Semaphore>,
}
impl Manager {
    pub fn renewal(&self, domain: &str) -> Option<&'static str> {
        if self.jobs.get(domain).is_some_and(|j| !j.is_finished()) {
            Some("pending")
        } else if self.next.get(domain).is_some_and(|at| *at > Instant::now()) {
            Some("retry")
        } else {
            None
        }
    }
    pub async fn resolve(&mut self, c: &Certificate) -> Result<Pair> {
        let base = PathBuf::from(
            std::env::var_os("MICLOUD_STATE").unwrap_or_else(|| "micloud-state".into()),
        )
        .join("acme");
        self.load(&base, c).await
    }
    async fn load(&mut self, base: &Path, c: &Certificate) -> Result<Pair> {
        let dir = base.join(format!("{:x}", Sha256::digest(c.domain.as_bytes())));
        let mut dirs = fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        dirs.mode(0o700);
        dirs.create(&dir).await?;
        let path = dir.join("pair.dat");
        let mut fallback = None;
        if let Ok(bytes) = fs::read(&path).await
            && let Ok(pair) = serde_json::from_slice::<Pair>(&bytes)
            && let Ok(fresh) = pair.fresh(&c.domain)
        {
            if fresh {
                self.next.remove(&c.domain);
                self.jobs.remove(&c.domain);
                return Ok(pair);
            }
            fallback = Some(pair);
        }
        self.jobs.retain(|_, job| !job.is_finished());
        self.next.retain(|_, t| *t > Instant::now());
        if !self.jobs.contains_key(&c.domain) && !self.next.contains_key(&c.domain) {
            self.next
                .insert(c.domain.clone(), Instant::now() + Duration::from_secs(600));
            let request = c.clone();
            let gate = self.gate.clone();
            self.jobs.insert(
                c.domain.clone(),
                tokio::spawn(async move {
                    let _slot = gate.acquire().await?;
                    let result = async {
                        let pair = issue(&dir, &request).await?;
                        pair.fresh(&request.domain)?;
                        write_private(&path, &serde_json::to_vec(&pair)?).await?;
                        Ok::<_, anyhow::Error>(())
                    }
                    .await;
                    if result.is_err() {
                        eprintln!("ACME issue or renewal failed, retry scheduled");
                    }
                    result
                }),
            );
        }
        fallback.ok_or_else(|| Pending.into())
    }
}

async fn account(dir: &Path, c: &Certificate) -> Result<Account> {
    let account_path = dir.join("account.dat");
    let builder = Account::builder()?;
    if account_path.try_exists()? {
        let creds = serde_json::from_slice(&fs::read(account_path).await?)?;
        return Ok(builder.from_credentials(creds).await?);
    }
    let contact = format!("mailto:{}", c.email);
    let contacts = if c.email.is_empty() {
        vec![]
    } else {
        vec![contact.as_str()]
    };
    let (account, creds) = builder
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            LetsEncrypt::Production.url().to_owned(),
            None,
        )
        .await?;
    write_private(&account_path, &serde_json::to_vec(&creds)?).await?;
    Ok(account)
}

async fn issue(dir: &Path, c: &Certificate) -> Result<Pair> {
    let account = timeout(Duration::from_secs(25), account(dir, c))
        .await?
        .map_err(|_| anyhow::anyhow!("ACME account initialization failed"))?;
    let ids = [Identifier::Dns(c.domain.clone())];
    let mut order = timeout(
        Duration::from_secs(20),
        account.new_order(&NewOrder::new(&ids)),
    )
    .await?
    .map_err(|_| anyhow::anyhow!("ACME order failed"))?;
    let mut dns = None;
    let mut http = None;
    let validation = timeout(Duration::from_secs(120), async {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a.map_err(|_| anyhow::anyhow!("ACME authorization failed"))?;
            if a.status == AuthorizationStatus::Valid {
                continue;
            }
            ensure!(
                a.status == AuthorizationStatus::Pending,
                "unexpected ACME authorization status"
            );
            let kind = if c.cert_mode == "dns" {
                ChallengeType::Dns01
            } else {
                ChallengeType::Http01
            };
            let mut challenge = a.challenge(kind).context("ACME challenge unavailable")?;
            let auth = challenge.key_authorization();
            if c.cert_mode == "dns" {
                dns = Some(DnsRecord::create(c, &auth.dns_value()).await?);
                sleep(Duration::from_secs(30)).await;
            } else {
                let listener = TcpListener::bind(("0.0.0.0", http_port(c)?))
                    .await
                    .context("bind ACME HTTP-01 challenge port")?;
                http = Some(tokio::spawn(http_challenge(
                    listener,
                    challenge.token.clone(),
                    auth.as_str().into(),
                )));
            }
            challenge
                .set_ready()
                .await
                .map_err(|_| anyhow::anyhow!("ACME challenge submission failed"))?;
        }
        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|_| {
                anyhow::anyhow!("ACME validation failed, check DNS propagation or port 80")
            })?;
        ensure!(status == OrderStatus::Ready, "ACME challenge rejected");
        Ok::<_, anyhow::Error>(())
    })
    .await;
    if let Some(handle) = http {
        handle.abort();
    }
    if let Some(record) = dns
        && record.remove().await.is_err()
    {
        eprintln!("ACME TXT cleanup failed, verify the challenge record");
    }
    validation??;
    timeout(Duration::from_secs(60), async {
        let key = order
            .finalize()
            .await
            .map_err(|_| anyhow::anyhow!("ACME finalization failed"))?;
        let cert = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|_| anyhow::anyhow!("ACME certificate retrieval failed"))?;
        Ok(Pair { cert, key })
    })
    .await?
}
async fn http_challenge(listener: TcpListener, token: String, proof: String) {
    let path = format!("GET /.well-known/acme-challenge/{token} HTTP/1.");
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _=connections.join_next(),if !connections.is_empty()=>{},
            result=listener.accept(),if connections.len()<32=>{
                let Ok((mut conn,_))=result else{return};
                let (path,proof)=(path.clone(),proof.clone());
                connections.spawn(async move{
                    let _=timeout(Duration::from_secs(4),async{
                        let mut buffer=[0;8192];
                        let mut n=0;
                        while n<buffer.len(){
                            let count=conn.read(&mut buffer[n..]).await?;
                            if count==0{return Ok::<_,std::io::Error>(())}
                            n+=count;
                            if buffer[..n].windows(4).any(|b|b==b"\r\n\r\n"){break}
                        }
                        let response=if buffer[..n].starts_with(path.as_bytes()){
                            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{proof}",proof.len())
                        }else{"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()};
                        conn.write_all(response.as_bytes()).await
                    }).await;
                });
            }
        }
    }
}

const API: &str = "https://api.cloudflare.com/client/v4/zones";
struct DnsRecord {
    client: reqwest::Client,
    url: String,
}
async fn cf(req: reqwest::RequestBuilder) -> Result<Value> {
    let response = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Cloudflare request failed"))?;
    ensure!(
        response.status().is_success(),
        "Cloudflare HTTP {}, check Zone Read / DNS Edit",
        response.status().as_u16()
    );
    let mut value = response
        .json::<Value>()
        .await
        .map_err(|_| anyhow::anyhow!("invalid Cloudflare reply"))?;
    ensure!(value["success"] == true, "Cloudflare DNS operation failed");
    Ok(value["result"].take())
}
impl DnsRecord {
    async fn create(c: &Certificate, proof: &str) -> Result<Self> {
        let mut auth = http::HeaderValue::from_str(&format!("Bearer {}", token(c)?))?;
        auth.set_sensitive(true);
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::AUTHORIZATION, auth);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .build()?;
        let domain = c.domain.trim_start_matches("*.");
        let mut suffix = domain;
        while let Some((_, parent)) = suffix.split_once('.') {
            let zones = cf(client.get(API).query(&[("name", suffix)])).await?;
            if let Some(zone) = zones.as_array().and_then(|a| {
                a.iter().find(|z| {
                    z["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(suffix))
                })
            }) {
                let zone = zone["id"].as_str().context("missing Cloudflare zone id")?;
                let endpoint = format!("{API}/{zone}/dns_records");
                let reply=cf(client.post(&endpoint).json(&json!({"type":"TXT","name":format!("_acme-challenge.{domain}"),"content":proof,"ttl":60}))).await?;
                let id = reply["id"]
                    .as_str()
                    .context("missing Cloudflare record id")?;
                return Ok(Self {
                    client,
                    url: format!("{endpoint}/{id}"),
                });
            }
            suffix = parent;
        }
        bail!("no matching Cloudflare zone")
    }
    async fn remove(self) -> Result<()> {
        cf(self.client.delete(self.url)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pending_certificate_does_not_block_or_duplicate_orders() {
        let mut mgr = Manager::default();
        let block = mgr.gate.clone().acquire_many_owned(2).await.unwrap();
        let base = std::env::temp_dir().join(format!("micloud-pending-{}", uuid::Uuid::new_v4()));
        let c = Certificate {
            domain: "pending.invalid".into(),
            ..Default::default()
        };
        for _ in 0..2 {
            let result = timeout(Duration::from_secs(2), mgr.load(&base, &c))
                .await
                .unwrap();
            assert!(result.err().unwrap().is::<Pending>());
        }
        assert_eq!(mgr.jobs.len(), 1);
        for (_, job) in mgr.jobs.drain() {
            job.abort();
            let _ = job.await;
        }
        drop(block);
        fs::remove_dir_all(base).await.unwrap();
    }
    #[tokio::test]
    async fn cached_dns_certificate_survives_restart_without_issuing() -> Result<()> {
        let c = Certificate {
            cert_mode: "dns".into(),
            domain: "node.example.org".into(),
            dns_provider: "cloudflare".into(),
            dns_env: HashMap::from([("CF_API_TOKEN".into(), "fixture".into())]),
            ..Default::default()
        };
        let base = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let dir = base.join(format!("{:x}", Sha256::digest(c.domain.as_bytes())));
        fs::create_dir_all(&dir).await?;
        let generated = rcgen::generate_simple_self_signed(vec![c.domain.clone()])?;
        let pair = Pair::new(&generated.cert.pem(), &generated.key_pair.serialize_pem());
        assert!(pair.fresh("wrong.example.org").is_err());
        assert!(pair.fresh(&c.domain)?);
        let path = dir.join("pair.dat");
        write_private(&path, &serde_json::to_vec(&pair)?).await?;
        let mut mgr = Manager::default();
        mgr.next
            .insert(c.domain.clone(), Instant::now() + Duration::from_secs(10));
        assert_eq!(mgr.load(&base, &c).await?.cert, pair.cert);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).await?.permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_file(path).await?;
        fs::remove_dir(dir).await?;
        fs::remove_dir(base).await?;
        Ok(())
    }
    #[tokio::test]
    async fn http_challenge_serves_only_active_token() -> Result<()> {
        let socket = TcpListener::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let task = tokio::spawn(http_challenge(socket, "fixture".into(), "proof".into()));
        let http = reqwest::Client::builder().no_proxy().build()?;
        let base = format!("http://{addr}/.well-known/acme-challenge/");
        assert_eq!(http.get(format!("{base}other")).send().await?.status(), 404);
        assert_eq!(
            http.get(format!("{base}fixture"))
                .send()
                .await?
                .text()
                .await?,
            "proof"
        );
        task.abort();
        Ok(())
    }
}
