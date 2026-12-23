use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Clone, Deserialize, PartialEq)]
pub struct User {
    pub id: u64,
    pub uuid: String,
    #[serde(default)]
    pub group_ids: Vec<i32>,
    pub blocked_services: u8,
    pub speed_limit: f64,
    pub device_limit: u32,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    all_users: bool,
    group_ids: Vec<i32>,
    #[serde(rename = "match")]
    targets: Targets,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Action {
    Allow,
    Reject,
    Route {
        protocol: Protocol,
        settings: Settings,
    },
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Direct,
    Socks,
}

#[derive(Clone, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub bind_interface: Option<String>,
    pub server: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
struct Targets {
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    ip_cidr: Vec<IpNet>,
    network: Vec<Network>,
    rule_set: Vec<Category>,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
}
#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Category {
    Ai,
    Openai,
    Streaming,
    Netflix,
    Disney,
    Hbo,
    Youtube,
    Tiktok,
}

fn suffix(host: &str, name: &str) -> bool {
    host.strip_suffix(name)
        .is_some_and(|p| p.is_empty() || p.ends_with('.'))
}
impl Category {
    fn matches(self, host: &str) -> bool {
        use Category::*;
        let names: &[&str] = match self {
            Ai => {
                return Openai.matches(host)
                    || [
                        "claude.ai",
                        "anthropic.com",
                        "gemini.google.com",
                        "generativelanguage.googleapis.com",
                        "aistudio.google.com",
                        "perplexity.ai",
                        "grok.com",
                        "x.ai",
                        "deepseek.com",
                        "copilot.microsoft.com",
                    ]
                    .iter()
                    .any(|n| suffix(host, n));
            }
            Openai => &[
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "sora.com",
            ],
            Streaming => return [Netflix, Disney, Hbo].iter().any(|c| c.matches(host)),
            Netflix => &[
                "netflix.com",
                "netflix.net",
                "nflxvideo.net",
                "nflximg.net",
                "nflxso.net",
                "nflxext.com",
            ],
            Disney => &[
                "disneyplus.com",
                "disney-plus.net",
                "dssott.com",
                "bamgrid.com",
            ],
            Hbo => &["max.com", "hbomax.com", "hbo.com", "hbomaxcdn.com"],
            Youtube => &[
                "youtube.com",
                "youtu.be",
                "youtube-nocookie.com",
                "googlevideo.com",
                "ytimg.com",
                "youtubei.googleapis.com",
            ],
            Tiktok => &[
                "tiktok.com",
                "tiktokcdn.com",
                "tiktokv.com",
                "musical.ly",
                "tiktokcdn-us.com",
            ],
        };
        names.iter().any(|n| suffix(host, n))
    }
}

impl Rule {
    pub fn validate(&mut self) -> Result<()> {
        ensure!(
            self.all_users == self.group_ids.is_empty(),
            "invalid rule scope"
        );
        let t = &mut self.targets;
        ensure!(
            !t.domain.is_empty()
                || !t.domain_suffix.is_empty()
                || !t.ip_cidr.is_empty()
                || !t.rule_set.is_empty(),
            "empty rule"
        );
        for name in t.domain.iter_mut().chain(t.domain_suffix.iter_mut()) {
            ensure!(!name.is_empty(), "empty domain");
            name.make_ascii_lowercase();
        }
        if let Action::Route {
            protocol,
            settings: s,
        } = &self.action
        {
            if let Some(dev) = &s.bind_interface {
                ensure!(
                    (1..=15).contains(&dev.len())
                        && dev
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)),
                    "invalid interface"
                );
            }
            match protocol {
                Protocol::Direct => ensure!(
                    s.bind_interface.is_some()
                        && s.server.is_empty()
                        && s.server_port == 0
                        && s.username.is_empty()
                        && s.password.is_empty(),
                    "invalid interface route"
                ),
                Protocol::Socks => ensure!(
                    !s.server.is_empty()
                        && s.server_port != 0
                        && s.username.is_empty() == s.password.is_empty()
                        && s.username.len() <= 255
                        && s.password.len() <= 255,
                    "invalid SOCKS5 settings"
                ),
            }
        }
        Ok(())
    }
}

pub(crate) fn blocked(mask: u8, host: &str) -> bool {
    if mask == 0 {
        return false;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    [
        (1, Category::Ai),
        (2, Category::Streaming),
        (4, Category::Youtube),
        (8, Category::Tiktok),
    ]
    .iter()
    .any(|(bit, class)| mask & bit != 0 && class.matches(&host))
}

pub fn decide<'a>(rules: &'a [Rule], user: &User, host: &str, network: Network) -> &'a Action {
    matched(rules, user, host, network).unwrap_or(&Action::Allow)
}

/// Preserve explicit denials for either identity. A discovered domain never
/// changes the actual destination or removes an existing route on a miss.
pub(crate) fn route<'a>(
    rules: &'a [Rule],
    user: &User,
    host: &str,
    name: Option<&str>,
    network: Network,
) -> &'a Action {
    let original = decide(rules, user, host, network);
    if matches!(original, Action::Reject) {
        return original;
    }
    let Some(alias) = name.and_then(|s| matched(rules, user, s, network)) else {
        return original;
    };
    if matches!(alias, Action::Allow) {
        return original;
    }
    if matches!(alias, Action::Reject) || matches!(original, Action::Allow) {
        alias
    } else {
        original
    }
}

fn matched<'a>(rules: &'a [Rule], user: &User, host: &str, network: Network) -> Option<&'a Action> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ip = host.parse::<IpAddr>().ok();
    if blocked(user.blocked_services, &host) {
        return Some(&Action::Reject);
    }
    for r in rules {
        let t = &r.targets;
        if !r.all_users && !r.group_ids.iter().any(|g| user.group_ids.contains(g)) {
            continue;
        }
        if !t.network.is_empty() && !t.network.contains(&network) {
            continue;
        }
        if t.domain.contains(&host)
            || t.domain_suffix.iter().any(|n| suffix(&host, n))
            || t.rule_set.iter().any(|c| c.matches(&host))
            || ip.is_some_and(|a| t.ip_cidr.iter().any(|n| n.contains(&a)))
        {
            return Some(&r.action);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tier_before_shared_exit() {
        let mut rules:Vec<Rule> = serde_json::from_str(r#"[{"allUsers":false,"groupIds":[0,5],"match":{"rule_set":["ai","streaming"],"network":["tcp"]},"action":"route","protocol":"direct","settings":{"bind_interface":"eth1"}},{"allUsers":true,"groupIds":[],"match":{"ip_cidr":["2001:db8::/32"]},"action":"reject"}]"#).unwrap();
        for r in &mut rules {
            r.validate().unwrap()
        }
        let mut u:User=serde_json::from_str(r#"{"id":1,"uuid":"u","group_ids":[9,5],"speed_limit":0,"device_limit":3,"blocked_services":3}"#).unwrap();
        for host in [
            "API.OPENAI.COM.",
            "chatgpt.com",
            "www.netflix.com",
            "a.nflxvideo.net",
            "disneyplus.com",
            "2001:db8::1",
        ] {
            assert!(matches!(
                decide(&rules, &u, host, Network::Udp),
                Action::Reject
            ));
        }
        for host in [
            "xopenai.com",
            "openai.com.test",
            "google.com",
            "youtube.com",
            "tiktok.com",
        ] {
            assert!(matches!(
                decide(&rules, &u, host, Network::Tcp),
                Action::Allow
            ));
        }
        u.blocked_services = 12;
        assert!(
            matches!(decide(&rules,&u,"chatgpt.com",Network::Tcp),Action::Route{settings,..} if settings.bind_interface.as_deref()==Some("eth1"))
        );
        assert!(matches!(
            decide(&rules, &u, "chatgpt.com", Network::Udp),
            Action::Allow
        ));
        u.group_ids.clear();
        assert!(matches!(
            decide(&rules, &u, "chatgpt.com", Network::Tcp),
            Action::Allow
        ));
        for host in ["youtube.com", "tiktok.com"] {
            assert!(matches!(
                decide(&rules, &u, host, Network::Tcp),
                Action::Reject
            ));
        }
    }
}
