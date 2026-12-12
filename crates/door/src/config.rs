//! The configuration file and the secrets that come from the environment.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This machine's short name. `DOOR_NODE` in the environment overrides it.
    pub node: Option<String>,
    pub data_dir: PathBuf,
    /// Each machine answers for `<node>.<nodes_domain>`: its own health and nothing else.
    pub nodes_domain: Option<String>,
    #[serde(default)]
    pub listen: Listen,
    pub store: Store,
    #[serde(default)]
    pub acme: Acme,
    pub analysis: Option<Analysis>,
    #[serde(default)]
    pub update: Update,
    #[serde(default, rename = "site")]
    pub sites: Vec<Site>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    #[serde(default = "default_http")]
    pub http: Vec<SocketAddr>,
    #[serde(default = "default_https")]
    pub https: Vec<SocketAddr>,
}

impl Default for Listen {
    fn default() -> Self {
        Listen {
            http: default_http(),
            https: default_https(),
        }
    }
}

fn default_http() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0u16; 8], 80))]
}

fn default_https() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0u16; 8], 443))]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Store {
    /// Kept in memory and lost on exit. For tests.
    Memory,
    Local {
        dir: PathBuf,
    },
    /// A Cloudflare R2 bucket. The token comes from `DOOR_R2_TOKEN`.
    R2 {
        account_id: String,
        bucket: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// When false, only certificates already on disk or in the store are used.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "lets_encrypt")]
    pub directory: String,
    pub contact: Option<String>,
}

impl Default for Acme {
    fn default() -> Self {
        Acme {
            enabled: true,
            directory: lets_encrypt(),
            contact: None,
        }
    }
}

fn yes() -> bool {
    true
}

fn lets_encrypt() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Analysis {
    /// The hostname the private analysis site answers on.
    pub host: String,
    /// The passkey relying-party id. Defaults to `host`.
    pub rp_id: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    #[serde(default = "default_repo")]
    pub repo: String,
    #[serde(default = "default_asset")]
    pub asset: String,
    #[serde(default = "default_install_dir")]
    pub install_dir: PathBuf,
    /// The machine that takes a new build first. Every other machine waits for it to have
    /// run that build healthily for `healthy_minutes`.
    pub first: Option<String>,
    #[serde(default = "default_healthy_minutes")]
    pub healthy_minutes: u64,
}

impl Default for Update {
    fn default() -> Self {
        Update {
            repo: default_repo(),
            asset: default_asset(),
            install_dir: default_install_dir(),
            first: None,
            healthy_minutes: default_healthy_minutes(),
        }
    }
}

fn default_repo() -> String {
    "derekbreden/door".to_string()
}

fn default_asset() -> String {
    "door-x86_64-unknown-linux-gnu".to_string()
}

fn default_install_dir() -> PathBuf {
    PathBuf::from("/opt/door")
}

fn default_healthy_minutes() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub name: String,
    pub hosts: Vec<String>,
    /// A static site kept in step with a GitHub repository.
    pub source: Option<Source>,
    /// Or: every request to these hosts is redirected.
    pub redirect: Option<Redirect>,
    pub cache_html: Option<String>,
    pub cache_other: Option<String>,
    /// Whether the site's pages load the recorder of pointer movement and scrolling
    /// ([`crate::hand`]). On unless set to `false`.
    pub hand: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// `owner/name` on GitHub.
    pub repo: String,
    #[serde(rename = "ref", default = "default_ref")]
    pub git_ref: String,
    /// Directory within the repository that holds the site. Empty for the repository root.
    #[serde(default)]
    pub dir: String,
}

fn default_ref() -> String {
    "main".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// Scheme and host to send visitors to, e.g. `https://homesodamachine.com`.
    pub to: String,
    #[serde(default = "default_redirect_status")]
    pub status: u16,
    #[serde(default = "yes")]
    pub keep_path: bool,
}

fn default_redirect_status() -> u16 {
    301
}

/// What the machines run. It is compiled into the binary so that a change to the site list
/// reaches every machine the way a code change does: through a release.
const BUILT_IN: &str = include_str!("../../../config/door.toml");

impl Config {
    /// Reads the configuration from `path`, or the built-in one when no path is given.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Config> {
        let (text, origin) = match path {
            Some(path) => (
                std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?,
                path.display().to_string(),
            ),
            None => (
                BUILT_IN.to_string(),
                "the built-in configuration".to_string(),
            ),
        };
        let config: Config = toml::from_str(&text).with_context(|| format!("parsing {origin}"))?;
        config.check()?;
        Ok(config)
    }

    /// This machine's name: `DOOR_NODE`, else `node` in the configuration, else the system
    /// hostname, which first boot sets to the machine's name.
    pub fn node_name(&self) -> anyhow::Result<String> {
        let name = std::env::var("DOOR_NODE")
            .ok()
            .filter(|name| !name.trim().is_empty())
            .or_else(|| self.node.clone())
            .or_else(system_hostname);
        match name {
            Some(name) if is_label(name.trim()) => Ok(name.trim().to_string()),
            Some(name) => bail!("node name {name:?} must be lowercase letters, digits and dashes"),
            None => bail!("no node name: set DOOR_NODE, or `node` in the configuration"),
        }
    }

    /// The hostname this machine alone answers on, if a nodes domain is configured.
    pub fn node_host(&self, node: &str) -> Option<String> {
        self.nodes_domain
            .as_ref()
            .map(|domain| format!("{node}.{domain}"))
    }

    fn check(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::HashSet::new();
        for site in &self.sites {
            if !is_label(&site.name) {
                bail!(
                    "site name {:?} must be lowercase letters, digits and dashes",
                    site.name
                );
            }
            if site.source.is_some() == site.redirect.is_some() {
                bail!(
                    "site {:?} needs exactly one of `source` or `redirect`",
                    site.name
                );
            }
            if site.hosts.is_empty() {
                bail!("site {:?} has no hosts", site.name);
            }
            for host in &site.hosts {
                if host != &host.to_ascii_lowercase() || host.contains(':') || host.contains('/') {
                    bail!(
                        "host {host:?} of site {:?} must be a bare lowercase hostname",
                        site.name
                    );
                }
                if !seen.insert(host.clone()) {
                    bail!("host {host:?} is listed twice");
                }
            }
            if let Some(redirect) = &site.redirect {
                if !redirect.to.starts_with("https://") && !redirect.to.starts_with("http://") {
                    bail!(
                        "redirect target of site {:?} must start with a scheme",
                        site.name
                    );
                }
                if !matches!(redirect.status, 301 | 302 | 307 | 308) {
                    bail!(
                        "redirect status of site {:?} must be 301, 302, 307 or 308",
                        site.name
                    );
                }
            }
        }
        if let Some(analysis) = &self.analysis
            && !seen.insert(analysis.host.clone())
        {
            bail!("the analysis host {:?} is also a site host", analysis.host);
        }
        Ok(())
    }
}

fn system_hostname() -> Option<String> {
    let text = std::fs::read_to_string("/etc/hostname").ok()?;
    let name = text.trim().split('.').next()?.to_ascii_lowercase();
    if name.is_empty() { None } else { Some(name) }
}

fn is_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Secrets, read once from the environment. `Debug` never shows them.
#[derive(Clone)]
pub struct Secrets {
    master: Option<[u8; 32]>,
    pub r2_token: Option<String>,
    pub bootstrap_code: Option<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("master", &self.master.is_some())
            .field("r2_token", &self.r2_token.is_some())
            .field("bootstrap_code", &self.bootstrap_code.is_some())
            .finish()
    }
}

impl Secrets {
    pub fn from_env() -> anyhow::Result<Secrets> {
        let master = match std::env::var("DOOR_SECRET") {
            Ok(text) => {
                let bytes = hex::decode(text.trim()).context("DOOR_SECRET is not hex")?;
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("DOOR_SECRET must be 32 bytes (64 hex digits)"))?;
                Some(key)
            }
            Err(_) => None,
        };
        Ok(Secrets {
            master,
            r2_token: non_empty("DOOR_R2_TOKEN"),
            bootstrap_code: non_empty("DOOR_BOOTSTRAP_CODE"),
        })
    }

    /// A key for one purpose, derived from the master secret so that every machine holding
    /// the same `DOOR_SECRET` derives the same key.
    pub fn derive(&self, purpose: &str) -> Option<[u8; 32]> {
        let master = self.master.as_ref()?;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, master);
        let tag = ring::hmac::sign(&key, purpose.as_bytes());
        tag.as_ref().try_into().ok()
    }
}

fn non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> anyhow::Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    const BASE: &str = r#"
        node = "ash"
        data_dir = "/var/lib/door"
        nodes_domain = "example.com"
        [store]
        kind = "r2"
        account_id = "abc"
        bucket = "door-records"
        [analysis]
        host = "example.com"
    "#;

    #[test]
    fn a_full_config_parses_with_defaults() {
        let text = format!(
            r#"{BASE}
            [[site]]
            name = "docs"
            hosts = ["docs.example.com"]
            source = {{ repo = "owner/docs", dir = "docs" }}
            [[site]]
            name = "short"
            hosts = ["sho.rt", "www.sho.rt"]
            redirect = {{ to = "https://example.org" }}
            "#
        );
        let config = parse(&text).unwrap();
        assert_eq!(config.listen.https[0].port(), 443);
        assert_eq!(config.sites.len(), 2);
        assert_eq!(config.sites[0].source.as_ref().unwrap().git_ref, "main");
        assert_eq!(config.sites[1].redirect.as_ref().unwrap().status, 301);
        assert_eq!(config.node_host("ash").as_deref(), Some("ash.example.com"));
        assert!(config.acme.enabled);
    }

    #[test]
    fn the_built_in_configuration_is_valid() {
        let config = Config::load(None).unwrap();
        assert!(config.analysis.is_some());
        assert!(!config.sites.is_empty());
    }

    #[test]
    fn mistakes_are_refused() {
        let both = format!(
            r#"{BASE}
            [[site]]
            name = "x"
            hosts = ["x.example.com"]
            source = {{ repo = "o/r" }}
            redirect = {{ to = "https://example.org" }}
            "#
        );
        assert!(parse(&both).is_err());
        let duplicate = format!(
            r#"{BASE}
            [[site]]
            name = "a"
            hosts = ["example.com"]
            source = {{ repo = "o/r" }}
            "#
        );
        assert!(parse(&duplicate).is_err());
        let unknown = format!("{BASE}\nsurprise = 1\n");
        assert!(parse(&unknown).is_err());
    }

    #[test]
    fn derived_keys_differ_by_purpose_and_never_print() {
        let secrets = Secrets {
            master: Some([7u8; 32]),
            r2_token: Some("t".into()),
            bootstrap_code: None,
        };
        let a = secrets.derive("auth").unwrap();
        let b = secrets.derive("share").unwrap();
        assert_ne!(a, b);
        assert_eq!(a, secrets.derive("auth").unwrap());
        let shown = format!("{secrets:?}");
        assert!(!shown.contains("07"));
        assert!(shown.contains("true"));
    }
}
