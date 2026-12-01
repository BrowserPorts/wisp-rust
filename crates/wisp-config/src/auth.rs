use crate::cidr::parse_cidr;
use crate::narrow::{
    intersect_domains, intersect_host_ports, intersect_ip_rules, intersect_ports,
    normalize_domain_pattern, union,
};
use crate::options::{
    ConfigError, HostPortRule, Result, WispServerOptions, WISP_BASE_LIMIT_PROFILE,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

/// Per-token restrictions. Unknown keys are rejected, so a misspelled
/// restriction cannot leave a token unrestricted. A policy only narrows the
/// options it is applied to, see [`WispAuthTokenPolicy::apply_to`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WispAuthTokenPolicy {
    #[serde(alias = "limit_profile")]
    pub limit_profile: Option<String>,
    #[serde(alias = "allowed_proxy_providers")]
    pub allowed_proxy_providers: Option<Vec<String>>,
    #[serde(
        alias = "domain_blacklist",
        alias = "hostnameBlacklist",
        alias = "hostname_blacklist"
    )]
    pub domain_blacklist: Option<Vec<String>>,
    #[serde(
        alias = "domain_whitelist",
        alias = "hostnameWhitelist",
        alias = "hostname_whitelist"
    )]
    pub domain_whitelist: Option<Vec<String>>,
    #[serde(alias = "ip_blacklist")]
    pub ip_blacklist: Option<Vec<String>>,
    #[serde(alias = "ip_whitelist")]
    pub ip_whitelist: Option<Vec<String>>,
    #[serde(alias = "port_blacklist")]
    pub port_blacklist: Option<Vec<u16>>,
    #[serde(alias = "port_whitelist")]
    pub port_whitelist: Option<Vec<u16>>,
    #[serde(alias = "host_port_whitelist")]
    pub host_port_whitelist: Option<Vec<HostPortRule>>,
    #[serde(alias = "allow_direct_ip")]
    pub allow_direct_ip: Option<bool>,
    #[serde(alias = "allow_private_ips")]
    pub allow_private_ips: Option<bool>,
    #[serde(alias = "allow_loopback_ips")]
    pub allow_loopback_ips: Option<bool>,
    #[serde(alias = "allow_ip_tunnel")]
    pub allow_ip_tunnel: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct WispResolvedAuth {
    pub options: WispServerOptions,
    pub policy: WispAuthTokenPolicy,
}

impl WispAuthTokenPolicy {
    /// Applies this policy to `base` and returns the narrower options.
    pub fn apply_to(&self, base: &WispServerOptions) -> WispServerOptions {
        let mut out = base.clone();
        if let Some(v) = &self.domain_blacklist {
            out.domain_blacklist = Some(union(base.domain_blacklist.as_deref(), v));
        }
        if let Some(v) = &self.domain_whitelist {
            out.domain_whitelist = Some(intersect_domains(base.domain_whitelist.as_deref(), v));
        }
        if let Some(v) = &self.ip_blacklist {
            out.ip_blacklist = Some(union(base.ip_blacklist.as_deref(), v));
        }
        if let Some(v) = &self.ip_whitelist {
            out.ip_whitelist = Some(intersect_ip_rules(base.ip_whitelist.as_deref(), v));
        }
        if let Some(v) = &self.port_blacklist {
            out.port_blacklist = Some(union(base.port_blacklist.as_deref(), v));
        }
        if let Some(v) = &self.port_whitelist {
            out.port_whitelist = Some(intersect_ports(base.port_whitelist.as_deref(), v));
            out.udp_port_whitelist = base
                .udp_port_whitelist
                .as_deref()
                .map(|udp| intersect_ports(Some(v), udp));
        }
        if self.port_whitelist.is_some() || self.host_port_whitelist.is_some() {
            out.host_port_whitelist = intersect_host_ports(
                base.port_whitelist.as_deref(),
                base.host_port_whitelist.as_deref(),
                self.port_whitelist.as_deref(),
                self.host_port_whitelist.as_deref(),
                out.port_whitelist.as_deref(),
            );
        }
        if let Some(v) = self.allow_direct_ip {
            out.allow_direct_ip = base.allow_direct_ip && v;
        }
        if let Some(v) = self.allow_private_ips {
            out.allow_private_ips = base.allow_private_ips && v;
        }
        if let Some(v) = self.allow_loopback_ips {
            out.allow_loopback_ips = base.allow_loopback_ips && v;
        }
        if let Some(v) = self.allow_ip_tunnel {
            out.allow_ip_tunnel = base.allow_ip_tunnel && v;
        }
        out
    }

    /// Checks the policy on its own: list entries must parse, and an explicit
    /// empty whitelist (which would allow nothing) is an error.
    pub fn validate(&self) -> Result<()> {
        for (name, len) in [
            (
                "domainWhitelist",
                self.domain_whitelist.as_ref().map(Vec::len),
            ),
            ("ipWhitelist", self.ip_whitelist.as_ref().map(Vec::len)),
            ("portWhitelist", self.port_whitelist.as_ref().map(Vec::len)),
        ] {
            if len == Some(0) {
                return Err(ConfigError::Validate(format!(
                    "token policy {name} must not be empty, leave it out to inherit the base list"
                )));
            }
        }
        for (name, entries) in [
            ("domainBlacklist", self.domain_blacklist.as_ref()),
            ("domainWhitelist", self.domain_whitelist.as_ref()),
        ] {
            for entry in entries.into_iter().flatten() {
                if normalize_domain_pattern(entry).is_none() {
                    return Err(ConfigError::Validate(format!(
                        "token policy {name} contains invalid domain pattern {entry}"
                    )));
                }
            }
        }
        for (name, entries) in [
            ("ipBlacklist", self.ip_blacklist.as_ref()),
            ("ipWhitelist", self.ip_whitelist.as_ref()),
        ] {
            for entry in entries.into_iter().flatten() {
                if let Err(reason) = parse_cidr(entry) {
                    return Err(ConfigError::Validate(format!(
                        "token policy {name} contains invalid IP or CIDR {entry} ({reason})"
                    )));
                }
            }
        }
        for rule in self.host_port_whitelist.iter().flatten() {
            if rule.normalized_host().is_none() {
                return Err(ConfigError::Validate(format!(
                    "token policy hostPortWhitelist contains invalid host or port {}:{}",
                    rule.host, rule.port
                )));
            }
        }
        Ok(())
    }
}

pub type WispAuthResolveFuture =
    Pin<Box<dyn Future<Output = Option<WispAuthTokenPolicy>> + Send + 'static>>;

pub trait WispAuthResolver: Send + Sync {
    fn resolve(&self, token: String) -> WispAuthResolveFuture;
}

#[derive(Clone, Default)]
pub struct WispAuthRegistry {
    profiles: Arc<RwLock<HashMap<String, WispServerOptions>>>,
    file_resolver: Arc<RwLock<Option<Arc<dyn WispAuthResolver>>>>,
    resolver: Arc<RwLock<Option<Arc<dyn WispAuthResolver>>>>,
}

impl WispAuthRegistry {
    pub fn register_profile(&self, name: String, options: WispServerOptions) -> bool {
        let normalized = name.trim();
        if normalized.is_empty() || normalized.contains('/') || options.validate().is_err() {
            return false;
        }
        write_recover(&self.profiles).insert(normalized.to_owned(), options);
        true
    }

    pub fn remove_profile(&self, name: &str) -> Option<WispServerOptions> {
        write_recover(&self.profiles).remove(name)
    }

    pub fn profile(&self, name: &str) -> Option<WispServerOptions> {
        read_recover(&self.profiles).get(name).cloned()
    }

    pub fn list_profiles(&self) -> Vec<(String, WispServerOptions)> {
        let mut out: Vec<(String, WispServerOptions)> = read_recover(&self.profiles)
            .iter()
            .map(|(name, options)| (name.clone(), options.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn set_resolver(&self, resolver: Arc<dyn WispAuthResolver>) {
        write_recover(&self.resolver).replace(resolver);
    }

    pub fn set_file_resolver(&self, resolver: Arc<dyn WispAuthResolver>) {
        write_recover(&self.file_resolver).replace(resolver);
    }

    pub fn clear_resolver(&self) {
        write_recover(&self.resolver).take();
    }

    pub async fn resolve(
        &self,
        token: String,
        base: &WispServerOptions,
    ) -> Option<WispResolvedAuth> {
        let file_resolver = read_recover(&self.file_resolver).clone();
        if let Some(resolver) = file_resolver {
            if let Some(policy) = resolver.resolve(token.clone()).await {
                return self.resolve_policy(policy, base);
            }
        }
        let resolver = read_recover(&self.resolver).clone()?;
        let policy = resolver.resolve(token).await?;
        self.resolve_policy(policy, base)
    }

    pub(crate) fn resolve_policy(
        &self,
        policy: WispAuthTokenPolicy,
        base: &WispServerOptions,
    ) -> Option<WispResolvedAuth> {
        let profile_base = if let Some(profile) = policy.limit_profile.as_deref() {
            self.profile(profile)?
        } else {
            self.profile(WISP_BASE_LIMIT_PROFILE)
                .unwrap_or_else(|| base.clone())
        };
        if let Err(error) = policy.validate() {
            tracing::warn!(error = %error, "refusing token with an invalid policy");
            return None;
        }
        let options = policy.apply_to(&profile_base);
        options.validate().ok()?;
        Some(WispResolvedAuth { options, policy })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFileDocument {
    version: u32,
    tokens: Vec<TokenFileEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFileEntry {
    id: String,
    sha256: String,
    #[serde(default)]
    policy: WispAuthTokenPolicy,
}

type LoadedTokens = HashMap<[u8; 32], WispAuthTokenPolicy>;

/// Reloadable, hashed standalone token source. Raw bearer tokens never enter
/// the file and are not retained by the server.
pub struct ReloadingTokenResolver {
    path: std::path::PathBuf,
    tokens: RwLock<Arc<LoadedTokens>>,
}

impl ReloadingTokenResolver {
    pub fn load(path: impl Into<std::path::PathBuf>) -> Result<Self> {
        let path = path.into();
        let tokens = load_token_file(&path)?;
        Ok(Self {
            path,
            tokens: RwLock::new(Arc::new(tokens)),
        })
    }

    pub fn reload(&self) -> Result<()> {
        let replacement = load_token_file(&self.path)?;
        *write_recover(&self.tokens) = Arc::new(replacement);
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl WispAuthResolver for ReloadingTokenResolver {
    fn resolve(&self, token: String) -> WispAuthResolveFuture {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let policy = read_recover(&self.tokens).get(&digest).cloned();
        Box::pin(async move { policy })
    }
}

fn load_token_file(path: &Path) -> Result<LoadedTokens> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ConfigError::Validate(format!(
                "token file {} must not be accessible by group or other users",
                path.display()
            )));
        }
    }
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let document: TokenFileDocument =
        toml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.display().to_string(),
            source,
        })?;
    if document.version != 1 {
        return Err(ConfigError::Validate(format!(
            "token file {} has unsupported version {}",
            path.display(),
            document.version
        )));
    }
    if document.tokens.is_empty() {
        return Err(ConfigError::Validate(format!(
            "token file {} contains no tokens",
            path.display()
        )));
    }
    let mut loaded = HashMap::with_capacity(document.tokens.len());
    let mut ids = HashSet::new();
    for entry in document.tokens {
        if entry.id.trim().is_empty() || !ids.insert(entry.id.clone()) {
            return Err(ConfigError::Validate(
                "token ids must be non-empty and unique".into(),
            ));
        }
        let bytes = hex::decode(&entry.sha256).map_err(|_| {
            ConfigError::Validate(format!("token {} has an invalid SHA-256 digest", entry.id))
        })?;
        let digest: [u8; 32] = bytes.try_into().map_err(|_| {
            ConfigError::Validate(format!("token {} has an invalid SHA-256 digest", entry.id))
        })?;
        entry.policy.validate().map_err(|error| {
            ConfigError::Validate(format!("token {} has an invalid policy: {error}", entry.id))
        })?;
        if loaded.insert(digest, entry.policy).is_some() {
            return Err(ConfigError::Validate("token digests must be unique".into()));
        }
    }
    Ok(loaded)
}

fn read_recover<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_recover<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
