use crate::policy::{canonical_ip, ProxyError};
use hickory_resolver::{
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig, GOOGLE},
    net::runtime::TokioRuntimeProvider,
    TokioResolver,
};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use wisp_config::{DnsMethod, DnsResultOrder, WispServerOptions};

/// The `dns_*` options a resolver is built from. Resolvers are shared between
/// connections whose settings are equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSettings {
    pub servers: Vec<IpAddr>,
    pub method: DnsMethod,
    pub result_order: DnsResultOrder,
    pub ttl: u64,
    pub negative_ttl: u64,
    pub cache_max_entries: u64,
    /// Bound on one lookup, from `connect_timeout_ms`.
    pub timeout: Duration,
}

impl DnsSettings {
    pub fn from_options(o: &WispServerOptions) -> Self {
        Self {
            servers: o
                .dns_servers
                .clone()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            method: o.dns_method,
            result_order: o.dns_result_order,
            ttl: o.dns_ttl,
            negative_ttl: o.dns_negative_ttl,
            cache_max_entries: o.dns_cache_max_entries,
            timeout: Duration::from_millis(o.connect_timeout_ms.unwrap_or(10_000).max(1)),
        }
    }
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self::from_options(&WispServerOptions::default())
    }
}

/// Async DNS resolver backed by `hickory-resolver`.
#[derive(Clone)]
pub struct DnsClient {
    resolver: Arc<TokioResolver>,
    method: DnsMethod,
    connect_timeout: Duration,
    result_order: DnsResultOrder,
}

impl DnsClient {
    pub fn new(o: &WispServerOptions) -> Result<Self, ProxyError> {
        Self::from_settings(&DnsSettings::from_options(o))
    }

    pub fn from_settings(settings: &DnsSettings) -> Result<Self, ProxyError> {
        let mut builder = if settings.servers.is_empty() {
            TokioResolver::builder_tokio().unwrap_or_else(|_| {
                TokioResolver::builder_with_config(
                    ResolverConfig::udp_and_tcp(&GOOGLE),
                    TokioRuntimeProvider::default(),
                )
            })
        } else {
            TokioResolver::builder_with_config(
                ResolverConfig::from_parts(
                    None,
                    Vec::new(),
                    settings
                        .servers
                        .iter()
                        .copied()
                        .map(NameServerConfig::udp_and_tcp)
                        .collect(),
                ),
                TokioRuntimeProvider::default(),
            )
        };
        let opts = builder.options_mut();
        opts.cache_size = settings.cache_max_entries;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        if settings.ttl > 0 {
            // `dns_ttl` is a positive cache TTL cap; do not raise `positive_min_ttl`
            // above short upstream record TTLs.
            opts.positive_max_ttl = Some(Duration::from_secs(settings.ttl));
        }
        if settings.negative_ttl > 0 {
            opts.negative_min_ttl = Some(Duration::from_secs(settings.negative_ttl));
            opts.negative_max_ttl = Some(Duration::from_secs(settings.negative_ttl));
        }
        let resolver = builder.build().map_err(|e| ProxyError::DnsLookup {
            host: "resolver initialization".to_owned(),
            source: std::io::Error::other(e),
        })?;
        Ok(Self {
            resolver: Arc::new(resolver),
            method: settings.method,
            connect_timeout: settings.timeout,
            result_order: settings.result_order,
        })
    }

    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        let mut addrs = self.lookup_all(host).await?;
        if matches!(self.method, DnsMethod::Lookup) {
            addrs.truncate(1);
        }
        Ok(addrs)
    }

    pub async fn lookup_all(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![canonical_ip(ip)]);
        }
        let fqdn = if host.ends_with('.') {
            host.to_owned()
        } else {
            format!("{host}.")
        };
        let lookup = tokio::time::timeout(self.connect_timeout, self.resolver.lookup_ip(fqdn))
            .await
            .map_err(|_| ProxyError::ConnectTimeout(self.connect_timeout))?
            .map_err(|e| ProxyError::DnsLookup {
                host: host.to_owned(),
                source: std::io::Error::other(e),
            })?;
        let mut addrs: Vec<IpAddr> = lookup.iter().map(canonical_ip).collect();
        addrs.dedup();
        match self.result_order {
            DnsResultOrder::Verbatim => {}
            DnsResultOrder::Ipv4first => addrs.sort_by_key(|ip| ip.is_ipv6()),
            DnsResultOrder::Ipv6first => addrs.sort_by_key(|ip| ip.is_ipv4()),
        }
        if addrs.is_empty() {
            return Err(ProxyError::DnsEmpty(host.to_owned()));
        }
        Ok(addrs)
    }
}

type SharedResolvers = Vec<((tokio::runtime::Id, DnsSettings), Arc<DnsClient>)>;
static SHARED_RESOLVERS: Mutex<SharedResolvers> = Mutex::new(Vec::new());
const MAX_SHARED_RESOLVERS: usize = 16;

/// The process-wide cached resolver for `settings` on the current runtime,
/// created on first use.
pub fn shared_dns(settings: &DnsSettings) -> Result<Arc<DnsClient>, ProxyError> {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return DnsClient::from_settings(settings).map(Arc::new);
    };
    let id = handle.id();
    {
        let shared = SHARED_RESOLVERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((_, client)) = shared
            .iter()
            .find(|((rt_id, s), _)| *rt_id == id && s == settings)
        {
            return Ok(client.clone());
        }
    }
    let client = Arc::new(DnsClient::from_settings(settings)?);
    let mut shared = SHARED_RESOLVERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, existing)) = shared
        .iter()
        .find(|((rt_id, s), _)| *rt_id == id && s == settings)
    {
        return Ok(existing.clone());
    }
    if shared.len() >= MAX_SHARED_RESOLVERS {
        shared.remove(0);
    }
    shared.push(((id, settings.clone()), client.clone()));
    Ok(client)
}
