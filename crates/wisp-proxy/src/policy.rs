use crate::dns::{shared_dns, DnsSettings};
use crate::local_addrs;
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use thiserror::Error;
use wisp_config::{normalize_domain_pattern, normalize_hostname, WispServerOptions};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("dns lookup failed for {host}: {source}")]
    DnsLookup {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("dns resolver returned no addresses for {0}")]
    DnsEmpty(String),
    #[error("host '{0}' resolved to a blocked address (private/loopback/ip-literal not allowed)")]
    HostBlocked(String),
    #[error("port {0} not in allowlist")]
    PortBlocked(u16),
    #[error("connect timed out after {0:?}")]
    ConnectTimeout(Duration),
    #[error("tcp connect: {0}")]
    Connect(#[source] std::io::Error),
    #[error("udp bind: {0}")]
    UdpBind(#[source] std::io::Error),
    #[error("host '{0}' not in domain whitelist")]
    DomainNotWhitelisted(String),
    #[error("loopback ip {0} not allowed")]
    LoopbackBlocked(IpAddr),
    #[error("private ip {0} not allowed")]
    PrivateBlocked(IpAddr),
    #[error("address {0} belongs to this server")]
    LocalAddressBlocked(IpAddr),
    #[error("destination host is not a valid name or address")]
    InvalidHost,
}

/// A destination host in its one canonical spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedHost {
    Ip(IpAddr),
    /// Lowercase, no trailing dot, valid labels, never a numeric alias.
    Name(String),
}

impl std::fmt::Display for NormalizedHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

pub fn normalize_host(raw: &str) -> Option<NormalizedHost> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner
            .parse::<Ipv6Addr>()
            .ok()
            .map(|ip| NormalizedHost::Ip(canonical_ip(IpAddr::V6(ip))));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(NormalizedHost::Ip(canonical_ip(ip)));
    }
    let name = normalize_hostname(trimmed)?;
    if is_ipv4_alias(&name) {
        return None;
    }
    Some(NormalizedHost::Name(name))
}

fn is_ipv4_alias(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x")
}

/// Pre-parsed `host_port_whitelist` host matcher so per-stream checks never
/// re-parse CIDR strings or format IP addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRuleHost {
    ExactHost(String),
    ExactIp(IpAddr),
    Range(IpPattern),
}

impl HostRuleHost {
    fn from_normalized(host: String) -> Option<Self> {
        if host.contains('/') {
            IpPattern::parse(&host).map(Self::Range)
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            Some(Self::ExactIp(canonical_ip(ip)))
        } else {
            Some(Self::ExactHost(host))
        }
    }

    fn matches(&self, target: &NormalizedHost) -> bool {
        match (self, target) {
            (Self::ExactHost(rule), NormalizedHost::Name(name)) => rule == name,
            (Self::ExactIp(rule_ip), NormalizedHost::Ip(ip)) => rule_ip == ip,
            (Self::Range(range), NormalizedHost::Ip(ip)) => range.contains(*ip),
            _ => false,
        }
    }
}

/// Connection-establishment policy gates, derived from [`WispServerOptions`].
#[derive(Debug, Clone)]
pub struct HostPolicy {
    pub domain_blacklist: Vec<String>,
    pub domain_whitelist: Option<Vec<String>>,
    pub ip_blacklist: Vec<IpPattern>,
    pub ip_whitelist: Option<Vec<IpPattern>>,
    pub port_blacklist: Vec<u16>,
    pub port_whitelist: Option<Vec<u16>>,
    pub udp_port_whitelist: Option<Vec<u16>>,
    pub host_port_whitelist: Vec<(HostRuleHost, u16)>,
    pub allow_direct_ip: bool,
    pub allow_private_ips: bool,
    pub allow_loopback_ips: bool,
    pub dns: DnsSettings,
}

impl HostPolicy {
    pub fn from_options(o: &WispServerOptions) -> Self {
        let domain_patterns = |list: &[String]| -> Vec<String> {
            list.iter()
                .filter_map(|entry| normalize_domain_pattern(entry))
                .collect()
        };
        Self {
            domain_blacklist: domain_patterns(o.domain_blacklist.as_deref().unwrap_or_default()),
            domain_whitelist: o.domain_whitelist.as_deref().map(domain_patterns),
            ip_blacklist: patterns_from_options(o.ip_blacklist.as_deref()),
            ip_whitelist: o
                .ip_whitelist
                .as_deref()
                .map(|list| patterns_from_options(Some(list))),
            port_blacklist: o.port_blacklist.clone().unwrap_or_default(),
            port_whitelist: o.port_whitelist.clone(),
            udp_port_whitelist: o.udp_port_whitelist.clone(),
            host_port_whitelist: o
                .host_port_whitelist
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter_map(|rule| {
                    rule.normalized_host()
                        .and_then(HostRuleHost::from_normalized)
                        .map(|h| (h, rule.port))
                })
                .collect(),
            allow_direct_ip: o.allow_direct_ip,
            allow_private_ips: o.allow_private_ips,
            allow_loopback_ips: o.allow_loopback_ips,
            dns: DnsSettings::from_options(o),
        }
    }

    pub fn check(&self, host: &str, port: u16) -> Result<(), ProxyError> {
        self.check_host(host, port).map(|_| ())
    }

    pub fn check_host(&self, host: &str, port: u16) -> Result<NormalizedHost, ProxyError> {
        self.check_inner(host, port, false)
    }

    pub fn check_udp_host(&self, host: &str, port: u16) -> Result<NormalizedHost, ProxyError> {
        self.check_inner(host, port, true)
    }

    fn check_inner(&self, host: &str, port: u16, udp: bool) -> Result<NormalizedHost, ProxyError> {
        let normalized = normalize_host(host).ok_or(ProxyError::InvalidHost)?;
        if port == 0 {
            return Err(ProxyError::PortBlocked(0));
        }
        if self.port_blacklist.contains(&port) {
            return Err(ProxyError::PortBlocked(port));
        }
        let udp_ports = self.udp_port_whitelist.as_ref().filter(|_| udp);
        let scoped = udp_ports.is_none() && self.host_rule_admits(&normalized, port);
        if let Some(allowed) = udp_ports.or(self.port_whitelist.as_ref()) {
            if !allowed.contains(&port) && !scoped {
                return Err(ProxyError::PortBlocked(port));
            }
        }
        match &normalized {
            NormalizedHost::Ip(ip) => {
                if !self.allow_direct_ip && !scoped {
                    return Err(ProxyError::HostBlocked(ip.to_string()));
                }
                self.check_ip(*ip)?;
            }
            NormalizedHost::Name(name) => {
                if let Some(whitelist) = &self.domain_whitelist {
                    if !whitelist.iter().any(|p| host_matches(name, p)) {
                        return Err(ProxyError::DomainNotWhitelisted(name.clone()));
                    }
                }
                if self.domain_blacklist.iter().any(|p| host_matches(name, p)) {
                    return Err(ProxyError::HostBlocked(name.clone()));
                }
            }
        }
        Ok(normalized)
    }

    fn host_rule_admits(&self, host: &NormalizedHost, port: u16) -> bool {
        self.host_port_whitelist
            .iter()
            .any(|(allowed_host, allowed_port)| *allowed_port == port && allowed_host.matches(host))
    }

    pub fn admitted_only_by_host_rule(&self, host: &NormalizedHost, port: u16) -> bool {
        self.port_whitelist
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&port))
            && self.host_rule_admits(host, port)
    }

    pub fn check_addr_port(&self, ip: IpAddr, port: u16, udp: bool) -> Result<(), ProxyError> {
        let ip = canonical_ip(ip);
        if port == 0 || self.port_blacklist.contains(&port) {
            return Err(ProxyError::PortBlocked(port));
        }
        let udp_ports = self.udp_port_whitelist.as_ref().filter(|_| udp);
        let scoped = udp_ports.is_none() && self.host_rule_admits(&NormalizedHost::Ip(ip), port);
        if let Some(allowed) = udp_ports.or(self.port_whitelist.as_ref()) {
            if !allowed.contains(&port) && !scoped {
                return Err(ProxyError::PortBlocked(port));
            }
        }
        self.check_ip(ip)
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), ProxyError> {
        let ip = canonical_ip(ip);
        if let Some(whitelist) = &self.ip_whitelist {
            if !whitelist.iter().any(|p| p.contains(ip)) {
                return Err(ProxyError::HostBlocked(ip.to_string()));
            }
        }
        if self.ip_blacklist.iter().any(|p| p.contains(ip)) {
            return Err(ProxyError::HostBlocked(ip.to_string()));
        }
        if !self.allow_loopback_ips && ip.is_loopback() {
            return Err(ProxyError::LoopbackBlocked(ip));
        }
        if !self.allow_private_ips && is_private(ip) {
            return Err(ProxyError::PrivateBlocked(ip));
        }
        if !self.allow_loopback_ips && (ip.is_unspecified() || local_addrs::is_local_address(ip)) {
            return Err(ProxyError::LocalAddressBlocked(ip));
        }
        Ok(())
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
        let host = self.check_host(host, port)?;
        self.resolve_checked(&host, port).await
    }

    pub async fn resolve_udp(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
        let host = self.check_udp_host(host, port)?;
        self.resolve_checked(&host, port).await
    }

    pub async fn resolve_checked(
        &self,
        host: &NormalizedHost,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ProxyError> {
        let ips = match host {
            NormalizedHost::Ip(ip) => vec![*ip],
            NormalizedHost::Name(name) => shared_dns(&self.dns)?.lookup_all(name).await?,
        };
        for ip in &ips {
            self.check_ip(*ip)?;
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPattern {
    addr: IpAddr,
    prefix: u8,
}

impl IpPattern {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (addr_raw, prefix_raw) = match trimmed.split_once('/') {
            Some(parts) => parts,
            None => (trimmed, ""),
        };
        let parsed = addr_raw.parse::<IpAddr>().ok()?;
        let max_prefix = match parsed {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = if prefix_raw.is_empty() {
            max_prefix
        } else {
            prefix_raw.parse::<u8>().ok()?
        };
        if prefix > max_prefix {
            return None;
        }
        if let IpAddr::V6(v6) = parsed {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let prefix = prefix.checked_sub(96)?;
                return Some(Self {
                    addr: IpAddr::V4(v4),
                    prefix,
                });
            }
        }
        Some(Self {
            addr: parsed,
            prefix,
        })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(pattern), IpAddr::V4(candidate)) => prefix_match(
                u32::from(pattern) as u128,
                u32::from(candidate) as u128,
                self.prefix,
                32,
            ),
            (IpAddr::V6(pattern), IpAddr::V6(candidate)) => {
                prefix_match(u128::from(pattern), u128::from(candidate), self.prefix, 128)
            }
            _ => false,
        }
    }
}

fn patterns_from_options(values: Option<&[String]>) -> Vec<IpPattern> {
    values
        .unwrap_or_default()
        .iter()
        .filter_map(|value| IpPattern::parse(value))
        .collect()
}

fn prefix_match(pattern: u128, candidate: u128, prefix: u8, total_bits: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(total_bits - prefix);
    (pattern >> shift) == (candidate >> shift)
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub(crate) fn host_matches(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host == suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|head| head.ends_with('.'))
    } else {
        host == pattern
    }
}

pub(crate) fn is_private(ip: IpAddr) -> bool {
    const V6_ULA_MASK: u16 = 0xfe00;
    const V6_ULA_PREFIX: u16 = 0xfc00;
    const V6_LINK_LOCAL_MASK: u16 = 0xffc0;
    const V6_LINK_LOCAL_PREFIX: u16 = 0xfe80;
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 224
        }
        IpAddr::V6(v6) => {
            let lead = v6.segments()[0];
            v6.is_unspecified()
                || v6.is_multicast()
                || (lead & V6_ULA_MASK) == V6_ULA_PREFIX
                || (lead & V6_LINK_LOCAL_MASK) == V6_LINK_LOCAL_PREFIX
                || v6.segments()[..4] == [0x0100, 0, 0, 0]
                || v6.segments()[..2] == [0x2001, 0x0db8]
                || (lead & 0xe000) != 0x2000
        }
    }
}
