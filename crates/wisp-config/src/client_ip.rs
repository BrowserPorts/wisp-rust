use crate::cidr::{parse_cidr, Cidr};
use crate::options::WispServerOptions;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Pre-parsed CIDR policy for trusted proxy chains and client IP allow/deny
/// checks so incoming connections do not re-parse CIDR strings on every accept.
#[derive(Debug, Clone)]
pub struct ClientIpPolicy {
    parse_real_ip: bool,
    trusted_proxies: Vec<Cidr>,
    blacklist: Vec<Cidr>,
    whitelist: Option<Vec<Cidr>>,
}

impl ClientIpPolicy {
    pub fn from_options(opts: &WispServerOptions) -> Self {
        let parse_list = |entries: &[String]| -> Vec<Cidr> {
            entries.iter().filter_map(|e| parse_cidr(e).ok()).collect()
        };
        Self {
            parse_real_ip: opts.parse_real_ip,
            trusted_proxies: parse_list(&opts.parse_real_ip_from),
            blacklist: opts
                .client_ip_blacklist
                .as_deref()
                .map(parse_list)
                .unwrap_or_default(),
            whitelist: opts.client_ip_whitelist.as_deref().map(parse_list),
        }
    }

    pub fn resolve_client_ip(&self, peer_ip: &str, forwarded_for: Option<&str>) -> String {
        if !self.parse_real_ip {
            return peer_ip.to_owned();
        }
        let Some(xff) = forwarded_for else {
            return peer_ip.to_owned();
        };
        let Ok(peer) = peer_ip.parse::<IpAddr>() else {
            return peer_ip.to_owned();
        };
        if !ip_in_cidrs(peer, &self.trusted_proxies) {
            return peer_ip.to_owned();
        }
        walk_forwarded_chain_cidrs(peer, xff, &self.trusted_proxies).to_string()
    }

    pub fn resolve_client_ip_checked(
        &self,
        peer_ip: &str,
        forwarded_for: Option<&str>,
    ) -> Option<String> {
        if !self.parse_real_ip {
            return Some(peer_ip.to_owned());
        }
        let xff = forwarded_for?;
        let peer = peer_ip.parse::<IpAddr>().ok()?;
        if !ip_in_cidrs(peer, &self.trusted_proxies) {
            return None;
        }
        Some(walk_forwarded_chain_cidrs(peer, xff, &self.trusted_proxies).to_string())
    }

    pub fn is_client_ip_allowed(&self, client_ip: &str) -> bool {
        let Ok(ip) = client_ip.parse::<IpAddr>() else {
            return false;
        };
        if ip_in_cidrs(ip, &self.blacklist) {
            return false;
        }
        self.whitelist
            .as_ref()
            .is_none_or(|list| ip_in_cidrs(ip, list))
    }

    pub fn is_trusted_proxy_ip(&self, peer_ip: &str) -> bool {
        peer_ip
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip_in_cidrs(ip, &self.trusted_proxies))
    }
}

pub fn resolve_client_ip(
    peer_ip: &str,
    forwarded_for: Option<&str>,
    opts: &WispServerOptions,
) -> String {
    if !opts.parse_real_ip {
        return peer_ip.to_owned();
    }
    let Some(xff) = forwarded_for else {
        return peer_ip.to_owned();
    };
    let Ok(peer) = peer_ip.parse::<IpAddr>() else {
        return peer_ip.to_owned();
    };
    if !ip_in_trusted(peer, &opts.parse_real_ip_from) {
        return peer_ip.to_owned();
    }
    walk_forwarded_chain(peer, xff, &opts.parse_real_ip_from).to_string()
}

pub fn resolve_client_ip_checked(
    peer_ip: &str,
    forwarded_for: Option<&str>,
    opts: &WispServerOptions,
) -> Option<String> {
    if !opts.parse_real_ip {
        return Some(peer_ip.to_owned());
    }
    let xff = forwarded_for?;
    let peer = peer_ip.parse::<IpAddr>().ok()?;
    if !ip_in_trusted(peer, &opts.parse_real_ip_from) {
        return None;
    }
    Some(walk_forwarded_chain(peer, xff, &opts.parse_real_ip_from).to_string())
}

fn walk_forwarded_chain(peer: IpAddr, xff: &str, trusted: &[String]) -> IpAddr {
    let mut nearest_trusted = peer;
    for entry in xff.rsplit(',') {
        if entry.trim().is_empty() {
            continue;
        }
        let Some(ip) = parse_forwarded_entry(entry) else {
            return nearest_trusted;
        };
        if !ip_in_trusted(ip, trusted) {
            return ip;
        }
        nearest_trusted = ip;
    }
    nearest_trusted
}

fn walk_forwarded_chain_cidrs(peer: IpAddr, xff: &str, trusted: &[Cidr]) -> IpAddr {
    let mut nearest_trusted = peer;
    for entry in xff.rsplit(',') {
        if entry.trim().is_empty() {
            continue;
        }
        let Some(ip) = parse_forwarded_entry(entry) else {
            return nearest_trusted;
        };
        if !ip_in_cidrs(ip, trusted) {
            return ip;
        }
        nearest_trusted = ip;
    }
    nearest_trusted
}

fn parse_forwarded_entry(entry: &str) -> Option<IpAddr> {
    fn is_port(port: &str) -> bool {
        !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    }
    let entry = entry.trim();
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if !(tail.is_empty() || tail.strip_prefix(':').is_some_and(is_port)) {
            return None;
        }
        return host.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, port) = entry.rsplit_once(':')?;
    if !is_port(port) {
        return None;
    }
    host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

pub fn is_client_ip_allowed(client_ip: &str, opts: &WispServerOptions) -> bool {
    let Ok(ip) = client_ip.parse::<IpAddr>() else {
        return false;
    };
    if opts
        .client_ip_blacklist
        .as_ref()
        .is_some_and(|entries| entries.iter().any(|entry| cidr_contains(entry, ip)))
    {
        return false;
    }
    opts.client_ip_whitelist
        .as_ref()
        .is_none_or(|entries| entries.iter().any(|entry| cidr_contains(entry, ip)))
}

pub fn is_trusted_proxy_ip(peer_ip: &str, opts: &WispServerOptions) -> bool {
    peer_ip
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip_in_trusted(ip, &opts.parse_real_ip_from))
}

fn ip_in_cidrs(ip: IpAddr, cidrs: &[Cidr]) -> bool {
    cidrs.iter().any(|c| c.contains(ip))
}

fn ip_in_trusted(ip: IpAddr, cidrs: &[String]) -> bool {
    cidrs.iter().any(|c| cidr_contains(c, ip))
}

pub(crate) fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    parse_cidr(cidr).is_ok_and(|cidr| cidr.contains(ip))
}
