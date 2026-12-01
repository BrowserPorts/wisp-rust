use std::net::IpAddr;

/// A parsed CIDR rule. IPv4-mapped IPv6 rules are stored as the IPv4 range
/// they cover, because candidate addresses are canonicalized the same way
/// before they are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl Cidr {
    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Cidr::V4 { net, prefix }, IpAddr::V4(c)) => {
                prefix_match(u128::from(net), u128::from(u32::from(c)), prefix, 32)
            }
            (Cidr::V6 { net, prefix }, IpAddr::V6(c)) => {
                prefix_match(net, u128::from(c), prefix, 128)
            }
            _ => false,
        }
    }
}

/// Parse an IP or `IP/prefix` rule. The prefix must be plain decimal digits
/// within the family's range. A mapped IPv6 rule (`::ffff:a.b.c.d/N`) counts
/// its prefix over 128 bits, so it needs N of at least 96 and covers the
/// matching IPv4 range.
pub(crate) fn parse_cidr(entry: &str) -> Result<Cidr, &'static str> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err("empty entry");
    }
    let (addr_s, prefix_s) = match entry.split_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (entry, None),
    };
    let addr = addr_s.parse::<IpAddr>().map_err(|_| "not an IP address")?;
    let prefix = match prefix_s {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("prefix length must be decimal digits");
            }
            Some(p.parse::<u8>().map_err(|_| "prefix length out of range")?)
        }
    };
    match addr {
        IpAddr::V4(v4) => {
            let prefix = prefix.unwrap_or(32);
            if prefix > 32 {
                return Err("IPv4 prefix length must be at most 32");
            }
            Ok(Cidr::V4 {
                net: u32::from(v4),
                prefix,
            })
        }
        IpAddr::V6(v6) => {
            let prefix = prefix.unwrap_or(128);
            if prefix > 128 {
                return Err("IPv6 prefix length must be at most 128");
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                if prefix < 96 {
                    return Err("IPv4-mapped IPv6 prefix length must be at least 96");
                }
                return Ok(Cidr::V4 {
                    net: u32::from(v4),
                    prefix: prefix - 96,
                });
            }
            Ok(Cidr::V6 {
                net: u128::from(v6),
                prefix,
            })
        }
    }
}

pub(crate) fn prefix_match(net: u128, cand: u128, prefix: u8, total: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(total - prefix);
    (net >> shift) == (cand >> shift)
}

pub(crate) fn warn_catch_all(name: &str, entries: &[String]) {
    let mut v4 = false;
    let mut v6 = false;
    for entry in entries {
        match parse_cidr(entry) {
            Ok(Cidr::V4 { prefix: 0, .. }) => v4 = true,
            Ok(Cidr::V6 { prefix: 0, .. }) => v6 = true,
            _ => {}
        }
    }
    if name == "wisp.client.parse_real_ip_from" {
        if v4 || v6 {
            tracing::warn!(
                "{name} trusts every {} peer; any client can forge X-Forwarded-For",
                match (v4, v6) {
                    (true, true) => "IPv4 and IPv6",
                    (true, false) => "IPv4",
                    _ => "IPv6",
                }
            );
        }
    } else if v4 != v6 {
        tracing::warn!(
            "{name} has a catch-all rule for {} only; add {} to cover the other address family",
            if v4 { "IPv4" } else { "IPv6" },
            if v4 { "::/0" } else { "0.0.0.0/0" }
        );
    }
}

pub(crate) fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}
