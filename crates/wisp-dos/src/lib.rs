//! Token-bucket DoS guard with explicit memory and Redis backends.
//!
//! Buckets are stored in sharded maps and the public decision helpers layer
//! per-connection, per-IP, and global limits on top of them. Redis batches are
//! checked and committed atomically through Lua and deny on backend errors.
//!
//! Sentinel: a limit of [`UNLIMITED`] (`u64::MAX`, produced from the `-1` TOML
//! convention) means "no cap". The one exception is the concurrent-connection
//! pair handled by [`ConnectionLimiter`], where `0` means "no cap".

#![forbid(unsafe_code)]

mod bucket;
mod connection;
mod limiters;
mod redis_backend;

#[cfg(test)]
mod tests;

pub use bucket::{ConnectionDosGuard, ConsumeRequest, DosGuard};
pub use connection::{ConnectionGuard, ConnectionLimiter};
pub use limiters::{
    datagram_limit_decision, datagram_limits_active, is_connection_start_allowed,
    is_control_message_allowed, is_dns_resolution_allowed, is_ip_budget_allowed,
    is_tcp_stream_open_allowed, is_tunnel_flow_open_allowed, is_tunnel_packet_allowed,
    tcp_byte_limits_active, DatagramDecision, PreparedDatagramLimiter, PreparedTunnelLimiter,
    TcpByteLimiter, TunnelLimits,
};

#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, Ordering};
use thiserror::Error;
use wisp_config::ConfigError;

pub const SECOND_MS: u64 = 1_000;
pub const MINUTE_MS: u64 = 60_000;
pub const UNLIMITED: u64 = u64::MAX;

/// IPv6 per-IP keys are aggregated to this many leading bits (default /56).
pub const DEFAULT_IPV6_PREFIX: u8 = 56;
static IPV6_PREFIX: AtomicU8 = AtomicU8::new(DEFAULT_IPV6_PREFIX);

/// Shared bucket key for clients whose IP could not be parsed.
const UNIDENTIFIED_KEY: &str = "unidentified";

#[derive(Debug, Error)]
pub enum DosError {
    #[error("rate-limit config: {0}")]
    Config(#[from] ConfigError),
    #[error("invalid Redis URL: {0}")]
    RedisUrl(#[source] redis::RedisError),
}

/// Set the IPv6 aggregation prefix used by per-IP keys (clamped to 16..=64).
pub fn set_ipv6_prefix(bits: u8) {
    IPV6_PREFIX.store(bits.clamp(16, 64), Ordering::Relaxed);
}

/// Normalize a client IP into a per-IP rate-limit key in a single parse pass.
pub(crate) fn dos_ip_key(client_ip: &str) -> String {
    let trimmed = client_ip.trim();
    if trimmed.is_empty() {
        return UNIDENTIFIED_KEY.to_owned();
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.find(']') {
            Some(close) => &rest[..close],
            None => trimmed,
        }
    } else {
        trimmed
    };
    let Ok(addr) = candidate.parse::<IpAddr>() else {
        return UNIDENTIFIED_KEY.to_owned();
    };
    match addr.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) if v6.is_loopback() || v6.is_unspecified() => v6.to_string(),
        IpAddr::V6(v6) => {
            let prefix = IPV6_PREFIX.load(Ordering::Relaxed).clamp(16, 64);
            let masked = u128::from(v6) & (u128::MAX << (128 - u32::from(prefix)));
            format!("{}/{prefix}", Ipv6Addr::from(masked))
        }
    }
}

#[cfg(test)]
pub(crate) fn aggregate_ip_key(key: &str, prefix: u8) -> Option<String> {
    if key.parse::<Ipv4Addr>().is_ok() {
        return Some(key.to_owned());
    }
    let net = key.strip_suffix("/64")?.parse::<Ipv6Addr>().ok()?;
    let prefix = prefix.clamp(16, 64);
    let masked = u128::from(net) & (u128::MAX << (128 - u32::from(prefix)));
    Some(format!("{}/{prefix}", Ipv6Addr::from(masked)))
}
