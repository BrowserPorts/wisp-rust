//! Default outbound proxy adapters: policy, cached DNS, TCP and UDP.

#![deny(unsafe_code)]

mod dialer;
mod dns;
mod local_addrs;
mod policy;

#[cfg(test)]
mod tests;

pub use dialer::{
    connect_error_is_retryable, dial_tcp_addrs, interleave_families, resolve_with_policy,
    DestinationResolver, TcpConnector, UdpConnector, DEFAULT_TCP_SOCKET_BUF,
};
pub use dns::{shared_dns, DnsClient, DnsSettings};
pub use policy::{normalize_host, HostPolicy, HostRuleHost, IpPattern, NormalizedHost, ProxyError};
