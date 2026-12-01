//! Strict-object TOML config loader for the Wisp WebTransport server.
//!
//! Every `[wisp.*]` and `[wisp_wt]` section has a typed struct with
//! `#[serde(deny_unknown_fields)]`.

#![forbid(unsafe_code)]

mod auth;
mod cidr;
mod client_ip;
mod ip_tunnel;
mod limit_json;
mod narrow;
mod options;
mod origin_pattern;
mod toml;
mod validate;

#[cfg(test)]
mod tests;

pub use auth::{
    ReloadingTokenResolver, WispAuthRegistry, WispAuthResolveFuture, WispAuthResolver,
    WispAuthTokenPolicy, WispResolvedAuth,
};
pub use client_ip::{
    is_client_ip_allowed, is_trusted_proxy_ip, resolve_client_ip, resolve_client_ip_checked,
    ClientIpPolicy,
};
pub use ip_tunnel::{
    IpTunnelOptions, IpTunnelToml, ResolvedIpTunnel, TunnelReject, MAX_DNS_SEARCH_BYTES,
    MAX_DNS_SERVERS,
};
pub use limit_json::{minus_one_to_unlimited, unlimited_to_minus_one, LIMIT_OPTION_FIELDS};
pub use narrow::{normalize_domain_pattern, normalize_hostname};
pub use options::{
    endpoint_matches, endpoint_path_token, normalize_endpoint, token_principal, AllowedProtocol,
    ConfigError, DnsMethod, DnsResultOrder, HostPortRule, IngressMode, Limit, RateLimitBackend,
    Result, Secret, WispAuthOptions, WispServerOptions, WispVersion, WispWebSocketOptions,
    WispWtServerOptions, MIN_TRUSTED_EDGE_SECRET_BYTES, WISP_BASE_LIMIT_PROFILE,
};
pub use origin_pattern::{parse_origin_pattern, serialize_origin, OriginPattern};
pub use toml::{
    build_wisp_wt_options, load_toml, load_toml_or_default, load_wisp_wt_options, parse_toml,
    WispAuthToml, WispClientToml, WispDestinationToml, WispDnsToml, WispLimitsToml, WispOriginToml,
    WispProtocolInspectionToml, WispProxyControlToml, WispProxyToml, WispRateLimitToml,
    WispServerToml, WispTimeoutsToml, WispToml, WispWebSocketToml, WispWtConfigToml, WispWtToml,
};
pub use validate::validate_wisp_version_with_proxy_control;
