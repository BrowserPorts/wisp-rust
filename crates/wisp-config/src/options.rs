use crate::cidr::parse_cidr;
use crate::ip_tunnel::IpTunnelOptions;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io error reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("toml parse error in {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("config validation: {0}")]
    Validate(String),
}

pub type Result<T> = std::result::Result<T, ConfigError>;

pub const WISP_BASE_LIMIT_PROFILE: &str = "__base";

/// Shortest accepted `trusted_edge_secret`.
pub const MIN_TRUSTED_EDGE_SECRET_BYTES: usize = 32;

/// Longest token segment accepted in a path-token endpoint URL.
pub(crate) const MAX_ENDPOINT_PATH_TOKEN_BYTES: usize = 512;

/// A rate/count cap that may be explicitly uncapped.
///
/// TOML input accepts a non-negative integer for [`Limit::Max`] or `-1` for
/// [`Limit::Unlimited`]. TOML integers are `i64`, so the out-of-range
/// `u64::MAX` cap is not expressible directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Unlimited,
    Max(u64),
}

impl Limit {
    /// Collapse to the `u64` no-cap sentinel the DoS guard consumes, where
    /// [`Limit::Unlimited`] becomes `u64::MAX` (treated as "no cap").
    pub fn to_sentinel(self) -> u64 {
        match self {
            Limit::Unlimited => u64::MAX,
            Limit::Max(n) => n,
        }
    }

    /// Project onto `Option<u64>`, where [`Limit::Unlimited`] means the value
    /// is absent entirely rather than an infinite cap.
    pub fn to_option(self) -> Option<u64> {
        match self {
            Limit::Unlimited => None,
            Limit::Max(n) => Some(n),
        }
    }
}

impl<'de> Deserialize<'de> for Limit {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match i64::deserialize(d)? {
            -1 => Ok(Limit::Unlimited),
            n if n >= 0 => Ok(Limit::Max(n as u64)),
            n => Err(serde::de::Error::custom(format!(
                "invalid limit {n}; expected -1 or a non-negative integer"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowedProtocol {
    Http,
    Https,
    Http2,
    Ws,
    H3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMethod {
    Lookup,
    Resolve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsResultOrder {
    Verbatim,
    Ipv4first,
    Ipv6first,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RateLimitBackend {
    Memory,
    Redis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WispVersion {
    V1,
    V2,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressMode {
    DirectTls,
    DirectPlain,
    TrustedEdge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostPortRule {
    pub host: String,
    pub port: u16,
}

impl HostPortRule {
    /// The rule's host as matched: a hostname or an IP literal, or an address
    /// range (`a.b.c.d/N`, IPv6 too) that every IP inside matches.
    pub fn normalized_host(&self) -> Option<String> {
        let host = self.host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 || self.port == 0 {
            return None;
        }
        if host.contains('/') {
            return parse_cidr(&host).ok().map(|_| host);
        }
        if host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || !label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        }) {
            return None;
        }
        Some(host)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WispServerOptions {
    pub endpoint: String,
    pub domain_blacklist: Option<Vec<String>>,
    pub domain_whitelist: Option<Vec<String>>,
    pub ip_blacklist: Option<Vec<String>>,
    pub ip_whitelist: Option<Vec<String>>,
    pub port_blacklist: Option<Vec<u16>>,
    pub port_whitelist: Option<Vec<u16>>,
    /// Ports UDP streams may reach. `None` makes UDP follow `port_whitelist`;
    /// `Some` limits UDP to exactly these ports, with no host exceptions.
    pub udp_port_whitelist: Option<Vec<u16>>,
    pub host_port_whitelist: Option<Vec<HostPortRule>>,
    pub origin_blacklist: Option<Vec<String>>,
    pub origin_whitelist: Option<Vec<String>>,
    pub block_blank_origins: bool,
    pub allow_direct_ip: bool,
    pub allow_private_ips: bool,
    pub allow_loopback_ips: bool,
    pub client_ip_blacklist: Option<Vec<String>>,
    pub client_ip_whitelist: Option<Vec<String>>,
    pub stream_limit_per_host: i64,
    pub stream_limit_total: u64,
    pub allow_udp_streams: bool,
    pub allow_tcp_streams: bool,
    /// Whether a connection with these options may open IP tunnels when the
    /// server offers them (`[ip_tunnel]`). A token policy can turn it off.
    #[serde(default = "default_allow_ip_tunnel")]
    pub allow_ip_tunnel: bool,
    pub dns_ttl: u64,
    pub dns_method: DnsMethod,
    pub dns_servers: Option<Vec<String>>,
    pub dns_result_order: DnsResultOrder,
    pub dns_negative_ttl: u64,
    pub dns_cache_max_entries: u64,
    pub max_dns_resolutions_per_ip_per_minute: u64,
    pub max_dns_resolutions_per_minute: u64,
    pub max_unique_hostnames_per_ip_per_minute: u64,
    pub parse_real_ip: bool,
    pub parse_real_ip_from: Vec<String>,
    pub buffer_size: u64,
    pub continue_threshold: u64,
    pub max_connections: u64,
    pub max_connections_per_ip: u64,
    pub max_binary_frame_bytes: u64,
    pub max_text_frame_bytes: u64,
    pub max_host_bytes: u64,
    pub max_pending_packets_per_stream: u64,
    /// Unwritten upload bytes one stream may hold before the server stops
    /// granting it CONTINUE credit.
    pub max_pending_bytes_per_stream: u64,
    pub max_egress_queue_bytes: u64,
    /// Upload bytes one connection may hold across all of its streams before
    /// the server stops reading the client until some of them drain.
    #[serde(default = "default_max_ingress_bytes_per_connection")]
    pub max_ingress_bytes_per_connection: u64,
    /// Upload and egress bytes held by every connection of the process
    /// together.
    #[serde(default = "default_max_buffered_bytes_total")]
    pub max_buffered_bytes_total: u64,
    pub max_connection_starts_per_ip_per_minute: u64,
    pub max_connection_starts_per_minute: u64,
    pub max_tcp_stream_opens_per_connection_per_minute: u64,
    pub max_tcp_stream_opens_per_ip_per_minute: u64,
    pub max_tcp_bytes_per_connection_per_second: u64,
    pub max_tcp_bytes_per_ip_per_second: u64,
    pub max_datagrams_per_connection_per_second: u64,
    pub max_datagram_bytes_per_connection_per_second: u64,
    pub max_datagrams_per_ip_per_second: u64,
    pub max_datagram_bytes_per_ip_per_second: u64,
    pub datagram_rate_limit_strikes: u64,
    pub datagram_rate_limit_strike_window_ms: u64,
    pub max_control_messages_per_connection_per_minute: u64,
    pub max_control_messages_per_ip_per_minute: u64,
    pub max_binary_packets_per_connection_per_minute: u64,
    pub max_concurrent_proxy_control_handlers: u64,
    pub proxy_control_ext_payload_max_bytes: u64,
    pub max_proxy_rules_per_connection: u64,
    pub max_proxy_control_reply_bytes: u64,
    pub max_proxy_rule_field_bytes: u64,
    pub proxy_control_upstream_ops_per_second: u32,
    pub proxy_control_upstream_burst: u32,
    pub proxy_control_mutation_ops_per_second: u32,
    pub proxy_control_mutation_burst: u32,
    pub rate_limit_backend: RateLimitBackend,
    pub redis_rate_limit_url: Option<String>,
    pub redis_rate_limit_key_prefix: String,
    pub redis_rate_limit_hash_tag: String,
    /// Leading bits of an IPv6 address that identify one client for per-IP
    /// limits (16..=64). Process-wide, applied when the runtime starts.
    pub rate_limit_ipv6_prefix: u8,
    pub stream_idle_timeout_ms: Option<u64>,
    pub protocol_inspection: bool,
    pub protocol_inspection_allowed_protocols: Vec<AllowedProtocol>,
    pub protocol_inspection_max_bytes: u64,
    pub protocol_inspection_timeout_ms: Option<u64>,
    pub protocol_inspection_allow_h2c: bool,
    pub protocol_inspection_allow_tls_without_alpn: bool,
    pub force_proxy: bool,
    pub connect_timeout_ms: Option<u64>,
    pub idle_timeout_ms: Option<u64>,
    pub handshake_timeout_ms: Option<u64>,
    pub wisp_version: WispVersion,
    pub auth: WispAuthOptions,
}

fn default_allow_ip_tunnel() -> bool {
    true
}

fn default_max_ingress_bytes_per_connection() -> u64 {
    8 * 1024 * 1024
}

fn default_max_buffered_bytes_total() -> u64 {
    128 * 1024 * 1024
}

impl Default for WispServerOptions {
    fn default() -> Self {
        let max_frame = 256 * 1024_u64;
        let packet_window = 256_u64;
        Self {
            endpoint: "/wisp".to_owned(),
            domain_blacklist: None,
            domain_whitelist: None,
            ip_blacklist: None,
            ip_whitelist: None,
            port_blacklist: None,
            port_whitelist: Some(vec![80, 443]),
            udp_port_whitelist: None,
            host_port_whitelist: None,
            origin_blacklist: None,
            origin_whitelist: None,
            block_blank_origins: true,
            allow_direct_ip: false,
            allow_private_ips: false,
            allow_loopback_ips: false,
            client_ip_blacklist: None,
            client_ip_whitelist: None,
            stream_limit_per_host: -1,
            stream_limit_total: 4096,
            allow_udp_streams: true,
            allow_tcp_streams: true,
            allow_ip_tunnel: default_allow_ip_tunnel(),
            dns_ttl: 120,
            dns_method: DnsMethod::Lookup,
            dns_servers: None,
            dns_result_order: DnsResultOrder::Verbatim,
            dns_negative_ttl: 60,
            dns_cache_max_entries: 4096,
            max_dns_resolutions_per_ip_per_minute: 600,
            max_dns_resolutions_per_minute: 120_000,
            max_unique_hostnames_per_ip_per_minute: 120,
            parse_real_ip: true,
            parse_real_ip_from: vec!["127.0.0.1".to_owned(), "::1".to_owned()],
            buffer_size: packet_window,
            // Replenish CONTINUE credit at half-window so pipelined uploads do
            // not stall waiting on the last ~10 % of packets.
            continue_threshold: packet_window / 2,
            max_connections: 4096,
            max_connections_per_ip: 32,
            max_binary_frame_bytes: max_frame,
            max_text_frame_bytes: 64 * 1024,
            max_host_bytes: 253,
            max_pending_packets_per_stream: 512,
            max_pending_bytes_per_stream: 4 * 1024 * 1024,
            max_egress_queue_bytes: 8 * 1024 * 1024,
            max_ingress_bytes_per_connection: default_max_ingress_bytes_per_connection(),
            max_buffered_bytes_total: default_max_buffered_bytes_total(),
            max_connection_starts_per_ip_per_minute: 120,
            max_connection_starts_per_minute: 60_000,
            max_tcp_stream_opens_per_connection_per_minute: 1200,
            max_tcp_stream_opens_per_ip_per_minute: 4800,
            max_tcp_bytes_per_connection_per_second: 64 * 1024 * 1024,
            max_tcp_bytes_per_ip_per_second: 256 * 1024 * 1024,
            max_datagrams_per_connection_per_second: 4096,
            max_datagram_bytes_per_connection_per_second: 32 * 1024 * 1024,
            max_datagrams_per_ip_per_second: 16_384,
            max_datagram_bytes_per_ip_per_second: 64 * 1024 * 1024,
            datagram_rate_limit_strikes: 3,
            datagram_rate_limit_strike_window_ms: 10_000,
            max_control_messages_per_connection_per_minute: 60,
            max_control_messages_per_ip_per_minute: 240,
            max_binary_packets_per_connection_per_minute: 0,
            max_concurrent_proxy_control_handlers: 16,
            proxy_control_ext_payload_max_bytes: 256,
            max_proxy_rules_per_connection: 256,
            max_proxy_control_reply_bytes: 64 * 1024,
            max_proxy_rule_field_bytes: 256,
            proxy_control_upstream_ops_per_second: 8,
            proxy_control_upstream_burst: 16,
            proxy_control_mutation_ops_per_second: 64,
            proxy_control_mutation_burst: 320,
            rate_limit_backend: RateLimitBackend::Memory,
            redis_rate_limit_url: None,
            redis_rate_limit_key_prefix: "wisp".to_owned(),
            redis_rate_limit_hash_tag: "rate-limit".to_owned(),
            rate_limit_ipv6_prefix: 56,
            stream_idle_timeout_ms: Some(300_000),
            protocol_inspection: true,
            protocol_inspection_allowed_protocols: vec![
                AllowedProtocol::Http,
                AllowedProtocol::Https,
                AllowedProtocol::Http2,
                AllowedProtocol::Ws,
            ],
            protocol_inspection_max_bytes: 16 * 1024,
            protocol_inspection_timeout_ms: Some(2_000),
            protocol_inspection_allow_h2c: false,
            protocol_inspection_allow_tls_without_alpn: false,
            force_proxy: false,
            connect_timeout_ms: Some(10_000),
            idle_timeout_ms: Some(120_000),
            handshake_timeout_ms: Some(10_000),
            wisp_version: WispVersion::Auto,
            auth: WispAuthOptions::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WispAuthOptions {
    pub required: bool,
    pub token_path: bool,
    pub token_file: Option<String>,
    pub resolver_timeout_ms: u64,
}

impl Default for WispAuthOptions {
    fn default() -> Self {
        Self {
            required: true,
            token_path: true,
            token_file: None,
            resolver_timeout_ms: 1_000,
        }
    }
}

/// A configured secret that never prints its value, so deriving `Debug` on a
/// struct that holds one cannot leak it into a log.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WispWebSocketOptions {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub bind_addr: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub endpoint: Option<String>,
    pub proxy_control_enabled: Option<bool>,
    pub ingress_mode: IngressMode,
    pub trusted_edge_secret: Option<Secret>,
}

impl Default for WispWebSocketOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "0.0.0.0".to_owned(),
            port: 443,
            bind_addr: None,
            cert_path: None,
            key_path: None,
            endpoint: None,
            proxy_control_enabled: None,
            ingress_mode: IngressMode::DirectTls,
            trusted_edge_secret: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WispWtServerOptions {
    pub base: WispServerOptions,
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub max_datagram_bytes: u32,
    pub webtransport_proxy_enabled: bool,
    /// Whether clients may pin self-signed/ephemeral upstream WebTransport
    /// certificates via `serverCertificateHashes` in `WT_PROXY_OPEN`.
    pub webtransport_proxy_allow_cert_hashes: bool,
    pub max_proxy_sessions_per_connection: u32,
    pub max_proxy_substreams_per_session: u32,
    pub websocket: WispWebSocketOptions,
    pub proxy_control_enabled: bool,
    pub ip_tunnel: IpTunnelOptions,
}

impl Default for WispWtServerOptions {
    fn default() -> Self {
        let base = WispServerOptions {
            endpoint: "/wisp-wt".to_owned(),
            ..Default::default()
        };
        Self {
            base,
            enabled: false,
            host: "0.0.0.0".to_owned(),
            port: 4433,
            cert_path: None,
            key_path: None,
            max_datagram_bytes: 65_535,
            webtransport_proxy_enabled: false,
            webtransport_proxy_allow_cert_hashes: false,
            max_proxy_sessions_per_connection: 4,
            max_proxy_substreams_per_session: 64,
            websocket: WispWebSocketOptions::default(),
            proxy_control_enabled: false,
            ip_tunnel: IpTunnelOptions::default(),
        }
    }
}

pub fn normalize_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return if trimmed == "/" {
            "/".to_owned()
        } else {
            "/wisp".to_owned()
        };
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let stripped = with_slash.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

pub fn endpoint_matches(pathname: &str, endpoint: &str) -> bool {
    let norm = normalize_endpoint(endpoint);
    normalize_endpoint(pathname) == norm
}

pub fn endpoint_path_token<'a>(pathname: &'a str, endpoint: &str) -> Option<&'a str> {
    let norm_ep = normalize_endpoint(endpoint);
    let trimmed = pathname.trim_end_matches('/');
    let rest = if norm_ep == "/" {
        trimmed.strip_prefix('/')?
    } else {
        let after = trimmed.strip_prefix(norm_ep.as_str())?;
        after.strip_prefix('/')?
    };
    if rest.is_empty() || rest.contains('/') || rest.len() > MAX_ENDPOINT_PATH_TOKEN_BYTES {
        return None;
    }
    Some(rest)
}

/// Short non-reversible tag for logs and DoS keys derived from an auth token.
pub fn token_principal(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(&digest[..8])
}
