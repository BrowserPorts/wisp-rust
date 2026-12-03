use crate::ip_tunnel::IpTunnelToml;
use crate::options::{
    normalize_endpoint, AllowedProtocol, ConfigError, DnsMethod, DnsResultOrder, HostPortRule,
    IngressMode, Limit, RateLimitBackend, Result, Secret, WispServerOptions, WispVersion,
    WispWtServerOptions,
};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispServerToml {
    pub endpoint: Option<String>,
    pub buffer_size: Option<u64>,
    pub continue_threshold: Option<u64>,
    pub allow_tcp_streams: Option<bool>,
    pub allow_udp_streams: Option<bool>,
    pub stream_limit_per_host: Option<i64>,
    pub stream_limit_total: Option<u64>,
    pub wisp_version: Option<WispVersion>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispDestinationToml {
    pub domain_blacklist: Option<Vec<String>>,
    pub domain_whitelist: Option<Vec<String>>,
    pub ip_blacklist: Option<Vec<String>>,
    pub ip_whitelist: Option<Vec<String>>,
    pub port_blacklist: Option<Vec<u16>>,
    pub port_whitelist: Option<Vec<u16>>,
    pub udp_port_whitelist: Option<Vec<u16>>,
    pub host_port_whitelist: Option<Vec<HostPortRule>>,
    pub allow_direct_ip: Option<bool>,
    pub allow_private_ips: Option<bool>,
    pub allow_loopback_ips: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispOriginToml {
    pub origin_blacklist: Option<Vec<String>>,
    pub origin_whitelist: Option<Vec<String>>,
    pub block_blank_origins: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispClientToml {
    pub client_ip_blacklist: Option<Vec<String>>,
    pub client_ip_whitelist: Option<Vec<String>>,
    pub parse_real_ip: Option<bool>,
    pub parse_real_ip_from: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispDnsToml {
    pub dns_ttl: Option<u64>,
    pub dns_method: Option<DnsMethod>,
    pub dns_servers: Option<Vec<String>>,
    pub dns_result_order: Option<DnsResultOrder>,
    pub dns_negative_ttl: Option<u64>,
    pub dns_cache_max_entries: Option<u64>,
    pub max_dns_resolutions_per_ip_per_minute: Option<Limit>,
    pub max_dns_resolutions_per_minute: Option<Limit>,
    pub max_unique_hostnames_per_ip_per_minute: Option<Limit>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispLimitsToml {
    pub max_connections: Option<u64>,
    pub max_connections_per_ip: Option<u64>,
    pub max_binary_frame_bytes: Option<u64>,
    pub max_text_frame_bytes: Option<u64>,
    pub max_host_bytes: Option<u64>,
    pub max_pending_packets_per_stream: Option<u64>,
    pub max_pending_bytes_per_stream: Option<u64>,
    pub max_egress_queue_bytes: Option<u64>,
    pub max_ingress_bytes_per_connection: Option<u64>,
    pub max_buffered_bytes_total: Option<u64>,
    pub max_connection_starts_per_ip_per_minute: Option<Limit>,
    pub max_connection_starts_per_minute: Option<Limit>,
    pub max_tcp_stream_opens_per_connection_per_minute: Option<Limit>,
    pub max_tcp_stream_opens_per_ip_per_minute: Option<Limit>,
    pub max_tcp_bytes_per_connection_per_second: Option<Limit>,
    pub max_tcp_bytes_per_ip_per_second: Option<Limit>,
    pub max_datagrams_per_connection_per_second: Option<Limit>,
    pub max_datagram_bytes_per_connection_per_second: Option<Limit>,
    pub max_datagrams_per_ip_per_second: Option<Limit>,
    pub max_datagram_bytes_per_ip_per_second: Option<Limit>,
    pub datagram_rate_limit_strikes: Option<u64>,
    pub datagram_rate_limit_strike_window_ms: Option<u64>,
    pub max_control_messages_per_connection_per_minute: Option<Limit>,
    pub max_control_messages_per_ip_per_minute: Option<Limit>,
    pub max_binary_packets_per_connection_per_minute: Option<Limit>,
    pub max_concurrent_proxy_control_handlers: Option<u64>,
    pub proxy_control_ext_payload_max_bytes: Option<u64>,
    pub max_proxy_rules_per_connection: Option<u64>,
    pub max_proxy_control_reply_bytes: Option<u64>,
    pub max_proxy_rule_field_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispRateLimitToml {
    pub backend: Option<RateLimitBackend>,
    pub redis_key_prefix: Option<String>,
    pub redis_hash_tag: Option<String>,
    pub redis_url: Option<String>,
    pub ipv6_prefix: Option<u8>,
    pub proxy_control_upstream_ops_per_second: Option<u32>,
    pub proxy_control_upstream_burst: Option<u32>,
    pub proxy_control_mutation_ops_per_second: Option<u32>,
    pub proxy_control_mutation_burst: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispTimeoutsToml {
    pub stream_idle_timeout_ms: Option<u64>,
    pub connect_timeout_ms: Option<u64>,
    pub idle_timeout_ms: Option<u64>,
    pub handshake_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispProtocolInspectionToml {
    pub enabled: Option<bool>,
    pub allowed_protocols: Option<Vec<AllowedProtocol>>,
    pub max_bytes: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub allow_h2c: Option<bool>,
    pub allow_tls_without_alpn: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispProxyToml {
    pub force_proxy: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispAuthToml {
    pub required: Option<bool>,
    pub token_path: Option<bool>,
    pub token_file: Option<String>,
    pub resolver_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispToml {
    pub server: Option<WispServerToml>,
    pub destination: Option<WispDestinationToml>,
    pub origin: Option<WispOriginToml>,
    pub client: Option<WispClientToml>,
    pub dns: Option<WispDnsToml>,
    pub limits: Option<WispLimitsToml>,
    pub rate_limit: Option<WispRateLimitToml>,
    pub timeouts: Option<WispTimeoutsToml>,
    pub protocol_inspection: Option<WispProtocolInspectionToml>,
    pub proxy: Option<WispProxyToml>,
    pub auth: Option<WispAuthToml>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispWtToml {
    pub enabled: Option<bool>,
    pub endpoint: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub max_datagram_bytes: Option<u32>,
    pub webtransport_proxy_enabled: Option<bool>,
    pub webtransport_proxy_allow_cert_hashes: Option<bool>,
    pub max_proxy_sessions_per_connection: Option<u32>,
    pub max_proxy_substreams_per_session: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispWebSocketToml {
    pub enabled: Option<bool>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub bind_addr: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub endpoint: Option<String>,
    pub proxy_control_enabled: Option<bool>,
    pub ingress_mode: Option<IngressMode>,
    pub trusted_edge_secret: Option<Secret>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispProxyControlToml {
    pub enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WispWtConfigToml {
    pub wisp: Option<WispToml>,
    pub wisp_wt: Option<WispWtToml>,
    pub wisp_websocket: Option<WispWebSocketToml>,
    pub wisp_proxy_control: Option<WispProxyControlToml>,
    pub ip_tunnel: Option<IpTunnelToml>,
}

pub fn parse_toml(raw: &str, source: &str) -> Result<WispWtConfigToml> {
    toml::from_str::<WispWtConfigToml>(raw).map_err(|e| ConfigError::Parse {
        path: source.to_owned(),
        source: e,
    })
}

/// Read and parse a config file. A missing or unreadable file is an error.
pub fn load_toml(path: &Path) -> Result<WispWtConfigToml> {
    let raw = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    parse_toml(&raw, &path.display().to_string())
}

/// Explicit opt-in to defaults when the file does not exist.
pub fn load_toml_or_default(path: &Path) -> Result<WispWtConfigToml> {
    if !path.exists() {
        return Ok(WispWtConfigToml::default());
    }
    load_toml(path)
}

fn merge_wisp(opts: &mut WispServerOptions, t: &WispToml) {
    macro_rules! copy_fields {
        ($src:expr, $dst:expr, [$($field:ident),* $(,)?]) => {
            $(if let Some(v) = $src.$field { $dst.$field = v; })*
        };
    }
    macro_rules! clone_fields {
        ($src:expr, $dst:expr, [$($field:ident),* $(,)?]) => {
            $(if let Some(v) = &$src.$field { $dst.$field = v.clone(); })*
        };
    }
    macro_rules! opt_clone_fields {
        ($src:expr, $dst:expr, [$($field:ident),* $(,)?]) => {
            $(if let Some(v) = &$src.$field { $dst.$field = Some(v.clone()); })*
        };
    }
    macro_rules! opt_copy_fields {
        ($src:expr, $dst:expr, [$($field:ident),* $(,)?]) => {
            $(if let Some(v) = $src.$field { $dst.$field = Some(v); })*
        };
    }
    macro_rules! limit_fields {
        ($src:expr, $dst:expr, [$($field:ident),* $(,)?]) => {
            $(if let Some(v) = $src.$field { $dst.$field = v.to_sentinel(); })*
        };
    }

    if let Some(s) = &t.server {
        if let Some(v) = &s.endpoint {
            opts.endpoint = normalize_endpoint(v);
        }
        copy_fields!(
            s,
            opts,
            [
                buffer_size,
                continue_threshold,
                allow_tcp_streams,
                allow_udp_streams,
                stream_limit_per_host,
                stream_limit_total,
                wisp_version,
            ]
        );
    }
    if let Some(d) = &t.destination {
        opt_clone_fields!(
            d,
            opts,
            [
                domain_blacklist,
                domain_whitelist,
                ip_blacklist,
                ip_whitelist,
                port_blacklist,
                port_whitelist,
                udp_port_whitelist,
                host_port_whitelist,
            ]
        );
        copy_fields!(
            d,
            opts,
            [allow_direct_ip, allow_private_ips, allow_loopback_ips]
        );
    }
    if let Some(o) = &t.origin {
        opt_clone_fields!(o, opts, [origin_blacklist, origin_whitelist]);
        copy_fields!(o, opts, [block_blank_origins]);
    }
    if let Some(c) = &t.client {
        opt_clone_fields!(c, opts, [client_ip_blacklist, client_ip_whitelist]);
        copy_fields!(c, opts, [parse_real_ip]);
        clone_fields!(c, opts, [parse_real_ip_from]);
    }
    if let Some(d) = &t.dns {
        copy_fields!(
            d,
            opts,
            [
                dns_ttl,
                dns_method,
                dns_result_order,
                dns_negative_ttl,
                dns_cache_max_entries,
            ]
        );
        opt_clone_fields!(d, opts, [dns_servers]);
        limit_fields!(
            d,
            opts,
            [
                max_dns_resolutions_per_ip_per_minute,
                max_dns_resolutions_per_minute,
                max_unique_hostnames_per_ip_per_minute,
            ]
        );
    }
    if let Some(l) = &t.limits {
        copy_fields!(
            l,
            opts,
            [
                max_connections,
                max_connections_per_ip,
                max_binary_frame_bytes,
                max_text_frame_bytes,
                max_host_bytes,
                max_pending_packets_per_stream,
                max_pending_bytes_per_stream,
                max_egress_queue_bytes,
                max_ingress_bytes_per_connection,
                max_buffered_bytes_total,
                datagram_rate_limit_strikes,
                datagram_rate_limit_strike_window_ms,
                max_concurrent_proxy_control_handlers,
                proxy_control_ext_payload_max_bytes,
                max_proxy_rules_per_connection,
                max_proxy_control_reply_bytes,
                max_proxy_rule_field_bytes,
            ]
        );
        limit_fields!(
            l,
            opts,
            [
                max_connection_starts_per_ip_per_minute,
                max_connection_starts_per_minute,
                max_tcp_stream_opens_per_connection_per_minute,
                max_tcp_stream_opens_per_ip_per_minute,
                max_tcp_bytes_per_connection_per_second,
                max_tcp_bytes_per_ip_per_second,
                max_datagrams_per_connection_per_second,
                max_datagram_bytes_per_connection_per_second,
                max_datagrams_per_ip_per_second,
                max_datagram_bytes_per_ip_per_second,
                max_control_messages_per_connection_per_minute,
                max_control_messages_per_ip_per_minute,
                max_binary_packets_per_connection_per_minute,
            ]
        );
    }
    if let Some(r) = &t.rate_limit {
        if let Some(v) = r.backend {
            opts.rate_limit_backend = v;
        }
        if let Some(v) = &r.redis_key_prefix {
            opts.redis_rate_limit_key_prefix = v.clone();
        }
        if let Some(v) = &r.redis_hash_tag {
            opts.redis_rate_limit_hash_tag = v.clone();
        }
        if let Some(v) = &r.redis_url {
            opts.redis_rate_limit_url = Some(v.clone());
        }
        if let Some(v) = r.ipv6_prefix {
            opts.rate_limit_ipv6_prefix = v;
        }
        copy_fields!(
            r,
            opts,
            [
                proxy_control_upstream_ops_per_second,
                proxy_control_upstream_burst,
                proxy_control_mutation_ops_per_second,
                proxy_control_mutation_burst,
            ]
        );
    }
    if let Some(to) = &t.timeouts {
        opt_copy_fields!(
            to,
            opts,
            [
                stream_idle_timeout_ms,
                connect_timeout_ms,
                idle_timeout_ms,
                handshake_timeout_ms,
            ]
        );
    }
    if let Some(i) = &t.protocol_inspection {
        if let Some(v) = i.enabled {
            opts.protocol_inspection = v;
        }
        if let Some(v) = &i.allowed_protocols {
            opts.protocol_inspection_allowed_protocols = v.clone();
        }
        if let Some(v) = i.max_bytes {
            opts.protocol_inspection_max_bytes = v;
        }
        if let Some(v) = i.timeout_ms {
            opts.protocol_inspection_timeout_ms = Some(v);
        }
        if let Some(v) = i.allow_h2c {
            opts.protocol_inspection_allow_h2c = v;
        }
        if let Some(v) = i.allow_tls_without_alpn {
            opts.protocol_inspection_allow_tls_without_alpn = v;
        }
    }
    if let Some(p) = &t.proxy {
        copy_fields!(p, opts, [force_proxy]);
    }
    if let Some(a) = &t.auth {
        copy_fields!(a, opts.auth, [required, token_path, resolver_timeout_ms]);
        opt_clone_fields!(a, opts.auth, [token_file]);
    }
}

pub fn build_wisp_wt_options(toml_cfg: &WispWtConfigToml) -> WispWtServerOptions {
    let mut out = WispWtServerOptions::default();
    if let Some(w) = &toml_cfg.wisp {
        merge_wisp(&mut out.base, w);
    }
    if let Some(wt) = &toml_cfg.wisp_wt {
        if let Some(v) = wt.enabled {
            out.enabled = v;
        }
        if let Some(v) = &wt.endpoint {
            out.base.endpoint = normalize_endpoint(v);
        }
        if let Some(v) = &wt.host {
            out.host = v.clone();
        }
        if let Some(v) = wt.port {
            out.port = v;
        }
        if let Some(v) = &wt.cert_path {
            out.cert_path = Some(v.clone());
        }
        if let Some(v) = &wt.key_path {
            out.key_path = Some(v.clone());
        }
        if let Some(v) = wt.max_datagram_bytes {
            out.max_datagram_bytes = v;
        }
        if let Some(v) = wt.webtransport_proxy_enabled {
            out.webtransport_proxy_enabled = v;
        }
        if let Some(v) = wt.webtransport_proxy_allow_cert_hashes {
            out.webtransport_proxy_allow_cert_hashes = v;
        }
        if let Some(v) = wt.max_proxy_sessions_per_connection {
            out.max_proxy_sessions_per_connection = v;
        }
        if let Some(v) = wt.max_proxy_substreams_per_session {
            out.max_proxy_substreams_per_session = v;
        }
    }
    if let Some(ws) = &toml_cfg.wisp_websocket {
        if let Some(v) = ws.enabled {
            out.websocket.enabled = v;
        }
        if let Some(v) = &ws.host {
            out.websocket.host = v.clone();
        }
        if let Some(v) = ws.port {
            out.websocket.port = v;
        }
        if let Some(v) = &ws.bind_addr {
            out.websocket.bind_addr = Some(v.clone());
        }
        if let Some(v) = &ws.cert_path {
            out.websocket.cert_path = Some(v.clone());
        }
        if let Some(v) = &ws.key_path {
            out.websocket.key_path = Some(v.clone());
        }
        if let Some(v) = &ws.endpoint {
            out.websocket.endpoint = Some(normalize_endpoint(v));
        }
        if let Some(v) = ws.proxy_control_enabled {
            out.websocket.proxy_control_enabled = Some(v);
        }
        if let Some(v) = ws.ingress_mode {
            out.websocket.ingress_mode = v;
        }
        if let Some(v) = &ws.trusted_edge_secret {
            out.websocket.trusted_edge_secret = Some(v.clone());
        }
    }
    if let Some(pc) = &toml_cfg.wisp_proxy_control {
        if let Some(v) = pc.enabled {
            out.proxy_control_enabled = v;
        }
    }
    if let Some(it) = &toml_cfg.ip_tunnel {
        it.merge_into(&mut out.ip_tunnel);
    }
    out
}

pub fn load_wisp_wt_options(path: &Path) -> Result<WispWtServerOptions> {
    let cfg = load_toml(path)?;
    let built = build_wisp_wt_options(&cfg);
    built.validate()?;
    Ok(built)
}
