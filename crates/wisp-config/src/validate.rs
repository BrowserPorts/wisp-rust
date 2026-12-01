use crate::cidr::{is_private_address, parse_cidr, warn_catch_all};
use crate::narrow::normalize_domain_pattern;
use crate::options::{
    ConfigError, IngressMode, RateLimitBackend, Result, WispServerOptions, WispVersion,
    WispWtServerOptions, MIN_TRUSTED_EDGE_SECRET_BYTES,
};
use crate::origin_pattern::parse_origin_pattern;
use std::net::{IpAddr, SocketAddr};

impl WispWtServerOptions {
    pub fn validate(&self) -> Result<()> {
        self.base.validate()?;
        if self.base.auth.required && !self.base.auth.token_path {
            return Err(ConfigError::Validate(
                "wisp.auth.required=true requires token_path=true".into(),
            ));
        }
        if self.base.auth.resolver_timeout_ms == 0 {
            return Err(ConfigError::Validate(
                "wisp.auth.resolver_timeout_ms must be > 0".into(),
            ));
        }
        if self.enabled && (self.cert_path.is_none() || self.key_path.is_none()) {
            return Err(ConfigError::Validate(
                "enabled WebTransport requires cert_path and key_path".into(),
            ));
        }
        if self.webtransport_proxy_enabled {
            if !self.enabled {
                return Err(ConfigError::Validate(
                    "webtransport_proxy_enabled requires WebTransport to be enabled".into(),
                ));
            }
            if self.max_proxy_sessions_per_connection == 0 {
                return Err(ConfigError::Validate(
                    "max_proxy_sessions_per_connection must be > 0".into(),
                ));
            }
            if self.max_proxy_substreams_per_session == 0 {
                return Err(ConfigError::Validate(
                    "max_proxy_substreams_per_session must be > 0".into(),
                ));
            }
        }
        if let Some(secret) = &self.websocket.trusted_edge_secret {
            if secret.as_bytes().len() < MIN_TRUSTED_EDGE_SECRET_BYTES {
                return Err(ConfigError::Validate(format!(
                    "wisp_websocket.trusted_edge_secret must be at least {MIN_TRUSTED_EDGE_SECRET_BYTES} bytes"
                )));
            }
            if self.websocket.enabled && self.websocket.ingress_mode != IngressMode::TrustedEdge {
                tracing::warn!(
                    "wisp_websocket.trusted_edge_secret is ignored unless ingress_mode is trusted_edge"
                );
            }
        }
        if self.websocket.enabled {
            match self.websocket.ingress_mode {
                IngressMode::DirectTls => {
                    let cert = self
                        .websocket
                        .cert_path
                        .as_ref()
                        .or(self.cert_path.as_ref());
                    let key = self.websocket.key_path.as_ref().or(self.key_path.as_ref());
                    if cert.is_none() || key.is_none() {
                        return Err(ConfigError::Validate(
                            "direct_tls WebSocket ingress requires cert_path and key_path".into(),
                        ));
                    }
                }
                IngressMode::DirectPlain => {
                    let bind_ip = if let Some(bind) = self.websocket.bind_addr.as_deref() {
                        bind.parse::<SocketAddr>().ok().map(|addr| addr.ip())
                    } else {
                        self.websocket.host.parse::<IpAddr>().ok()
                    };
                    if !bind_ip.is_some_and(|ip| ip.is_loopback()) {
                        return Err(ConfigError::Validate(
                            "direct_plain WebSocket ingress may only bind a loopback address"
                                .into(),
                        ));
                    }
                }
                IngressMode::TrustedEdge => {
                    let bind_ip = if let Some(bind) = self.websocket.bind_addr.as_deref() {
                        bind.parse::<SocketAddr>().ok().map(|addr| addr.ip())
                    } else {
                        self.websocket.host.parse::<IpAddr>().ok()
                    };
                    let Some(bind_ip) = bind_ip else {
                        return Err(ConfigError::Validate(
                            "trusted_edge WebSocket ingress requires a literal private or loopback bind address".into(),
                        ));
                    };
                    if !bind_ip.is_loopback() && !is_private_address(bind_ip) {
                        return Err(ConfigError::Validate(
                            "trusted_edge WebSocket ingress cannot bind a public or unspecified address".into(),
                        ));
                    }
                    if !self.base.parse_real_ip || self.base.parse_real_ip_from.is_empty() {
                        return Err(ConfigError::Validate(
                            "trusted_edge WebSocket ingress requires parse_real_ip and parse_real_ip_from".into(),
                        ));
                    }
                }
            }
        }
        let ws_proxy_control = self
            .websocket
            .proxy_control_enabled
            .unwrap_or(self.proxy_control_enabled);
        if self.ip_tunnel.enabled {
            self.ip_tunnel.resolve(&self.base)?;
        }
        validate_wisp_version_with_proxy_control(
            self.base.wisp_version,
            self.proxy_control_enabled || ws_proxy_control,
        )
    }
}

impl WispServerOptions {
    pub fn validate(&self) -> Result<()> {
        if self.buffer_size < 2 || self.buffer_size > u32::MAX as u64 {
            return Err(ConfigError::Validate(
                "wisp.server.buffer_size must be between 2 and u32::MAX packets".into(),
            ));
        }
        if self.continue_threshold == 0 || self.continue_threshold >= self.buffer_size {
            return Err(ConfigError::Validate(
                "wisp.server.continue_threshold must be between 1 and buffer_size - 1 packets"
                    .into(),
            ));
        }
        if self.max_pending_packets_per_stream == 0
            || self.max_pending_bytes_per_stream == 0
            || self.max_egress_queue_bytes == 0
            || self.max_ingress_bytes_per_connection == 0
            || self.max_buffered_bytes_total == 0
        {
            return Err(ConfigError::Validate(
                "Wisp pending packet and byte limits must be greater than zero".into(),
            ));
        }
        if self.max_pending_packets_per_stream < self.buffer_size
            || self.max_pending_packets_per_stream > 4096
        {
            return Err(ConfigError::Validate(
                "wisp.limits.max_pending_packets_per_stream must cover buffer_size and be at most 4096"
                    .into(),
            ));
        }
        if self.max_egress_queue_bytes < self.max_binary_frame_bytes
            || self.max_egress_queue_bytes < self.max_text_frame_bytes
            || self.max_egress_queue_bytes > u32::MAX as u64
        {
            return Err(ConfigError::Validate(
                "wisp.limits.max_egress_queue_bytes must fit u32 and hold one maximum frame".into(),
            ));
        }
        if let Some(servers) = &self.dns_servers {
            for server in servers {
                if server.parse::<IpAddr>().is_err() {
                    return Err(ConfigError::Validate(format!(
                        "wisp.dns.dns_servers contains invalid IP address {server}"
                    )));
                }
            }
        }
        for (name, entries) in [
            (
                "wisp.client.parse_real_ip_from",
                Some(&self.parse_real_ip_from),
            ),
            (
                "wisp.client.client_ip_blacklist",
                self.client_ip_blacklist.as_ref(),
            ),
            (
                "wisp.client.client_ip_whitelist",
                self.client_ip_whitelist.as_ref(),
            ),
            ("wisp.destination.ip_blacklist", self.ip_blacklist.as_ref()),
            ("wisp.destination.ip_whitelist", self.ip_whitelist.as_ref()),
        ] {
            if let Some(entries) = entries {
                for entry in entries {
                    if let Err(reason) = parse_cidr(entry) {
                        return Err(ConfigError::Validate(format!(
                            "{name} contains invalid IP or CIDR {entry} ({reason})"
                        )));
                    }
                }
                warn_catch_all(name, entries);
            }
        }
        for (name, len) in [
            (
                "wisp.destination.domain_whitelist",
                self.domain_whitelist.as_ref().map(Vec::len),
            ),
            (
                "wisp.destination.ip_whitelist",
                self.ip_whitelist.as_ref().map(Vec::len),
            ),
            (
                "wisp.destination.port_whitelist",
                self.port_whitelist.as_ref().map(Vec::len),
            ),
            (
                "wisp.destination.udp_port_whitelist",
                self.udp_port_whitelist.as_ref().map(Vec::len),
            ),
            (
                "wisp.client.client_ip_whitelist",
                self.client_ip_whitelist.as_ref().map(Vec::len),
            ),
        ] {
            if len == Some(0) {
                return Err(ConfigError::Validate(format!(
                    "{name} must not be empty, remove the key to leave it unrestricted"
                )));
            }
        }
        for (name, entries) in [
            (
                "wisp.destination.domain_blacklist",
                self.domain_blacklist.as_ref(),
            ),
            (
                "wisp.destination.domain_whitelist",
                self.domain_whitelist.as_ref(),
            ),
        ] {
            for entry in entries.into_iter().flatten() {
                if normalize_domain_pattern(entry).is_none() {
                    return Err(ConfigError::Validate(format!(
                        "{name} contains invalid domain pattern {entry}"
                    )));
                }
            }
        }
        for (name, entries) in [
            (
                "wisp.origin.origin_blacklist",
                self.origin_blacklist.as_ref(),
            ),
            (
                "wisp.origin.origin_whitelist",
                self.origin_whitelist.as_ref(),
            ),
        ] {
            for entry in entries.into_iter().flatten() {
                parse_origin_pattern(entry)
                    .map_err(|error| ConfigError::Validate(format!("{name}: {error}")))?;
            }
        }
        if let Some(rules) = &self.host_port_whitelist {
            for rule in rules {
                if rule.normalized_host().is_none() {
                    return Err(ConfigError::Validate(format!(
                        "wisp.destination.host_port_whitelist contains invalid host or port {}:{}",
                        rule.host, rule.port
                    )));
                }
            }
        }
        if self.max_proxy_rules_per_connection == 0 {
            return Err(ConfigError::Validate(
                "wisp.limits.max_proxy_rules_per_connection must be > 0".into(),
            ));
        }
        if self.max_proxy_control_reply_bytes == 0 {
            return Err(ConfigError::Validate(
                "wisp.limits.max_proxy_control_reply_bytes must be > 0".into(),
            ));
        }
        if self.max_proxy_rule_field_bytes == 0 {
            return Err(ConfigError::Validate(
                "wisp.limits.max_proxy_rule_field_bytes must be > 0".into(),
            ));
        }
        if self.protocol_inspection && self.protocol_inspection_max_bytes == 0 {
            return Err(ConfigError::Validate(
                "wisp.protocol_inspection.max_bytes must be > 0 when inspection is enabled".into(),
            ));
        }
        for (name, value) in [
            (
                "max_connection_starts_per_ip_per_minute",
                self.max_connection_starts_per_ip_per_minute,
            ),
            (
                "max_connection_starts_per_minute",
                self.max_connection_starts_per_minute,
            ),
            (
                "max_tcp_stream_opens_per_connection_per_minute",
                self.max_tcp_stream_opens_per_connection_per_minute,
            ),
            (
                "max_tcp_stream_opens_per_ip_per_minute",
                self.max_tcp_stream_opens_per_ip_per_minute,
            ),
            (
                "max_tcp_bytes_per_connection_per_second",
                self.max_tcp_bytes_per_connection_per_second,
            ),
            (
                "max_tcp_bytes_per_ip_per_second",
                self.max_tcp_bytes_per_ip_per_second,
            ),
            (
                "max_datagrams_per_connection_per_second",
                self.max_datagrams_per_connection_per_second,
            ),
            (
                "max_datagram_bytes_per_connection_per_second",
                self.max_datagram_bytes_per_connection_per_second,
            ),
            (
                "max_datagrams_per_ip_per_second",
                self.max_datagrams_per_ip_per_second,
            ),
            (
                "max_datagram_bytes_per_ip_per_second",
                self.max_datagram_bytes_per_ip_per_second,
            ),
            (
                "max_control_messages_per_connection_per_minute",
                self.max_control_messages_per_connection_per_minute,
            ),
            (
                "max_control_messages_per_ip_per_minute",
                self.max_control_messages_per_ip_per_minute,
            ),
            (
                "max_dns_resolutions_per_ip_per_minute",
                self.max_dns_resolutions_per_ip_per_minute,
            ),
            (
                "max_dns_resolutions_per_minute",
                self.max_dns_resolutions_per_minute,
            ),
            (
                "max_unique_hostnames_per_ip_per_minute",
                self.max_unique_hostnames_per_ip_per_minute,
            ),
        ] {
            if value == 0 {
                return Err(ConfigError::Validate(format!(
                    "{name} must be > 0 (use -1 for no cap)"
                )));
            }
        }
        if self.stream_limit_per_host == 0 || self.stream_limit_per_host < -1 {
            return Err(ConfigError::Validate(
                "wisp.server.stream_limit_per_host must be -1 (no cap) or >= 1".into(),
            ));
        }
        if self.max_binary_frame_bytes == 0 || self.max_text_frame_bytes == 0 {
            return Err(ConfigError::Validate(
                "wisp.limits.max_binary_frame_bytes and max_text_frame_bytes must be > 0".into(),
            ));
        }
        if self.datagram_rate_limit_strikes == 0 || self.datagram_rate_limit_strike_window_ms == 0 {
            return Err(ConfigError::Validate(
                "wisp.limits.datagram_rate_limit_strikes and strike_window_ms must be > 0".into(),
            ));
        }
        if self.max_host_bytes == 0 || self.max_host_bytes > 255 {
            return Err(ConfigError::Validate(
                "wisp.limits.max_host_bytes must be between 1 and 255".into(),
            ));
        }
        for (name, value) in [
            ("stream_idle_timeout_ms", self.stream_idle_timeout_ms),
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("idle_timeout_ms", self.idle_timeout_ms),
            ("handshake_timeout_ms", self.handshake_timeout_ms),
            (
                "protocol_inspection_timeout_ms",
                self.protocol_inspection_timeout_ms,
            ),
        ] {
            if value == Some(0) {
                return Err(ConfigError::Validate(format!(
                    "wisp.timeouts.{name} must be > 0 (omit the key for the default)"
                )));
            }
        }
        if !(16..=64).contains(&self.rate_limit_ipv6_prefix) {
            return Err(ConfigError::Validate(
                "wisp.rate_limit.ipv6_prefix must be between 16 and 64".into(),
            ));
        }
        match self.rate_limit_backend {
            RateLimitBackend::Memory => {
                if self.redis_rate_limit_url.is_some() {
                    return Err(ConfigError::Validate(
                        "redis_url is only valid when wisp.rate_limit.backend=redis".into(),
                    ));
                }
            }
            RateLimitBackend::Redis => {
                let url = self.redis_rate_limit_url.as_deref().unwrap_or_default();
                if url.trim().is_empty() {
                    return Err(ConfigError::Validate(
                        "wisp.rate_limit.backend=redis requires redis_url".into(),
                    ));
                }
                let prefix = self.redis_rate_limit_key_prefix.trim().trim_matches(':');
                if prefix.is_empty() || prefix.contains(['{', '}']) {
                    return Err(ConfigError::Validate(
                        "redis_key_prefix must not be empty or contain braces".into(),
                    ));
                }
                let tag = self.redis_rate_limit_hash_tag.trim();
                if tag.is_empty() || tag.contains(['{', '}']) {
                    return Err(ConfigError::Validate(
                        "redis_hash_tag must not be empty or contain braces".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn validate_wisp_version_with_proxy_control(
    wisp_version: WispVersion,
    proxy_control_enabled: bool,
) -> Result<()> {
    if matches!(wisp_version, WispVersion::V1) && proxy_control_enabled {
        return Err(ConfigError::Validate(
            "wisp.server.wisp_version=v1 is incompatible with proxy_control_enabled (v1 has no extension mechanism)".into(),
        ));
    }
    Ok(())
}
