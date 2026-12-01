use crate::bucket::{
    consume_prepared_all, ConnectionDosGuard, ConsumeRequest, DosGuard, PreparedBucket,
};
use crate::{dos_ip_key, MINUTE_MS, SECOND_MS, UNLIMITED};
use wisp_config::WispServerOptions;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramDecision {
    Allow,
    Drop,
    Close,
}

/// Per-connection TCP byte limiter with normalized keys and bucket handles
/// prepared once. The relay hot path only locks the two token buckets.
pub struct TcpByteLimiter {
    connection: Option<PreparedBucket>,
    client: Option<PreparedBucket>,
}

impl TcpByteLimiter {
    pub fn new(
        client_ip: &str,
        connection: &ConnectionDosGuard,
        options: &WispServerOptions,
        store: &DosGuard,
    ) -> Self {
        let connection = connection.guard.prepare_bucket(
            "tcp:bytes:connection".to_owned(),
            options.max_tcp_bytes_per_connection_per_second,
            SECOND_MS,
        );
        let client = if options.max_tcp_bytes_per_ip_per_second == UNLIMITED {
            None
        } else {
            store.prepare_bucket(
                format!("tcp:bytes:ip:{}", dos_ip_key(client_ip)),
                options.max_tcp_bytes_per_ip_per_second,
                SECOND_MS,
            )
        };
        Self { connection, client }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.connection.is_some() || self.client.is_some()
    }

    #[inline]
    pub fn is_allowed(&self, bytes: u64) -> bool {
        if self
            .connection
            .as_ref()
            .is_some_and(|bucket| !bucket.consume(bytes))
        {
            return false;
        }
        self.client
            .as_ref()
            .is_none_or(|bucket| bucket.consume(bytes))
    }
}

/// Per-connection UDP datagram limiter with bucket handles prepared once.
/// Eliminates per-packet `String`, `BTreeMap`, `Vec`, and `DashMap` overhead.
pub struct PreparedDatagramLimiter {
    conn_dgrams: Option<PreparedBucket>,
    conn_bytes: Option<PreparedBucket>,
    ip_dgrams: Option<PreparedBucket>,
    ip_bytes: Option<PreparedBucket>,
    strikes: u64,
    strike_window_ms: u64,
}

impl PreparedDatagramLimiter {
    pub fn new(
        client_ip: &str,
        connection: &ConnectionDosGuard,
        options: &WispServerOptions,
        store: &DosGuard,
    ) -> Self {
        let conn_dgrams = connection.guard.prepare_bucket(
            "udp:datagrams:connection".to_owned(),
            options.max_datagrams_per_connection_per_second,
            SECOND_MS,
        );
        let conn_bytes = connection.guard.prepare_bucket(
            "udp:bytes:connection".to_owned(),
            options.max_datagram_bytes_per_connection_per_second,
            SECOND_MS,
        );
        let need_ip = options.max_datagrams_per_ip_per_second != UNLIMITED
            || options.max_datagram_bytes_per_ip_per_second != UNLIMITED;
        let (ip_dgrams, ip_bytes) = if need_ip {
            let ip = dos_ip_key(client_ip);
            (
                store.prepare_bucket(
                    format!("udp:datagrams:ip:{ip}"),
                    options.max_datagrams_per_ip_per_second,
                    SECOND_MS,
                ),
                store.prepare_bucket(
                    format!("udp:bytes:ip:{ip}"),
                    options.max_datagram_bytes_per_ip_per_second,
                    SECOND_MS,
                ),
            )
        } else {
            (None, None)
        };
        Self {
            conn_dgrams,
            conn_bytes,
            ip_dgrams,
            ip_bytes,
            strikes: options.datagram_rate_limit_strikes,
            strike_window_ms: options.datagram_rate_limit_strike_window_ms,
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.conn_dgrams.is_some()
            || self.conn_bytes.is_some()
            || self.ip_dgrams.is_some()
            || self.ip_bytes.is_some()
    }

    #[inline]
    pub fn check(&self, conn: &ConnectionDosGuard, bytes: u64) -> DatagramDecision {
        if !self.is_active() {
            return DatagramDecision::Allow;
        }
        let conn_ok = match (&self.conn_dgrams, &self.conn_bytes) {
            (Some(d), Some(b)) => consume_prepared_all(&[(d, 1), (b, bytes)]),
            (Some(d), None) => d.consume(1),
            (None, Some(b)) => b.consume(bytes),
            (None, None) => true,
        };
        let ip_ok = conn_ok
            && match (&self.ip_dgrams, &self.ip_bytes) {
                (Some(d), Some(b)) => consume_prepared_all(&[(d, 1), (b, bytes)]),
                (Some(d), None) => d.consume(1),
                (None, Some(b)) => b.consume(bytes),
                (None, None) => true,
            };
        if ip_ok {
            return DatagramDecision::Allow;
        }
        if conn.record_datagram_limit(self.strikes, self.strike_window_ms) {
            DatagramDecision::Close
        } else {
            DatagramDecision::Drop
        }
    }
}

/// Limits of the IP_TUNNEL extension, from `[ip_tunnel]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelLimits {
    pub packets_per_tunnel_per_second: u64,
    pub bytes_per_tunnel_per_second: u64,
    pub packets_per_ip_per_second: u64,
    pub bytes_per_ip_per_second: u64,
    pub new_flows_per_tunnel_per_minute: u64,
}

impl TunnelLimits {
    pub const UNLIMITED: Self = Self {
        packets_per_tunnel_per_second: UNLIMITED,
        bytes_per_tunnel_per_second: UNLIMITED,
        packets_per_ip_per_second: UNLIMITED,
        bytes_per_ip_per_second: UNLIMITED,
        new_flows_per_tunnel_per_minute: UNLIMITED,
    };
}

/// Per-tunnel packet and flow limiter with bucket handles prepared once.
pub struct PreparedTunnelLimiter {
    tunnel_pkts: Option<PreparedBucket>,
    tunnel_bytes: Option<PreparedBucket>,
    ip_pkts: Option<PreparedBucket>,
    ip_bytes: Option<PreparedBucket>,
    flow_opens: Option<PreparedBucket>,
}

impl PreparedTunnelLimiter {
    pub fn new(
        client_ip: &str,
        tunnel: &ConnectionDosGuard,
        limits: &TunnelLimits,
        store: &DosGuard,
    ) -> Self {
        let tunnel_pkts = tunnel.guard.prepare_bucket(
            "tunnel:packets:tunnel".to_owned(),
            limits.packets_per_tunnel_per_second,
            SECOND_MS,
        );
        let tunnel_bytes = tunnel.guard.prepare_bucket(
            "tunnel:bytes:tunnel".to_owned(),
            limits.bytes_per_tunnel_per_second,
            SECOND_MS,
        );
        let need_ip = limits.packets_per_ip_per_second != UNLIMITED
            || limits.bytes_per_ip_per_second != UNLIMITED;
        let (ip_pkts, ip_bytes) = if need_ip {
            let ip = dos_ip_key(client_ip);
            (
                store.prepare_bucket(
                    format!("tunnel:packets:ip:{ip}"),
                    limits.packets_per_ip_per_second,
                    SECOND_MS,
                ),
                store.prepare_bucket(
                    format!("tunnel:bytes:ip:{ip}"),
                    limits.bytes_per_ip_per_second,
                    SECOND_MS,
                ),
            )
        } else {
            (None, None)
        };
        let flow_opens = tunnel.guard.prepare_bucket(
            "tunnel:flows:tunnel".to_owned(),
            limits.new_flows_per_tunnel_per_minute,
            MINUTE_MS,
        );
        Self {
            tunnel_pkts,
            tunnel_bytes,
            ip_pkts,
            ip_bytes,
            flow_opens,
        }
    }

    #[inline]
    pub fn allow_packet(&self, bytes: u64) -> bool {
        let tunnel_ok = match (&self.tunnel_pkts, &self.tunnel_bytes) {
            (Some(p), Some(b)) => consume_prepared_all(&[(p, 1), (b, bytes)]),
            (Some(p), None) => p.consume(1),
            (None, Some(b)) => b.consume(bytes),
            (None, None) => true,
        };
        if !tunnel_ok {
            return false;
        }
        match (&self.ip_pkts, &self.ip_bytes) {
            (Some(p), Some(b)) => consume_prepared_all(&[(p, 1), (b, bytes)]),
            (Some(p), None) => p.consume(1),
            (None, Some(b)) => b.consume(bytes),
            (None, None) => true,
        }
    }

    #[inline]
    pub fn allow_flow_open(&self) -> bool {
        self.flow_opens.as_ref().is_none_or(|b| b.consume(1))
    }
}

pub fn is_connection_start_allowed(
    client_ip: &str,
    options: &WispServerOptions,
    store: &DosGuard,
) -> bool {
    let global_limit = options.max_connection_starts_per_minute;
    let ip_limit = options.max_connection_starts_per_ip_per_minute;
    if global_limit == UNLIMITED && ip_limit == UNLIMITED {
        return true;
    }
    if ip_limit == UNLIMITED {
        return store.consume(&[ConsumeRequest::new(
            "connection:start:global",
            global_limit,
            MINUTE_MS,
        )]);
    }
    let ip = dos_ip_key(client_ip);
    if global_limit == UNLIMITED {
        return store.consume(&[ConsumeRequest::new(
            format!("connection:start:ip:{ip}"),
            ip_limit,
            MINUTE_MS,
        )]);
    }
    store.consume(&[
        ConsumeRequest::new("connection:start:global", global_limit, MINUTE_MS),
        ConsumeRequest::new(format!("connection:start:ip:{ip}"), ip_limit, MINUTE_MS),
    ])
}

pub fn is_control_message_allowed(
    client_ip: &str,
    conn: &ConnectionDosGuard,
    options: &WispServerOptions,
    store: &DosGuard,
) -> bool {
    let connection_limit = options.max_control_messages_per_connection_per_minute;
    let ip_limit = options.max_control_messages_per_ip_per_minute;
    if connection_limit != UNLIMITED
        && !conn.consume(&[ConsumeRequest::new(
            "control:connection",
            connection_limit,
            MINUTE_MS,
        )])
    {
        return false;
    }
    if ip_limit == UNLIMITED {
        return true;
    }
    store.consume(&[ConsumeRequest::new(
        format!("control:ip:{}", dos_ip_key(client_ip)),
        ip_limit,
        MINUTE_MS,
    )])
}

pub fn is_ip_budget_allowed(
    client_ip: &str,
    class: &str,
    limit: u64,
    window_ms: u64,
    store: &DosGuard,
) -> bool {
    if limit == UNLIMITED {
        return true;
    }
    store.consume(&[ConsumeRequest::new(
        format!("{class}:ip:{}", dos_ip_key(client_ip)),
        limit,
        window_ms,
    )])
}

pub fn is_tcp_stream_open_allowed(
    client_ip: &str,
    conn: &ConnectionDosGuard,
    options: &WispServerOptions,
    store: &DosGuard,
) -> bool {
    let connection_limit = options.max_tcp_stream_opens_per_connection_per_minute;
    let ip_limit = options.max_tcp_stream_opens_per_ip_per_minute;
    if connection_limit != UNLIMITED
        && !conn.consume(&[ConsumeRequest::new(
            "tcp:stream_open:connection",
            connection_limit,
            MINUTE_MS,
        )])
    {
        return false;
    }
    if ip_limit == UNLIMITED {
        return true;
    }
    store.consume(&[ConsumeRequest::new(
        format!("tcp:stream_open:ip:{}", dos_ip_key(client_ip)),
        ip_limit,
        MINUTE_MS,
    )])
}

/// `true` when at least one TCP byte limit is finite.
#[inline]
pub fn tcp_byte_limits_active(options: &WispServerOptions) -> bool {
    options.max_tcp_bytes_per_connection_per_second != UNLIMITED
        || options.max_tcp_bytes_per_ip_per_second != UNLIMITED
}

/// `true` when at least one datagram limit is finite.
#[inline]
pub fn datagram_limits_active(options: &WispServerOptions) -> bool {
    options.max_datagrams_per_connection_per_second != UNLIMITED
        || options.max_datagram_bytes_per_connection_per_second != UNLIMITED
        || options.max_datagrams_per_ip_per_second != UNLIMITED
        || options.max_datagram_bytes_per_ip_per_second != UNLIMITED
}

pub fn datagram_limit_decision(
    client_ip: &str,
    conn: &ConnectionDosGuard,
    options: &WispServerOptions,
    bytes: u64,
    store: &DosGuard,
) -> DatagramDecision {
    if !datagram_limits_active(options) {
        return DatagramDecision::Allow;
    }
    let conn_ok = conn.consume(&[
        ConsumeRequest::new(
            "udp:datagrams:connection",
            options.max_datagrams_per_connection_per_second,
            SECOND_MS,
        ),
        ConsumeRequest::new(
            "udp:bytes:connection",
            options.max_datagram_bytes_per_connection_per_second,
            SECOND_MS,
        )
        .with_amount(bytes),
    ]);
    let ip = dos_ip_key(client_ip);
    let ip_ok = conn_ok
        && store.consume(&[
            ConsumeRequest::new(
                format!("udp:datagrams:ip:{ip}"),
                options.max_datagrams_per_ip_per_second,
                SECOND_MS,
            ),
            ConsumeRequest::new(
                format!("udp:bytes:ip:{ip}"),
                options.max_datagram_bytes_per_ip_per_second,
                SECOND_MS,
            )
            .with_amount(bytes),
        ]);
    if ip_ok {
        return DatagramDecision::Allow;
    }
    if conn.record_datagram_limit(
        options.datagram_rate_limit_strikes,
        options.datagram_rate_limit_strike_window_ms,
    ) {
        DatagramDecision::Close
    } else {
        DatagramDecision::Drop
    }
}

pub fn is_tunnel_packet_allowed(
    client_ip: &str,
    tunnel: &ConnectionDosGuard,
    limits: &TunnelLimits,
    bytes: u64,
    store: &DosGuard,
) -> bool {
    let tunnel_ok = (limits.packets_per_tunnel_per_second == UNLIMITED
        && limits.bytes_per_tunnel_per_second == UNLIMITED)
        || tunnel.consume(&[
            ConsumeRequest::new(
                "tunnel:packets:tunnel",
                limits.packets_per_tunnel_per_second,
                SECOND_MS,
            ),
            ConsumeRequest::new(
                "tunnel:bytes:tunnel",
                limits.bytes_per_tunnel_per_second,
                SECOND_MS,
            )
            .with_amount(bytes),
        ]);
    if !tunnel_ok {
        return false;
    }
    if limits.packets_per_ip_per_second == UNLIMITED && limits.bytes_per_ip_per_second == UNLIMITED
    {
        return true;
    }
    let ip = dos_ip_key(client_ip);
    store.consume(&[
        ConsumeRequest::new(
            format!("tunnel:packets:ip:{ip}"),
            limits.packets_per_ip_per_second,
            SECOND_MS,
        ),
        ConsumeRequest::new(
            format!("tunnel:bytes:ip:{ip}"),
            limits.bytes_per_ip_per_second,
            SECOND_MS,
        )
        .with_amount(bytes),
    ])
}

pub fn is_tunnel_flow_open_allowed(tunnel: &ConnectionDosGuard, limits: &TunnelLimits) -> bool {
    limits.new_flows_per_tunnel_per_minute == UNLIMITED
        || tunnel.consume(&[ConsumeRequest::new(
            "tunnel:flows:tunnel",
            limits.new_flows_per_tunnel_per_minute,
            MINUTE_MS,
        )])
}

pub fn is_dns_resolution_allowed(
    client_ip: &str,
    hostname: &str,
    options: &WispServerOptions,
    store: &DosGuard,
) -> bool {
    let global_limit = options.max_dns_resolutions_per_minute;
    let ip_limit = options.max_dns_resolutions_per_ip_per_minute;
    let unique_limit = options.max_unique_hostnames_per_ip_per_minute;
    if global_limit == UNLIMITED && ip_limit == UNLIMITED && unique_limit == UNLIMITED {
        return true;
    }
    let ip = dos_ip_key(client_ip);
    let rate_allowed = match (global_limit != UNLIMITED, ip_limit != UNLIMITED) {
        (true, true) => store.consume(&[
            ConsumeRequest::new("dns:global", global_limit, MINUTE_MS),
            ConsumeRequest::new(format!("dns:ip:{ip}"), ip_limit, MINUTE_MS),
        ]),
        (true, false) => {
            store.consume(&[ConsumeRequest::new("dns:global", global_limit, MINUTE_MS)])
        }
        (false, true) => store.consume(&[ConsumeRequest::new(
            format!("dns:ip:{ip}"),
            ip_limit,
            MINUTE_MS,
        )]),
        (false, false) => true,
    };
    if !rate_allowed {
        return false;
    }
    if unique_limit == UNLIMITED {
        return true;
    }
    store.consume_unique(
        &format!("dns:unique:{ip}"),
        hostname,
        unique_limit,
        MINUTE_MS,
    )
}
