use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use wisp_config::{WispServerOptions, WispVersion};
use wisp_dos::{ConnectionDosGuard, DosGuard, TcpByteLimiter};
use wisp_proxy::HostPolicy;
use wisp_tun::TunnelService;
use wisp_wisp::WispError;

use crate::budget::Budgets;
use crate::proxy_control::{ProxyControlLimits, ProxyController};

pub(crate) type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// `idle_timeout_ms` when it is unset. A connection always has an idle limit.
const DEFAULT_IDLE_TIMEOUT_MS: u64 = 120_000;

/// The connection's idle limit, `idle_timeout_ms`. Also bounds how long one
/// write to the client may take.
pub(crate) fn idle_limit(options: &WispServerOptions) -> Duration {
    Duration::from_millis(
        options
            .idle_timeout_ms
            .unwrap_or(DEFAULT_IDLE_TIMEOUT_MS)
            .max(1),
    )
}

/// Per-connection limiter for repetitive rejection log lines. The first few
/// are logged as they happen, then only each power of two, each carrying the
/// running total, so a client that opens streams in a loop cannot flood the
/// log.
#[derive(Debug, Default)]
pub(crate) struct LogThrottle {
    count: AtomicU64,
}

impl LogThrottle {
    const LOG_FIRST: u64 = 8;

    /// Counts one rejection. `Some(total)` when it should be logged.
    pub(crate) fn admit(&self) -> Option<u64> {
        let total = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        (total <= Self::LOG_FIRST || total.is_power_of_two()).then_some(total)
    }
}

/// Transport-side failure. Distinct from protocol errors so callers match
/// [`ServerError::Transport`] instead of scraping a `String`.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct TransportError(Box<str>);

impl TransportError {
    pub fn new(err: impl std::fmt::Display) -> Self {
        Self(err.to_string().into_boxed_str())
    }
}

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("client transport closed")]
    ClientClosed,
    #[error("client transport error: {0}")]
    Transport(#[source] TransportError),
    #[error("wisp protocol error: {0}")]
    Protocol(#[from] WispError),
    #[error("initial INFO packet missing or invalid")]
    BadHandshake,
    #[error("stream id collision: {0}")]
    StreamCollision(u32),
    #[error("wisp protocol violation: {0}")]
    ProtocolViolation(&'static str),
}

impl ServerError {
    pub(crate) fn transport(err: impl std::fmt::Display) -> Self {
        ServerError::Transport(TransportError::new(err))
    }
}

/// Per-connection server options. Projects the subset of
/// [`WispServerOptions`] that affects the WS conversation. There is
/// deliberately no MOTD field — it is never emitted or honored.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub buffer_size: u32,
    pub continue_threshold: u32,
    pub allow_udp_streams: bool,
    pub allow_tcp_streams: bool,
    pub proxy_control_enabled: bool,
    /// Cap on per-packet payload bytes (defends against gigantic frames).
    pub max_binary_frame_bytes: u32,
    pub max_text_frame_bytes: u32,
    pub handshake_timeout_ms: u64,
    /// Hard cap on total concurrent streams (TCP+UDP) per WebSocket
    /// connection. 0 disables the cap.
    pub stream_limit_total: u32,
    /// Cap on concurrent streams per upstream host:port key. `None`
    /// (configured value < 0) disables the per-host cap.
    pub stream_limit_per_host: Option<u32>,
    /// Ceiling on stream-open events per minute per connection. 0 disables.
    pub max_tcp_stream_opens_per_connection_per_minute: u32,
    /// Ceiling on incoming text (proxy_control) frames parsed per minute per
    /// connection. Enforced before `serde_json::from_str` so an attacker
    /// cannot force the parser at line speed. 0 disables.
    pub max_control_messages_per_connection_per_minute: u32,
    pub max_binary_packets_per_connection_per_minute: u32,
    pub max_concurrent_proxy_control_handlers: usize,
    pub proxy_control_ext_payload_max_bytes: usize,
    pub max_proxy_rules_per_connection: usize,
    pub max_proxy_control_reply_bytes: usize,
    pub max_proxy_rule_field_bytes: usize,
    pub proxy_control_upstream_ops_per_second: u32,
    pub proxy_control_upstream_burst: u32,
    pub proxy_control_mutation_ops_per_second: u32,
    pub proxy_control_mutation_burst: u32,
    pub wisp_version: WispVersion,
}

impl ServerOptions {
    /// Project the WS-relevant subset of [`WispServerOptions`] into the
    /// per-connection runtime view. `proxy_control_enabled` is passed in
    /// separately because [`WispServerOptions`] does not expose it.
    pub fn from_wisp(options: &WispServerOptions, proxy_control_enabled: bool) -> Self {
        Self {
            buffer_size: options.buffer_size.try_into().unwrap_or(u32::MAX),
            continue_threshold: options.continue_threshold.try_into().unwrap_or(u32::MAX),
            allow_udp_streams: options.allow_udp_streams,
            allow_tcp_streams: options.allow_tcp_streams,
            proxy_control_enabled,
            max_binary_frame_bytes: options
                .max_binary_frame_bytes
                .try_into()
                .unwrap_or(u32::MAX),
            max_text_frame_bytes: options.max_text_frame_bytes.try_into().unwrap_or(u32::MAX),
            handshake_timeout_ms: options.handshake_timeout_ms.unwrap_or(10_000).max(1),
            stream_limit_total: options.stream_limit_total.try_into().unwrap_or(u32::MAX),
            stream_limit_per_host: if options.stream_limit_per_host < 0 {
                None
            } else {
                Some(u32::try_from(options.stream_limit_per_host).unwrap_or(u32::MAX))
            },
            max_tcp_stream_opens_per_connection_per_minute: per_minute_u32(
                options.max_tcp_stream_opens_per_connection_per_minute,
            ),
            max_control_messages_per_connection_per_minute: per_minute_u32(
                options.max_control_messages_per_connection_per_minute,
            ),
            max_binary_packets_per_connection_per_minute: per_minute_u32(
                options.max_binary_packets_per_connection_per_minute,
            ),
            max_concurrent_proxy_control_handlers: usize::try_from(
                options.max_concurrent_proxy_control_handlers,
            )
            .unwrap_or(usize::MAX),
            proxy_control_ext_payload_max_bytes: usize::try_from(
                options.proxy_control_ext_payload_max_bytes,
            )
            .unwrap_or(usize::MAX),
            max_proxy_rules_per_connection: usize::try_from(options.max_proxy_rules_per_connection)
                .unwrap_or(usize::MAX),
            max_proxy_control_reply_bytes: usize::try_from(options.max_proxy_control_reply_bytes)
                .unwrap_or(usize::MAX),
            max_proxy_rule_field_bytes: usize::try_from(options.max_proxy_rule_field_bytes)
                .unwrap_or(usize::MAX),
            proxy_control_upstream_ops_per_second: options.proxy_control_upstream_ops_per_second,
            proxy_control_upstream_burst: options.proxy_control_upstream_burst,
            proxy_control_mutation_ops_per_second: options.proxy_control_mutation_ops_per_second,
            proxy_control_mutation_burst: options.proxy_control_mutation_burst,
            wisp_version: options.wisp_version,
        }
    }

    pub fn proxy_control_limits(&self) -> ProxyControlLimits {
        let defaults = ProxyControlLimits::default();
        ProxyControlLimits {
            max_rules: self.max_proxy_rules_per_connection,
            max_reply_bytes: self.max_proxy_control_reply_bytes,
            max_field_bytes: self.max_proxy_rule_field_bytes,
            upstream_ops_per_second: NonZeroU32::new(self.proxy_control_upstream_ops_per_second)
                .unwrap_or(defaults.upstream_ops_per_second),
            upstream_burst: NonZeroU32::new(self.proxy_control_upstream_burst)
                .unwrap_or(defaults.upstream_burst),
            mutation_ops_per_second: NonZeroU32::new(self.proxy_control_mutation_ops_per_second)
                .unwrap_or(defaults.mutation_ops_per_second),
            mutation_burst: NonZeroU32::new(self.proxy_control_mutation_burst)
                .unwrap_or(defaults.mutation_burst),
        }
    }
}

/// Shared per-connection state.
#[derive(Clone)]
pub struct ServerContext {
    pub client_ip: String,
    pub client_hash: Option<String>,
    pub options: Arc<WispServerOptions>,
    pub server_options: Arc<ServerOptions>,
    /// Per-process proxy controller. `None` when WISP_PROXY_CONTROL is
    /// not configured at the runtime layer; the negotiation falls back to
    /// "advertise but not active" and text frames are dropped.
    pub proxy_controller: Option<Arc<ProxyController>>,
    /// Whether the client advertised the `wisp-v2` Sec-WebSocket-Protocol
    /// subprotocol during the WebSocket upgrade. Used by the Auto wisp
    /// version resolver in `serve_connection` to pick the v1 vs v2 path
    /// before any handshake bytes are written. Transports that cannot
    /// observe the upgrade header (e.g. msquic WT-style streams that have
    /// no equivalent) should set this to `true` to preserve the v2 default.
    pub client_advertises_v2: bool,
    pub policy: Arc<HostPolicy>,
    pub dos_store: Arc<DosGuard>,
    pub conn_dos: Arc<ConnectionDosGuard>,
    pub tcp_byte_limiter: Arc<TcpByteLimiter>,
    /// Per-connection cancellation token. Cloned into every spawned stream /
    /// UDP-flow task so their blocking reads can wake on connection
    /// shutdown instead of waiting on a closed channel that the kernel
    /// never tells them about. `serve_connection` sets this to a fresh
    /// token before spawning anything and cancels it on exit.
    pub cancel: CancellationToken,
    /// Throttles the per-rejection log lines of this connection.
    pub(crate) reject_log: Arc<LogThrottle>,
    /// Upload bytes held for this connection's streams, against its own
    /// `max_ingress_bytes_per_connection` and the process budget.
    pub(crate) ingress: Budgets,
    /// The process's IP tunnel engine, when `[ip_tunnel]` is enabled. The
    /// extension is advertised only when this is set.
    pub tunnels: Option<Arc<TunnelService>>,
    /// Who the connection authenticated as (a digest of its token), to bind
    /// tunnel resume tokens to. `None` for a connection without a token.
    pub principal: Option<String>,
}

impl ServerContext {
    /// Build a context with a fresh CancellationToken. Adapters with a shared
    /// compiled [`HostPolicy`] should chain [`Self::with_policy`] so policy
    /// regex/pattern compilation does not run per accepted connection.
    pub fn new(
        client_ip: String,
        client_hash: Option<String>,
        options: Arc<WispServerOptions>,
        server_options: Arc<ServerOptions>,
        proxy_controller: Option<Arc<ProxyController>>,
        client_advertises_v2: bool,
        dos_store: Arc<DosGuard>,
    ) -> Self {
        let policy = Arc::new(HostPolicy::from_options(&options));
        Self::new_with_policy(
            client_ip,
            client_hash,
            options,
            server_options,
            proxy_controller,
            client_advertises_v2,
            policy,
            dos_store,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_policy(
        client_ip: String,
        client_hash: Option<String>,
        options: Arc<WispServerOptions>,
        server_options: Arc<ServerOptions>,
        proxy_controller: Option<Arc<ProxyController>>,
        client_advertises_v2: bool,
        policy: Arc<HostPolicy>,
        dos_store: Arc<DosGuard>,
    ) -> Self {
        let ingress = Budgets::for_connection(options.max_ingress_bytes_per_connection);
        let conn_dos = Arc::new(ConnectionDosGuard::new());
        let tcp_byte_limiter = Arc::new(TcpByteLimiter::new(
            &client_ip, &conn_dos, &options, &dos_store,
        ));
        if let Some(controller) = proxy_controller.as_ref() {
            controller.bind_client(&client_ip, None);
        }
        Self {
            client_ip,
            client_hash,
            options,
            server_options,
            proxy_controller,
            client_advertises_v2,
            policy,
            dos_store,
            conn_dos,
            tcp_byte_limiter,
            cancel: CancellationToken::new(),
            reject_log: Arc::new(LogThrottle::default()),
            ingress,
            tunnels: None,
            principal: None,
        }
    }

    pub fn with_policy(mut self, policy: Arc<HostPolicy>) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Offers IP tunnels through `tunnels` on this connection.
    pub fn with_tunnels(mut self, tunnels: Option<Arc<TunnelService>>) -> Self {
        self.tunnels = tunnels;
        self
    }

    pub fn with_principal(mut self, principal: Option<String>) -> Self {
        self.principal = principal;
        self
    }
}

struct StreamCapEntry {
    generation: u64,
    host_key: Option<(String, u16)>,
}

/// Per-connection stream-cap accounting. Tracks total concurrent streams,
/// per-host:port counts, and the stream-open rate so the CONNECT handler can
/// reject without tearing the whole connection down.
pub(crate) struct StreamCaps {
    total: u32,
    host_counts: HashMap<(String, u16), u32>,
    streams: HashMap<u32, StreamCapEntry>,
    next_generation: u64,
    open_limiter: Option<DirectLimiter>,
    stream_limit_total: u32,
    stream_limit_per_host: Option<u32>,
}

impl StreamCaps {
    pub(crate) fn new(opts: &ServerOptions) -> Self {
        let open_limiter =
            build_per_minute_limiter(opts.max_tcp_stream_opens_per_connection_per_minute);
        Self {
            total: 0,
            host_counts: HashMap::new(),
            streams: HashMap::new(),
            next_generation: 1,
            open_limiter,
            stream_limit_total: opts.stream_limit_total,
            stream_limit_per_host: opts.stream_limit_per_host,
        }
    }

    /// Admits a stream and returns its generation, which tells it apart from
    /// earlier streams that used the same wire ID.
    pub(crate) fn try_admit(
        &mut self,
        stream_id: u32,
        host: &str,
        port: u16,
    ) -> Result<u64, AdmitDenied> {
        if self.stream_limit_total > 0 && self.total >= self.stream_limit_total {
            return Err(AdmitDenied::TotalCap);
        }
        let key = if let Some(per_host) = self.stream_limit_per_host {
            let key = (host.to_ascii_lowercase(), port);
            let cur = self.host_counts.get(&key).copied().unwrap_or(0);
            if cur >= per_host {
                return Err(AdmitDenied::PerHostCap);
            }
            Some(key)
        } else {
            None
        };
        if let Some(lim) = self.open_limiter.as_ref() {
            if lim.check().is_err() {
                return Err(AdmitDenied::RateLimit);
            }
        }
        self.total = self.total.saturating_add(1);
        if let Some(ref k) = key {
            *self.host_counts.entry(k.clone()).or_insert(0) += 1;
        }
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.streams.insert(
            stream_id,
            StreamCapEntry {
                generation,
                host_key: key,
            },
        );
        Ok(generation)
    }

    /// Releases the stream currently holding `stream_id`.
    pub(crate) fn release(&mut self, stream_id: u32) {
        if let Some(entry) = self.streams.remove(&stream_id) {
            self.total = self.total.saturating_sub(1);
            if let Some(key) = entry.host_key {
                if let Some(c) = self.host_counts.get_mut(&key) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.host_counts.remove(&key);
                    }
                }
            }
        }
    }

    /// Releases `stream_id` only if it is still held by the stream that
    /// `generation` was issued to, so a late completion cannot free the cap of
    /// a newer stream that reused the ID.
    pub(crate) fn release_gen(&mut self, stream_id: u32, generation: u64) {
        if self
            .streams
            .get(&stream_id)
            .is_some_and(|entry| entry.generation == generation)
        {
            self.release(stream_id);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AdmitDenied {
    TotalCap,
    PerHostCap,
    RateLimit,
}

/// Normalize a per-minute limit from the u64 config space into governor's u32
/// rate space. The `UNLIMITED` sentinel (`u64::MAX`, set via `-1` in TOML)
/// becomes `0`, which here means "no limiter"; any other value is clamped into
/// `u32`.
pub(crate) fn per_minute_u32(v: u64) -> u32 {
    if v == u64::MAX {
        return 0;
    }
    u32::try_from(v).unwrap_or(u32::MAX)
}

pub(crate) fn build_per_minute_limiter(per_minute: u32) -> Option<DirectLimiter> {
    if per_minute == 0 {
        return None;
    }
    let rate = NonZeroU32::new(per_minute).expect("nonzero rate");
    Some(RateLimiter::direct(Quota::per_minute(rate)))
}

#[cfg(test)]
mod stream_caps_tests {
    use super::*;

    fn test_opts(total: u32, per_host: Option<u32>, per_minute: u32) -> ServerOptions {
        ServerOptions {
            stream_limit_total: total,
            stream_limit_per_host: per_host,
            max_tcp_stream_opens_per_connection_per_minute: per_minute,
            ..ServerOptions::from_wisp(&WispServerOptions::default(), false)
        }
    }

    #[test]
    fn total_cap_blocks_and_release_recovers() {
        let mut caps = StreamCaps::new(&test_opts(2, None, 0));
        assert!(caps.try_admit(1, "a.test", 80).is_ok());
        assert!(caps.try_admit(3, "b.test", 80).is_ok());
        assert!(matches!(
            caps.try_admit(5, "c.test", 80),
            Err(AdmitDenied::TotalCap)
        ));
        caps.release(1);
        assert!(caps.try_admit(5, "c.test", 80).is_ok());
    }

    #[test]
    fn per_host_cap_normalizes_case_and_isolates_ports() {
        let mut caps = StreamCaps::new(&test_opts(0, Some(2), 0));
        assert!(caps.try_admit(1, "Example.COM", 443).is_ok());
        assert!(caps.try_admit(3, "example.com", 443).is_ok());
        assert!(matches!(
            caps.try_admit(5, "EXAMPLE.com", 443),
            Err(AdmitDenied::PerHostCap)
        ));
        assert!(caps.try_admit(7, "example.com", 80).is_ok());
    }

    #[test]
    fn open_rate_limiter_enforces_burst_per_minute() {
        let mut caps = StreamCaps::new(&test_opts(0, None, 2));
        assert!(caps.try_admit(1, "a.test", 80).is_ok());
        assert!(caps.try_admit(3, "b.test", 80).is_ok());
        assert!(matches!(
            caps.try_admit(5, "c.test", 80),
            Err(AdmitDenied::RateLimit)
        ));
    }

    #[test]
    fn unlimited_sentinel_disables_limiter() {
        assert_eq!(per_minute_u32(u64::MAX), 0);
        assert!(build_per_minute_limiter(per_minute_u32(u64::MAX)).is_none());
    }
}
