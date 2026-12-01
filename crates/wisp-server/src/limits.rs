//! Per-session rate limits, stream caps, and bidirectional idle tracking.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tracing::debug;
use wisp_config::WispServerOptions;
use wisp_dos::{
    is_dns_resolution_allowed, is_tcp_stream_open_allowed, ConnectionDosGuard, DatagramDecision,
    DosGuard, PreparedDatagramLimiter, TcpByteLimiter,
};
use wisp_proxy::{HostPolicy, NormalizedHost};
use wisp_reports::{emit_report, ConnectionContext, ReportErrorType, ReportInput, Transport};

use crate::session::SessionContext;

const CLOSE_HOST_BLOCKED: u8 = 0x48;

/// Per-session DoS accounting threaded into the stream/datagram pump tasks so
/// the WT/QUIC path enforces the same per-IP / per-connection rate limits the
/// WS path does. Cloneable (all fields are `Arc`/`String`).
#[derive(Clone)]
pub(crate) struct SessionLimits {
    pub(crate) client_ip: String,
    pub(crate) client_hash: Option<String>,
    pub(crate) options: Arc<WispServerOptions>,
    /// Destination policy, checked before any stream is bridged, exactly as
    /// the WebSocket path checks it before dialing.
    pub(crate) policy: Arc<HostPolicy>,
    pub(crate) dos: Arc<DosGuard>,
    pub(crate) conn_dos: Arc<ConnectionDosGuard>,
    pub(crate) tcp_bytes: Arc<TcpByteLimiter>,
    pub(crate) datagram_limiter: Arc<PreparedDatagramLimiter>,
    pub(crate) stream_caps: Arc<WtStreamCaps>,
}

#[derive(Default)]
struct WtStreamCapState {
    total: u64,
    per_host: HashMap<String, u64>,
}

pub(crate) struct WtStreamCaps {
    total_limit: u64,
    per_host_limit: Option<u64>,
    state: Mutex<WtStreamCapState>,
}

impl WtStreamCaps {
    pub(crate) fn new(options: &WispServerOptions) -> Self {
        Self {
            total_limit: options.stream_limit_total,
            per_host_limit: (options.stream_limit_per_host >= 0)
                .then_some(options.stream_limit_per_host as u64),
            state: Mutex::new(WtStreamCapState::default()),
        }
    }

    pub(crate) fn try_acquire_with(
        self: &Arc<Self>,
        make_key: impl FnOnce() -> String,
    ) -> Option<WtStreamGuard> {
        let key = self.per_host_limit.map(|_| make_key());
        let mut state = self.state.lock();
        if self.total_limit != 0 && state.total >= self.total_limit {
            return None;
        }
        if let (Some(limit), Some(ref host_key)) = (self.per_host_limit, &key) {
            if state.per_host.get(host_key).copied().unwrap_or(0) >= limit {
                return None;
            }
            *state.per_host.entry(host_key.clone()).or_default() += 1;
        }
        state.total = state.total.saturating_add(1);
        Some(WtStreamGuard {
            caps: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    pub(crate) fn try_acquire(self: &Arc<Self>, key: String) -> Option<WtStreamGuard> {
        self.try_acquire_with(|| key)
    }

    fn release(&self, key: Option<&str>) {
        let mut state = self.state.lock();
        state.total = state.total.saturating_sub(1);
        if let Some(host_key) = key {
            if let Some(count) = state.per_host.get_mut(host_key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_host.remove(host_key);
                }
            }
        }
    }
}

pub(crate) struct WtStreamGuard {
    caps: Arc<WtStreamCaps>,
    key: Option<String>,
}

impl Drop for WtStreamGuard {
    fn drop(&mut self) {
        self.caps.release(self.key.as_deref());
    }
}

impl SessionLimits {
    pub(crate) fn from_ctx(ctx: &SessionContext) -> Self {
        let tcp_bytes = Arc::new(TcpByteLimiter::new(
            &ctx.client_ip,
            &ctx.conn_dos,
            &ctx.options,
            &ctx.dos,
        ));
        let datagram_limiter = Arc::new(PreparedDatagramLimiter::new(
            &ctx.client_ip,
            &ctx.conn_dos,
            &ctx.options,
            &ctx.dos,
        ));
        Self {
            client_ip: ctx.client_ip.clone(),
            client_hash: ctx.client_hash.clone(),
            options: ctx.options.clone(),
            policy: Arc::new(HostPolicy::from_options(&ctx.options)),
            dos: ctx.dos.clone(),
            conn_dos: ctx.conn_dos.clone(),
            tcp_bytes,
            datagram_limiter,
            stream_caps: Arc::new(WtStreamCaps::new(&ctx.options)),
        }
    }

    /// Destination policy for a TCP stream, returning the normalized host on
    /// allow and reporting blocked hosts the same way the WebSocket path does.
    pub(crate) fn tcp_destination_allowed(
        &self,
        hostname: &str,
        port: u16,
    ) -> Option<NormalizedHost> {
        match self.policy.check_host(hostname, port) {
            Ok(host) => Some(host),
            Err(error) => {
                debug!(host = ?hostname, port, error = ?error.to_string(), "wisp: WT TCP host policy reject");
                emit_report(
                    ReportErrorType::HostPolicyBlocked,
                    ReportInput {
                        context: Some(ConnectionContext {
                            client_ip: Some(self.client_ip.clone()),
                            client_ip_hash: self.client_hash.clone(),
                            transport: Some(Transport::Wt),
                            ..Default::default()
                        }),
                        hostname: Some(hostname.to_owned()),
                        port: Some(port),
                        stream_type: Some(wisp_reports::StreamType::Tcp),
                        wisp_close_code: Some(i32::from(CLOSE_HOST_BLOCKED)),
                        ..Default::default()
                    },
                );
                None
            }
        }
    }

    pub(crate) fn tcp_open_allowed(&self, host: &NormalizedHost) -> bool {
        let dns_ok = match host {
            NormalizedHost::Ip(_) => true,
            NormalizedHost::Name(name) => {
                is_dns_resolution_allowed(&self.client_ip, name, &self.options, &self.dos)
            }
        };
        dns_ok
            && is_tcp_stream_open_allowed(&self.client_ip, &self.conn_dos, &self.options, &self.dos)
    }

    pub(crate) fn dns_allowed(&self, hostname: &str) -> bool {
        hostname.parse::<std::net::IpAddr>().is_ok()
            || is_dns_resolution_allowed(&self.client_ip, hostname, &self.options, &self.dos)
    }

    pub(crate) fn tcp_bytes_allowed(&self, bytes: u64) -> bool {
        self.tcp_bytes.is_allowed(bytes)
    }

    pub(crate) fn stream_open_allowed(&self) -> bool {
        is_tcp_stream_open_allowed(&self.client_ip, &self.conn_dos, &self.options, &self.dos)
    }

    pub(crate) fn try_admit_stream_with(
        &self,
        make_key: impl FnOnce() -> String,
    ) -> Option<WtStreamGuard> {
        self.stream_caps.try_acquire_with(make_key)
    }

    pub(crate) fn datagram_decision(&self, bytes: u64) -> DatagramDecision {
        self.datagram_limiter.check(&self.conn_dos, bytes)
    }
}

/// When a bridged stream or flow last moved data, in either direction. Both
/// pumps of a bridge share one, so a download that is still receiving keeps
/// the stream alive even though the client sends nothing.
pub(crate) struct Activity {
    started: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            last_ms: AtomicU64::new(0),
        })
    }

    pub(crate) fn touch(&self) {
        let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(now, Ordering::Relaxed);
    }

    fn quiet_for(&self) -> Duration {
        self.started
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last_ms.load(Ordering::Relaxed)))
    }
}

/// Resolves once `activity` has been quiet for `idle`. `None` (an idle
/// timeout of 0) never resolves.
pub(crate) async fn idle_expired(activity: &Activity, idle: Option<Duration>) {
    let Some(idle) = idle else {
        return std::future::pending().await;
    };
    loop {
        let quiet = activity.quiet_for();
        if quiet >= idle {
            return;
        }
        tokio::time::sleep(idle - quiet).await;
    }
}

/// An idle timeout from the config: `default_ms` when unset, none for 0.
pub(crate) fn idle_limit(configured_ms: Option<u64>, default_ms: u64) -> Option<Duration> {
    match configured_ms.unwrap_or(default_ms) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}
