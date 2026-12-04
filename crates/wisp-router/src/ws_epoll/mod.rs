//! Linux thread-per-core epoll engine for plain WebSocket (`ws://`) listeners.
//!
//! Activated automatically on Linux for connections that do not require
//! Tokio-only extensions (`protocol_inspection`, `proxy_controller` /
//! `force_proxy`, or IP tunnels `0xF3`). Everything else transparently uses
//! the standard Tokio `serve_websocket` path.

mod sys;
mod worker;
mod ws;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use wisp_wisp_server::ServerContext;

use self::worker::{IncomingConn, Worker, WorkerInbox};

/// Returns `true` when this connection can run on the zero-copy Linux epoll
/// fast path without losing any configured security or protocol feature.
pub fn can_fast_path(ctx: &ServerContext) -> bool {
    !ctx.options.protocol_inspection
        && ctx.proxy_controller.is_none()
        && !ctx.options.force_proxy
        && ctx.tunnels.is_none()
        && ctx
            .server_options
            .max_binary_packets_per_connection_per_minute
            == 0
}

/// Pool of lazily-spawned shared-nothing epoll worker threads (one per CPU
/// thread, assigned round-robin per accepted connection).
pub struct EpollPool {
    workers: Vec<OnceLock<Arc<WorkerInbox>>>,
    next: AtomicUsize,
}

impl EpollPool {
    pub fn new(shutdown: CancellationToken) -> Arc<Self> {
        let n = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .clamp(1, 128);
        let mut workers = Vec::with_capacity(n);
        for _ in 0..n {
            workers.push(OnceLock::new());
        }
        let pool = Arc::new(Self {
            workers,
            next: AtomicUsize::new(0),
        });
        let pool_weak = Arc::downgrade(&pool);
        tokio::spawn(async move {
            shutdown.cancelled().await;
            if let Some(p) = pool_weak.upgrade() {
                for slot in &p.workers {
                    if let Some(inbox) = slot.get() {
                        inbox.wake.signal();
                    }
                }
            }
        });
        pool
    }

    fn worker_inbox(&self, idx: usize) -> Option<&Arc<WorkerInbox>> {
        let slot = &self.workers[idx];
        if let Some(inbox) = slot.get() {
            return Some(inbox);
        }
        let rt = Handle::current();
        let inbox = match WorkerInbox::new() {
            Ok(i) => Arc::new(i),
            Err(e) => {
                warn!(error = %e, "ws-epoll: failed to create worker eventfd");
                return None;
            }
        };
        let spawned = inbox.clone();
        if slot.set(inbox).is_ok() {
            let name = format!("wisp-epoll-{idx}");
            if let Err(e) = std::thread::Builder::new()
                .name(name)
                .spawn(move || Worker::run(spawned, rt))
            {
                warn!(error = %e, "ws-epoll: failed to spawn worker thread");
            }
        }
        slot.get()
    }

    /// Hand an upgraded plain TCP WebSocket connection to an epoll worker
    /// thread and await its completion.
    pub async fn serve(&self, tcp: std::net::TcpStream, prefix: Bytes, ctx: ServerContext) -> bool {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let Some(inbox) = self.worker_inbox(idx) else {
            return false;
        };
        let (done_tx, mut done_rx) = oneshot::channel();
        let cancel = ctx.cancel.clone();
        let wake_inbox = inbox.clone();
        inbox.push_conn(IncomingConn {
            tcp,
            prefix,
            ctx,
            done_tx,
        });
        tokio::select! {
            _ = &mut done_rx => {}
            _ = cancel.cancelled() => {
                wake_inbox.wake.signal();
                let _ = done_rx.await;
            }
        }
        true
    }
}
