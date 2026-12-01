//! Per-stream TCP bridge.
//!
//! CONNECT dials in a helper task. The mux never `write_all`s: if the TCP
//! write half is idle it `try_write`s directly. `WouldBlock` moves the half to
//! a writer task that drains a bounded channel, then returns the half via
//! [`TcpEvent::WriterIdle`] so subsequent packets hit `try_write` again. A
//! reader task only pumps upstream → client.
//!
//! With TCP Half-Close negotiated, a client FIN shuts down the upstream write
//! half once everything queued ahead of it is written: inline when the half is
//! idle, or by closing the writer's channel so the writer task drains it and
//! then shuts down. An upstream EOF stops the reader and is reported to the
//! mux, which sends the FIN and releases the stream once both sides are done.

use std::collections::{HashMap, VecDeque};
use std::io::IoSlice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::timeout;
use tracing::warn;
use wisp_inspect::{BlockReason, InspectionDecision, Inspector};
use wisp_proxy::{NormalizedHost, ProxyError};
use wisp_wisp::{
    close_reason, encode_close, encode_continue, write_data_header, PACKET_HEADER_LEN,
};

use crate::budget::{BudgetCharge, Budgets};
use crate::context::ServerContext;
use crate::dial::{connect_checked_normalized, tune_tcp, ConnectError, OpenFail};
use crate::egress::{EgressSender, WispMessage};

const READ_CHUNK: usize = 128 * 1024;
const POOL_SHARDS: usize = 16;
const POOL_PER_SHARD_CAP: usize = 16;
const WRITE_BATCH_CAPACITY: usize = 64;
const COALESCE_MAX_PACKETS: usize = 64;
const COALESCE_MAX_BYTES: usize = 256 * 1024;
/// Stack-allocated `IoSlice` slots for the common case of small batches.
const COALESCE_SMALL_BATCH: usize = 8;
/// Upstream reads shorter than this are copied out of the pooled buffer, so
/// a frame waiting in the egress queue pins only its own length and not the
/// whole read buffer.
const COPY_READS_BELOW: usize = 16 * 1024;

#[allow(clippy::declare_interior_mutable_const)]
const EMPTY_POOL_SHARD: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
static READ_BUFFER_SHARDS: [Mutex<Vec<Vec<u8>>>; POOL_SHARDS] = [EMPTY_POOL_SHARD; POOL_SHARDS];

fn take_read_buffer(stream_id: u32) -> PooledReadBuffer {
    let shard = (stream_id as usize) & (POOL_SHARDS - 1);
    let data = READ_BUFFER_SHARDS[shard]
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(PACKET_HEADER_LEN + READ_CHUNK));
    PooledReadBuffer { data, shard }
}

struct PooledReadBuffer {
    data: Vec<u8>,
    shard: usize,
}

impl AsRef<[u8]> for PooledReadBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for PooledReadBuffer {
    fn drop(&mut self) {
        let mut data = std::mem::take(&mut self.data);
        data.clear();
        if data.capacity() < PACKET_HEADER_LEN + READ_CHUNK {
            return;
        }
        let mut buffers = READ_BUFFER_SHARDS[self.shard]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buffers.len() < POOL_PER_SHARD_CAP {
            buffers.push(data);
        }
    }
}

/// Events reported back to the mux loop. `generation` guards against events
/// from an older stream reusing the same wire stream ID.
pub(crate) enum TcpEvent {
    Ready {
        stream_id: u32,
        generation: u64,
        write: OwnedWriteHalf,
        reader: ReaderHandle,
        /// Opens the reader's gate; see [`UpstreamGate`].
        gate: oneshot::Sender<()>,
    },
    Failed {
        stream_id: u32,
        generation: u64,
    },
    ReaderDone {
        stream_id: u32,
        generation: u64,
    },
    WriterDone {
        stream_id: u32,
        generation: u64,
    },
    /// The queued writer drained its channel idle and returns the write half
    /// so future writes can take the synchronous `try_write` fast path.
    WriterIdle {
        stream_id: u32,
        generation: u64,
        write: OwnedWriteHalf,
        rx: mpsc::Receiver<QueuedWrite>,
    },
    ReadEof {
        stream_id: u32,
        generation: u64,
    },
    WriteShut {
        stream_id: u32,
        generation: u64,
    },
}

/// Aborts the reader task when dropped, so a stale reader cannot keep forwarding
/// upstream bytes under a reused stream ID.
pub(crate) struct ReaderHandle(JoinHandle<()>);

impl ReaderHandle {
    pub(crate) fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for ReaderHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Holds the upstream reader back until the client has been told the stream
/// is open and, when protocol inspection is on, the client's first bytes have
/// been classified.
pub(crate) struct UpstreamGate {
    tx: Option<oneshot::Sender<()>>,
    confirmed: bool,
    classified: bool,
}

impl UpstreamGate {
    pub(crate) fn mark_classified(&mut self) {
        self.classified = true;
        self.release_if_ready();
    }

    fn release_if_ready(&mut self) {
        if self.confirmed && self.classified {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

/// First client bytes held back while the protocol is classified.
pub(crate) struct InspectionState {
    pub(crate) buf: BytesMut,
    inspector: Inspector,
}

/// Last time a stream moved bytes in either direction.
pub(crate) struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        })
    }

    pub(crate) fn touch(&self) {
        self.last_ms
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self, idle: Option<Duration>) -> bool {
        let Some(idle) = idle else {
            return false;
        };
        let elapsed = self.start.elapsed().as_millis() as u64;
        elapsed.saturating_sub(self.last_ms.load(Ordering::Relaxed)) >= idle.as_millis() as u64
    }
}

/// Upload credit for one stream.
pub(crate) struct StreamFlow {
    counters: Mutex<FlowCounters>,
    budgets: Budgets,
    buffer_size: u32,
    threshold: u32,
    soft_bytes: usize,
}

#[derive(Default)]
struct FlowCounters {
    held_packets: usize,
    held_bytes: usize,
    written_since_grant: u32,
}

impl StreamFlow {
    pub(crate) fn new(
        budgets: Budgets,
        buffer_size: u32,
        threshold: u32,
        soft_bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            counters: Mutex::new(FlowCounters::default()),
            budgets,
            buffer_size,
            threshold: threshold.max(1),
            soft_bytes,
        })
    }

    fn for_ctx(ctx: &ServerContext) -> Arc<Self> {
        Self::new(
            ctx.ingress.clone(),
            ctx.server_options.buffer_size,
            ctx.server_options.continue_threshold,
            usize::try_from(ctx.options.max_pending_bytes_per_stream).unwrap_or(usize::MAX),
        )
    }

    fn counters(&self) -> MutexGuard<'_, FlowCounters> {
        self.counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn hold(self: &Arc<Self>, bytes: usize) -> HeldBytes {
        let mut counters = self.counters();
        counters.held_packets += 1;
        counters.held_bytes = counters.held_bytes.saturating_add(bytes);
        drop(counters);
        HeldBytes {
            flow: self.clone(),
            bytes,
            _charge: self.budgets.charge(bytes),
        }
    }

    fn held_packets(&self) -> usize {
        self.counters().held_packets
    }

    pub(crate) fn note_written(&self) {
        let mut counters = self.counters();
        counters.written_since_grant = counters.written_since_grant.saturating_add(1);
    }

    pub(crate) fn take_grant(&self) -> Option<u32> {
        let mut counters = self.counters();
        if counters.written_since_grant < self.threshold || counters.held_bytes > self.soft_bytes {
            return None;
        }
        let room = (self.buffer_size as usize).saturating_sub(counters.held_packets);
        if room == 0 {
            return None;
        }
        counters.written_since_grant = 0;
        Some(u32::try_from(room).unwrap_or(u32::MAX))
    }
}

/// One payload's share of a [`StreamFlow`] and of the byte budgets.
pub(crate) struct HeldBytes {
    flow: Arc<StreamFlow>,
    bytes: usize,
    _charge: BudgetCharge,
}

impl Drop for HeldBytes {
    fn drop(&mut self) {
        let mut counters = self.flow.counters();
        counters.held_packets = counters.held_packets.saturating_sub(1);
        counters.held_bytes = counters.held_bytes.saturating_sub(self.bytes);
        counters.written_since_grant = counters.written_since_grant.saturating_add(1);
    }
}

/// A client payload the upstream has not taken yet.
pub(crate) struct QueuedWrite {
    pub(crate) data: Bytes,
    pub(crate) _held: HeldBytes,
}

pub(crate) struct QueuedWriter {
    tx: Option<mpsc::Sender<QueuedWrite>>,
    task: JoinHandle<()>,
}

pub(crate) enum TcpStreamState {
    Connecting {
        pending: Vec<QueuedWrite>,
    },
    Live {
        write: Option<OwnedWriteHalf>,
        queued: Option<QueuedWriter>,
        inspection: Option<InspectionState>,
        reader: ReaderHandle,
    },
}

pub(crate) struct TcpStreamSlot {
    pub(crate) state: TcpStreamState,
    pub(crate) generation: u64,
    host: Option<String>,
    dial: Option<AbortHandle>,
    pub(crate) gate: Option<UpstreamGate>,
    uninspected: bool,
    activity: Arc<Activity>,
    flow: Option<Arc<StreamFlow>>,
    batch: Vec<QueuedWrite>,
    batch_bytes: usize,
    pub(crate) client_fin: bool,
    pub(crate) write_shut: bool,
    pub(crate) upstream_eof: bool,
}

impl TcpStreamSlot {
    #[cfg(test)]
    pub(crate) fn connecting() -> Self {
        Self::connecting_for(0, None)
    }

    pub(crate) fn connecting_for(generation: u64, host: Option<&str>) -> Self {
        Self {
            state: TcpStreamState::Connecting {
                pending: Vec::new(),
            },
            generation,
            host: host.map(str::to_owned),
            dial: None,
            gate: None,
            uninspected: false,
            activity: Activity::new(),
            flow: None,
            batch: Vec::new(),
            batch_bytes: 0,
            client_fin: false,
            write_shut: false,
            upstream_eof: false,
        }
    }

    pub(crate) fn finished(&self) -> bool {
        self.write_shut && self.upstream_eof
    }

    pub(crate) fn skip_inspection(&mut self) {
        self.uninspected = true;
    }

    pub(crate) fn inspected(&self, ctx: &ServerContext) -> bool {
        ctx.options.protocol_inspection && !self.uninspected
    }

    pub(crate) fn set_dial(&mut self, dial: AbortHandle) {
        self.dial = Some(dial);
    }

    pub(crate) fn activity(&self) -> Arc<Activity> {
        self.activity.clone()
    }

    fn flow_for(&mut self, ctx: &ServerContext) -> Arc<StreamFlow> {
        self.flow
            .get_or_insert_with(|| StreamFlow::for_ctx(ctx))
            .clone()
    }

    pub(crate) fn set_gate(&mut self, tx: oneshot::Sender<()>, inspecting: bool) {
        self.gate = Some(UpstreamGate {
            tx: Some(tx),
            confirmed: false,
            classified: !inspecting,
        });
    }

    pub(crate) fn confirm_open(&mut self) {
        if let Some(gate) = self.gate.as_mut() {
            gate.confirmed = true;
            gate.release_if_ready();
        }
    }

    pub(crate) fn inspection_pending(&self) -> bool {
        matches!(
            &self.state,
            TcpStreamState::Live {
                inspection: Some(_),
                ..
            }
        )
    }

    pub(crate) fn queue_pending(
        &mut self,
        payload: Bytes,
        flow: &Arc<StreamFlow>,
        max_packets: usize,
    ) -> Result<(), u8> {
        let TcpStreamState::Connecting { pending } = &mut self.state else {
            return Ok(());
        };
        if flow.held_packets() >= max_packets {
            return Err(close_reason::CONN_THROTTLED);
        }
        let held = flow.hold(payload.len());
        pending.push(QueuedWrite {
            data: payload,
            _held: held,
        });
        Ok(())
    }
}

/// Seeded hash table for attacker-controlled stream identifiers.
pub(crate) struct StreamTable {
    items: HashMap<u32, TcpStreamSlot>,
}

impl StreamTable {
    pub(crate) fn new() -> Self {
        Self {
            items: HashMap::with_capacity(16),
        }
    }

    pub(crate) fn get_mut(&mut self, id: u32) -> Option<&mut TcpStreamSlot> {
        self.items.get_mut(&id)
    }

    pub(crate) fn get_gen_mut(&mut self, id: u32, generation: u64) -> Option<&mut TcpStreamSlot> {
        self.items
            .get_mut(&id)
            .filter(|slot| slot.generation == generation)
    }

    pub(crate) fn contains(&self, id: u32) -> bool {
        self.items.contains_key(&id)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(crate) fn insert(&mut self, id: u32, slot: TcpStreamSlot) {
        self.items.insert(id, slot);
    }

    pub(crate) fn remove(&mut self, id: u32) -> Option<TcpStreamSlot> {
        self.items.remove(&id)
    }

    pub(crate) fn remove_gen(&mut self, id: u32, generation: u64) -> Option<TcpStreamSlot> {
        if self.get_gen_mut(id, generation).is_some() {
            self.items.remove(&id)
        } else {
            None
        }
    }

    pub(crate) fn drain(&mut self) -> impl Iterator<Item = (u32, TcpStreamSlot)> + '_ {
        self.items.drain()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_tcp_connect(
    stream_id: u32,
    generation: u64,
    hostname: String,
    port: u16,
    checked: Result<NormalizedHost, ProxyError>,
    half_close: bool,
    activity: Arc<Activity>,
    ctx: ServerContext,
    egress: EgressSender,
    events: mpsc::Sender<TcpEvent>,
) -> AbortHandle {
    tokio::spawn(async move {
        let host = match checked {
            Ok(host) => host,
            Err(e) => {
                if let Some(rejections) = ctx.reject_log.admit() {
                    warn!(stream_id, host = ?hostname, port, error = ?e.to_string(), rejections, "wisp tcp host policy reject");
                }
                wisp_reports::emit_report(
                    wisp_reports::ReportErrorType::HostPolicyBlocked,
                    wisp_reports::ReportInput {
                        context: Some(wisp_reports::ConnectionContext {
                            client_ip: Some(ctx.client_ip.clone()),
                            client_ip_hash: ctx.client_hash.clone(),
                            transport: Some(wisp_reports::Transport::Ws),
                            ..Default::default()
                        }),
                        hostname: Some(hostname.clone()),
                        port: Some(port),
                        stream_type: Some(wisp_reports::StreamType::Tcp),
                        wisp_close_code: Some(i32::from(close_reason::HOST_BLOCKED)),
                        ..Default::default()
                    },
                );
                send_close(&egress, &ctx.cancel, stream_id, close_reason::HOST_BLOCKED).await;
                let _ = events
                    .send(TcpEvent::Failed {
                        stream_id,
                        generation,
                    })
                    .await;
                return;
            }
        };

        let connect_timeout =
            Duration::from_millis(ctx.options.connect_timeout_ms.unwrap_or(10_000).max(1));

        let connect_fut = async {
            if let Some(controller) = ctx.proxy_controller.as_ref() {
                controller
                    .connect_tcp_checked(&host, &hostname, port, &ctx.policy)
                    .await
                    .map(|(stream, _active)| stream)
                    .map_err(OpenFail::Proxy)
            } else if ctx.options.force_proxy {
                Err(OpenFail::Connect(ConnectError::ForceProxyWithoutController))
            } else {
                connect_checked_normalized(&host, port, &ctx.policy)
                    .await
                    .map_err(OpenFail::Connect)
            }
        };

        let upstream = match timeout(connect_timeout, connect_fut).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if let Some(rejections) = ctx.reject_log.admit() {
                    warn!(stream_id, host = ?hostname, port, error = ?e.to_string(), rejections, "wisp tcp connect failed");
                }
                send_close(&egress, &ctx.cancel, stream_id, close_reason::CONN_REFUSED).await;
                let _ = events
                    .send(TcpEvent::Failed {
                        stream_id,
                        generation,
                    })
                    .await;
                return;
            }
            Err(_) => {
                send_close(&egress, &ctx.cancel, stream_id, close_reason::NO_RESPONSE).await;
                let _ = events
                    .send(TcpEvent::Failed {
                        stream_id,
                        generation,
                    })
                    .await;
                return;
            }
        };
        tune_tcp(&upstream);

        let (up_read, write) = upstream.into_split();
        let (gate_tx, gate_rx) = oneshot::channel();
        let reader = spawn_reader(
            stream_id,
            generation,
            up_read,
            half_close,
            gate_rx,
            activity,
            ctx,
            egress,
            events.clone(),
        );
        let _ = events
            .send(TcpEvent::Ready {
                stream_id,
                generation,
                write,
                reader,
                gate: gate_tx,
            })
            .await;
    })
    .abort_handle()
}

#[allow(clippy::too_many_arguments)]
fn spawn_reader(
    stream_id: u32,
    generation: u64,
    mut up_read: tokio::net::tcp::OwnedReadHalf,
    half_close: bool,
    gate: oneshot::Receiver<()>,
    activity: Arc<Activity>,
    ctx: ServerContext,
    egress: EgressSender,
    events: mpsc::Sender<TcpEvent>,
) -> ReaderHandle {
    let meter_tcp = ctx.tcp_byte_limiter.is_active();
    let idle = ctx
        .options
        .stream_idle_timeout_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);
    ReaderHandle(tokio::spawn(async move {
        tokio::select! {
            _ = ctx.cancel.cancelled() => return,
            opened = gate => if opened.is_err() {
                return;
            },
        }
        activity.touch();
        let mut eof = false;
        let cancelled = ctx.cancel.cancelled();
        tokio::pin!(cancelled);
        let idle_check = idle.map_or(Duration::from_secs(3600), |limit| limit / 2);
        let idle_timer = tokio::time::sleep(idle_check);
        tokio::pin!(idle_timer);
        'read_loop: loop {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if !egress.has_room() {
                tokio::select! {
                    biased;
                    _ = &mut cancelled => break,
                    room = egress.room() => if room.is_err() {
                        break;
                    },
                }
            }
            let mut buf = take_read_buffer(stream_id);
            if buf.data.capacity() < PACKET_HEADER_LEN + READ_CHUNK {
                buf.data
                    .reserve(PACKET_HEADER_LEN + READ_CHUNK - buf.data.capacity());
            }
            buf.data.resize(PACKET_HEADER_LEN, 0);
            tokio::select! {
                biased;
                res = up_read.read_buf(&mut buf.data) => match res {
                    Ok(0) if half_close => {
                        eof = true;
                        break;
                    }
                    Ok(0) => {
                        send_close(&egress, &ctx.cancel, stream_id, close_reason::VOLUNTARY).await;
                        break;
                    }
                    Ok(mut n) => {
                        let mut peer_closed = false;
                        while buf.data.len() < PACKET_HEADER_LEN + READ_CHUNK {
                            let remaining = PACKET_HEADER_LEN + READ_CHUNK - buf.data.len();
                            let read_result = {
                                let mut limited = (&mut buf.data).limit(remaining);
                                up_read.try_read_buf(&mut limited)
                            };
                            match read_result {
                                Ok(0) => {
                                    peer_closed = true;
                                    break;
                                }
                                Ok(read) => n += read,
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    break;
                                }
                                Err(error) => {
                                    warn!(stream_id, %error, "wisp tcp upstream read error");
                                    send_close(&egress, &ctx.cancel, stream_id, close_reason::NETWORK_ERROR).await;
                                    break 'read_loop;
                                }
                            }
                        }
                        activity.touch();
                        if meter_tcp && !ctx.tcp_byte_limiter.is_allowed(n as u64) {
                            warn!(stream_id, "wisp tcp upstream->client byte rate exceeded, closing stream");
                            send_close(&egress, &ctx.cancel, stream_id, close_reason::CONN_THROTTLED).await;
                            break;
                        }
                        write_data_header(stream_id, &mut buf.data);
                        let frame = if n < COPY_READS_BELOW {
                            let frame = Bytes::copy_from_slice(&buf.data);
                            drop(buf);
                            frame
                        } else {
                            Bytes::from_owner(buf)
                        };
                        let send_res = tokio::select! {
                            biased;
                            _ = &mut cancelled => break,
                            r = egress.send(WispMessage::Binary(frame)) => r,
                        };
                        if send_res.is_err() {
                            break;
                        }
                        if peer_closed && half_close {
                            eof = true;
                            break;
                        }
                        if peer_closed {
                            send_close(&egress, &ctx.cancel, stream_id, close_reason::VOLUNTARY).await;
                            break;
                        }
                    }
                    Err(e) => {
                        warn!(stream_id, error = %e, "wisp tcp upstream read error");
                        send_close(&egress, &ctx.cancel, stream_id, close_reason::NETWORK_ERROR).await;
                        break;
                    }
                },
                _ = &mut cancelled => break,
                _ = &mut idle_timer, if idle.is_some() => {
                    if activity.idle_for(idle) {
                        send_close(&egress, &ctx.cancel, stream_id, close_reason::TRANSFER_TIMEOUT).await;
                        break;
                    }
                    idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_check);
                }
            }
        }
        if eof
            && events
                .send(TcpEvent::ReadEof {
                    stream_id,
                    generation,
                })
                .await
                .is_ok()
        {
            loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break,
                    _ = idle_wait(idle) => {
                        if activity.idle_for(idle) {
                            send_close(&egress, &ctx.cancel, stream_id, close_reason::TRANSFER_TIMEOUT).await;
                            break;
                        }
                    }
                }
            }
        }
        let _ = events
            .send(TcpEvent::ReaderDone {
                stream_id,
                generation,
            })
            .await;
    }))
}

pub(crate) enum WriteOutcome {
    Ok,
    Deferred { first: bool },
    SendContinue(u32),
    DropStream(u8),
}

fn write_queue_cap(ctx: &ServerContext) -> usize {
    let pending = usize::try_from(ctx.options.max_pending_packets_per_stream).unwrap_or(128);
    pending.clamp(1, 4096)
}

enum NbWrite {
    Done,
    Wrote(usize),
    Failed,
}

fn try_write_nonblock(write: &mut OwnedWriteHalf, buf: &[u8]) -> NbWrite {
    let mut written = 0;
    while written < buf.len() {
        match write.try_write(&buf[written..]) {
            Ok(0) => return NbWrite::Failed,
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return if written == 0 {
                    NbWrite::Wrote(0)
                } else {
                    NbWrite::Wrote(written)
                };
            }
            Err(_) => return NbWrite::Failed,
        }
    }
    NbWrite::Done
}

fn log_inspection_block(ctx: &ServerContext, stream_id: u32, reason: BlockReason) -> u8 {
    if let Some(rejections) = ctx.reject_log.admit() {
        warn!(
            stream_id,
            ?reason,
            rejections,
            "wisp tcp protocol inspection blocked stream"
        );
    }
    match reason {
        BlockReason::ProtocolNotAllowed
        | BlockReason::HostMismatch
        | BlockReason::H2cDisallowed
        | BlockReason::TlsWithoutAlpnDisallowed => close_reason::HOST_BLOCKED,
        BlockReason::BufferExhausted => close_reason::CLIENT_ERROR,
    }
}

fn apply_inspection(
    state: &mut InspectionState,
    payload: Bytes,
    inspection_max: usize,
    ctx: &ServerContext,
    stream_id: u32,
) -> Result<Option<Bytes>, u8> {
    if state.buf.is_empty() {
        let take = inspection_max.min(payload.len());
        return match state.inspector.feed(&payload[..take], &ctx.options) {
            InspectionDecision::Allow(_) => Ok(Some(payload)),
            InspectionDecision::NeedMore => {
                if take >= inspection_max {
                    return Err(close_reason::HOST_BLOCKED);
                }
                state.buf.extend_from_slice(&payload[..take]);
                Ok(None)
            }
            InspectionDecision::Block { reason } => {
                Err(log_inspection_block(ctx, stream_id, reason))
            }
        };
    }

    let ibuf = &mut state.buf;
    let remaining = inspection_max.saturating_sub(ibuf.len());
    let take = remaining.min(payload.len());
    ibuf.extend_from_slice(&payload[..take]);
    match state.inspector.feed(ibuf.as_ref(), &ctx.options) {
        InspectionDecision::Allow(_) => {
            let mut out = ibuf.split();
            if take < payload.len() {
                out.extend_from_slice(&payload[take..]);
            }
            Ok(Some(out.freeze()))
        }
        InspectionDecision::NeedMore => {
            if ibuf.len() >= inspection_max {
                return Err(close_reason::HOST_BLOCKED);
            }
            Ok(None)
        }
        InspectionDecision::Block { reason } => Err(log_inspection_block(ctx, stream_id, reason)),
    }
}

fn grant_outcome(flow: &StreamFlow) -> WriteOutcome {
    flow.take_grant()
        .map_or(WriteOutcome::Ok, WriteOutcome::SendContinue)
}

fn taken(flow: &StreamFlow, held: Option<HeldBytes>) {
    match held {
        Some(held) => drop(held),
        None => flow.note_written(),
    }
}

pub(crate) fn write_upstream(
    slot: &mut TcpStreamSlot,
    payload: Bytes,
    stream_id: u32,
    defer: bool,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    slot.activity.touch();
    if matches!(slot.state, TcpStreamState::Connecting { .. }) {
        let flow = slot.flow_for(ctx);
        if let Err(reason) = slot.queue_pending(payload, &flow, write_queue_cap(ctx)) {
            return WriteOutcome::DropStream(reason);
        }
        return WriteOutcome::Ok;
    }
    write_live(
        slot, payload, None, false, stream_id, defer, ctx, egress, events,
    )
}

pub(crate) fn write_live_replayed(
    slot: &mut TcpStreamSlot,
    payload: Bytes,
    held: HeldBytes,
    stream_id: u32,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    write_live(
        slot,
        payload,
        Some(held),
        true,
        stream_id,
        false,
        ctx,
        egress,
        events,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_live(
    slot: &mut TcpStreamSlot,
    payload: Bytes,
    held: Option<HeldBytes>,
    already_metered: bool,
    stream_id: u32,
    defer: bool,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    if !already_metered
        && ctx.tcp_byte_limiter.is_active()
        && !ctx.tcp_byte_limiter.is_allowed(payload.len() as u64)
    {
        warn!(
            stream_id,
            "wisp tcp client->upstream byte rate exceeded, closing stream"
        );
        return WriteOutcome::DropStream(close_reason::CONN_THROTTLED);
    }

    let generation = slot.generation;
    let flow = slot.flow_for(ctx);
    let activity = slot.activity.clone();
    let TcpStreamState::Live {
        write,
        queued,
        inspection,
        ..
    } = &mut slot.state
    else {
        return WriteOutcome::Ok;
    };

    let payload = if let Some(state) = inspection.as_mut() {
        let inspection_max =
            usize::try_from(ctx.options.protocol_inspection_max_bytes).unwrap_or(usize::MAX);
        match apply_inspection(state, payload, inspection_max, ctx, stream_id) {
            Ok(Some(payload)) => {
                *inspection = None;
                if let Some(gate) = slot.gate.as_mut() {
                    gate.mark_classified();
                }
                payload
            }
            Ok(None) => {
                taken(&flow, held);
                return grant_outcome(&flow);
            }
            Err(reason) => return WriteOutcome::DropStream(reason),
        }
    } else {
        payload
    };

    if defer && held.is_none() && write.is_some() {
        slot.batch_bytes += payload.len();
        let held = flow.hold(payload.len());
        slot.batch.push(QueuedWrite {
            data: payload,
            _held: held,
        });
        let max_packets = COALESCE_MAX_PACKETS.min(write_queue_cap(ctx));
        if slot.batch.len() >= max_packets || slot.batch_bytes >= COALESCE_MAX_BYTES {
            return flush_batch(slot, stream_id, ctx, egress, events);
        }
        return WriteOutcome::Deferred {
            first: slot.batch.len() == 1,
        };
    }

    if let Some(write_half) = write.as_mut() {
        match try_write_nonblock(write_half, &payload) {
            NbWrite::Done => {
                taken(&flow, held);
                return grant_outcome(&flow);
            }
            NbWrite::Wrote(n) => {
                let rest = payload.slice(n..);
                let held = held.unwrap_or_else(|| flow.hold(rest.len()));
                let write_half = write.take().expect("write half present");
                *queued = Some(spawn_writer(
                    stream_id,
                    generation,
                    write_half,
                    QueuedWrite {
                        data: rest,
                        _held: held,
                    },
                    flow,
                    activity,
                    ctx.clone(),
                    egress.clone(),
                    events.clone(),
                    write_queue_cap(ctx),
                ));
                return WriteOutcome::Ok;
            }
            NbWrite::Failed => {
                return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
            }
        }
    }

    let Some(writer) = queued.as_ref() else {
        return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
    };
    let Some(tx) = writer.tx.as_ref() else {
        return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
    };
    let held = match held {
        Some(held) => held,
        None => {
            if flow.held_packets() >= write_queue_cap(ctx) {
                return WriteOutcome::DropStream(close_reason::CONN_THROTTLED);
            }
            flow.hold(payload.len())
        }
    };
    match tx.try_send(QueuedWrite {
        data: payload,
        _held: held,
    }) {
        Ok(()) => WriteOutcome::Ok,
        Err(mpsc::error::TrySendError::Full(_)) => {
            WriteOutcome::DropStream(close_reason::CONN_THROTTLED)
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            WriteOutcome::DropStream(close_reason::NETWORK_ERROR)
        }
    }
}

fn try_write_slice_batch(
    write_half: &mut OwnedWriteHalf,
    pending: &[QueuedWrite],
    offset: usize,
) -> std::io::Result<usize> {
    if pending.len() == 1 {
        return write_half.try_write(&pending[0].data[offset..]);
    }
    let count = pending.len().min(COALESCE_MAX_PACKETS);
    if count <= COALESCE_SMALL_BATCH {
        let mut slices = [IoSlice::new(&[]); COALESCE_SMALL_BATCH];
        for (index, item) in pending[..count].iter().enumerate() {
            slices[index] = if index == 0 {
                IoSlice::new(&item.data[offset..])
            } else {
                IoSlice::new(&item.data)
            };
        }
        return write_half.try_write_vectored(&slices[..count]);
    }
    let slices: Vec<IoSlice<'_>> = pending[..count]
        .iter()
        .enumerate()
        .map(|(index, item)| {
            if index == 0 {
                IoSlice::new(&item.data[offset..])
            } else {
                IoSlice::new(&item.data)
            }
        })
        .collect();
    write_half.try_write_vectored(&slices)
}

pub(crate) fn flush_batch(
    slot: &mut TcpStreamSlot,
    stream_id: u32,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    if slot.batch.is_empty() {
        return WriteOutcome::Ok;
    }
    let mut batch = std::mem::take(&mut slot.batch);
    slot.batch_bytes = 0;
    let generation = slot.generation;
    let flow = slot.flow_for(ctx);
    let activity = slot.activity.clone();
    let TcpStreamState::Live { write, queued, .. } = &mut slot.state else {
        return WriteOutcome::Ok;
    };
    let Some(write_half) = write.as_mut() else {
        return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
    };

    let mut done = 0;
    let mut offset = 0;
    loop {
        while done < batch.len() && offset == batch[done].data.len() {
            done += 1;
            offset = 0;
        }
        if done == batch.len() {
            break;
        }
        match try_write_slice_batch(write_half, &batch[done..], offset) {
            Ok(0) => return WriteOutcome::DropStream(close_reason::NETWORK_ERROR),
            Ok(mut written) => {
                while written > 0 {
                    let left = batch[done].data.len() - offset;
                    if written < left {
                        offset += written;
                        break;
                    }
                    written -= left;
                    done += 1;
                    offset = 0;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => return WriteOutcome::DropStream(close_reason::NETWORK_ERROR),
        }
    }
    let mut rest = batch.drain(done..);
    let Some(mut first) = rest.next() else {
        drop(rest);
        batch.clear();
        slot.batch = batch;
        return grant_outcome(&flow);
    };
    first.data = first.data.slice(offset..);

    let write_half = write.take().expect("write half present");
    let writer = spawn_writer(
        stream_id,
        generation,
        write_half,
        first,
        flow,
        activity,
        ctx.clone(),
        egress.clone(),
        events.clone(),
        write_queue_cap(ctx),
    );
    for queued_write in rest {
        let sent = writer
            .tx
            .as_ref()
            .is_some_and(|tx| tx.try_send(queued_write).is_ok());
        if !sent {
            writer.task.abort();
            return WriteOutcome::DropStream(close_reason::CONN_THROTTLED);
        }
    }
    *queued = Some(writer);
    WriteOutcome::Ok
}

pub(crate) async fn activate_writer(
    slot: &mut TcpStreamSlot,
    write: OwnedWriteHalf,
    reader: ReaderHandle,
    stream_id: u32,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    let pending = match &mut slot.state {
        TcpStreamState::Connecting { pending, .. } => std::mem::take(pending),
        TcpStreamState::Live { .. } => {
            drop(write);
            reader.abort();
            return WriteOutcome::Ok;
        }
    };
    slot.state = TcpStreamState::Live {
        write: Some(write),
        queued: None,
        inspection: slot.inspected(ctx).then(|| InspectionState {
            buf: BytesMut::new(),
            inspector: Inspector::new(slot.host.as_deref()),
        }),
        reader,
    };
    for queued in pending {
        let QueuedWrite { data, _held: held } = queued;
        match write_live(
            slot,
            data,
            Some(held),
            false,
            stream_id,
            false,
            ctx,
            egress,
            events,
        ) {
            WriteOutcome::DropStream(reason) => return WriteOutcome::DropStream(reason),
            WriteOutcome::SendContinue(credit) => {
                if egress
                    .send(WispMessage::Binary(encode_continue(stream_id, credit)))
                    .await
                    .is_err()
                {
                    return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
                }
            }
            WriteOutcome::Ok | WriteOutcome::Deferred { .. } => {}
        }
    }
    if slot.client_fin {
        return shutdown_upstream_write(slot).await;
    }
    WriteOutcome::Ok
}

pub(crate) async fn finish_writer_idle(
    slot: &mut TcpStreamSlot,
    write_half: OwnedWriteHalf,
    mut rx: mpsc::Receiver<QueuedWrite>,
    stream_id: u32,
    ctx: &ServerContext,
    egress: &EgressSender,
    events: &mpsc::Sender<TcpEvent>,
) -> WriteOutcome {
    {
        let TcpStreamState::Live { write, queued, .. } = &mut slot.state else {
            return WriteOutcome::Ok;
        };
        *queued = None;
        *write = Some(write_half);
    }
    while let Ok(item) = rx.try_recv() {
        let QueuedWrite { data, _held: held } = item;
        match write_live_replayed(slot, data, held, stream_id, ctx, egress, events) {
            WriteOutcome::DropStream(reason) => return WriteOutcome::DropStream(reason),
            WriteOutcome::SendContinue(credit) => {
                if egress
                    .send(WispMessage::Binary(encode_continue(stream_id, credit)))
                    .await
                    .is_err()
                {
                    return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
                }
            }
            WriteOutcome::Ok | WriteOutcome::Deferred { .. } => {}
        }
    }
    drop(rx);
    if slot.client_fin && !slot.write_shut {
        return shutdown_upstream_write(slot).await;
    }
    WriteOutcome::Ok
}

pub(crate) async fn shutdown_upstream_write(slot: &mut TcpStreamSlot) -> WriteOutcome {
    let TcpStreamState::Live {
        write,
        queued,
        inspection,
        ..
    } = &mut slot.state
    else {
        return WriteOutcome::Ok;
    };
    if inspection
        .as_ref()
        .is_some_and(|state| !state.buf.is_empty())
    {
        return WriteOutcome::DropStream(close_reason::HOST_BLOCKED);
    }
    if let Some(mut write_half) = write.take() {
        if write_half.shutdown().await.is_err() {
            return WriteOutcome::DropStream(close_reason::NETWORK_ERROR);
        }
        slot.write_shut = true;
        return WriteOutcome::Ok;
    }
    match queued.as_mut() {
        Some(writer) => {
            writer.tx = None;
            WriteOutcome::Ok
        }
        None => WriteOutcome::DropStream(close_reason::NETWORK_ERROR),
    }
}

enum WriterFinish {
    Shut,
    Cancelled,
    Idle(OwnedWriteHalf, mpsc::Receiver<QueuedWrite>),
}

#[allow(clippy::too_many_arguments)]
fn spawn_writer(
    stream_id: u32,
    generation: u64,
    mut write: OwnedWriteHalf,
    first: QueuedWrite,
    flow: Arc<StreamFlow>,
    activity: Arc<Activity>,
    ctx: ServerContext,
    egress: EgressSender,
    events: mpsc::Sender<TcpEvent>,
    queue_capacity: usize,
) -> QueuedWriter {
    let (tx, mut rx) = mpsc::channel::<QueuedWrite>(queue_capacity.max(1));
    let task = tokio::spawn(async move {
        let run = async {
            let mut batch = VecDeque::with_capacity(WRITE_BATCH_CAPACITY);
            batch.push_back(first);
            loop {
                while batch.len() < WRITE_BATCH_CAPACITY {
                    match rx.try_recv() {
                        Ok(queued) => batch.push_back(queued),
                        Err(_) => break,
                    }
                }
                write_batch_cancel(&mut write, &mut batch, &activity, &ctx.cancel)
                    .await
                    .map_err(|()| close_reason::NETWORK_ERROR)?;
                if let Some(credit) = flow.take_grant() {
                    let sent = tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => return Ok(WriterFinish::Cancelled),
                        r = egress.send(WispMessage::Binary(encode_continue(stream_id, credit))) => r,
                    };
                    if sent.is_err() {
                        return Ok(WriterFinish::Cancelled);
                    }
                }
                match rx.try_recv() {
                    Ok(queued) => batch.push_back(queued),
                    Err(mpsc::error::TryRecvError::Empty) => {
                        return Ok(WriterFinish::Idle(write, rx));
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
            write
                .shutdown()
                .await
                .map_err(|_| close_reason::NETWORK_ERROR)?;
            Ok(WriterFinish::Shut)
        };

        match run.await {
            Ok(WriterFinish::Shut) => {
                let _ = events
                    .send(TcpEvent::WriteShut {
                        stream_id,
                        generation,
                    })
                    .await;
            }
            Ok(WriterFinish::Cancelled) => {
                let _ = events
                    .send(TcpEvent::WriterDone {
                        stream_id,
                        generation,
                    })
                    .await;
            }
            Ok(WriterFinish::Idle(write, rx)) => {
                let _ = events
                    .send(TcpEvent::WriterIdle {
                        stream_id,
                        generation,
                        write,
                        rx,
                    })
                    .await;
            }
            Err(reason) => {
                send_close(&egress, &ctx.cancel, stream_id, reason).await;
                let _ = events
                    .send(TcpEvent::WriterDone {
                        stream_id,
                        generation,
                    })
                    .await;
            }
        }
    });
    QueuedWriter { tx: Some(tx), task }
}

/// Tears down every task a slot owns. Dropping the slot aborts the reader;
/// the dial and writer are aborted here.
pub(crate) fn drop_slot(mut slot: TcpStreamSlot) {
    if let Some(dial) = slot.dial.take() {
        dial.abort();
    }
    if let TcpStreamState::Live { queued, reader, .. } = &slot.state {
        if let Some(writer) = queued {
            writer.task.abort();
        }
        reader.abort();
    }
}

fn advance_write_batch(batch: &mut VecDeque<QueuedWrite>, mut written: usize) {
    while written > 0 {
        let Some(front) = batch.front_mut() else {
            return;
        };
        if written < front.data.len() {
            front.data = front.data.slice(written..);
            return;
        }
        written -= front.data.len();
        batch.pop_front();
    }
}

async fn write_batch_slices(
    write: &mut OwnedWriteHalf,
    batch: &VecDeque<QueuedWrite>,
    count: usize,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<usize, ()> {
    if count <= COALESCE_SMALL_BATCH {
        let mut slices = [IoSlice::new(&[]); COALESCE_SMALL_BATCH];
        for (index, queued) in batch.iter().take(count).enumerate() {
            slices[index] = IoSlice::new(&queued.data);
        }
        let slices = &slices[..count];
        return match write.try_write_vectored(slices) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(()),
                r = write.write_vectored(slices) => r.map_err(|_| ()),
            },
            Err(_) => Err(()),
        };
    }

    let slices: Vec<IoSlice<'_>> = batch
        .iter()
        .take(count)
        .map(|queued| IoSlice::new(&queued.data))
        .collect();
    match write.try_write_vectored(&slices) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(()),
            r = write.write_vectored(&slices) => r.map_err(|_| ()),
        },
        Err(_) => Err(()),
    }
}

async fn write_batch_cancel(
    write: &mut OwnedWriteHalf,
    batch: &mut VecDeque<QueuedWrite>,
    activity: &Activity,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), ()> {
    while !batch.is_empty() {
        let count = batch.len().min(WRITE_BATCH_CAPACITY);
        let written = write_batch_slices(write, batch, count, cancel).await?;
        if written == 0 {
            return Err(());
        }
        activity.touch();
        advance_write_batch(batch, written);
    }
    Ok(())
}

pub(crate) async fn send_close(
    egress: &EgressSender,
    cancel: &tokio_util::sync::CancellationToken,
    stream_id: u32,
    reason: u8,
) {
    let _ = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(()),
        r = egress.send(WispMessage::Binary(encode_close(stream_id, reason))) => r.map_err(|_| ()),
    };
}

async fn idle_wait(idle: Option<Duration>) {
    match idle {
        Some(d) => tokio::time::sleep(d / 2).await,
        None => std::future::pending::<()>().await,
    }
}
