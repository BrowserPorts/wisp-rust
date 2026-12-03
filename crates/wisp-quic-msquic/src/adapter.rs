//! Concrete msquic↔async adapter feeding `h3::quic::Connection<Bytes>`.
//!
//! ## Strategy
//!
//! msquic delivers callbacks on internal worker threads. We turn that into an
//! async surface by:
//!
//! 1. Per-stream registry: a [`DashMap`] keyed by `HQUIC` (the msquic stream
//!    handle, treated as opaque). Each entry owns the channel halves that
//!    fan `QUIC_STREAM_EVENT_RECEIVE` payloads into an async reader and
//!    forwards async writes to `MsQuic->StreamSend`.
//! 2. Per-connection mpsc pair: one channel for inbound bidi streams, one
//!    for inbound uni streams. h3 polls them separately
//!    (`poll_accept_bidi` vs `poll_accept_recv`), so we keep them split at
//!    the source.
//! 3. A bounded datagram channel: connection callbacks for
//!    `DATAGRAM_RECEIVED` use non-blocking admission and the
//!    `RecvDatagramHandler` impl pops.
//!
//! ## h3 integration
//!
//! [`MsQuicConnection`] implements `h3::quic::Connection<Bytes>` plus
//! `h3-datagram`'s `DatagramConnectionExt<Bytes>` so it can drive
//! `h3-webtransport::server::WebTransportSession`.

#![allow(clippy::module_name_repetitions)]

use bytes::{Buf, Bytes, BytesMut};
use dashmap::DashMap;
use futures::task::AtomicWaker;
use h3::error::Code;
use h3::quic::{
    self, BidiStream as H3BidiStream, ConnectionErrorIncoming, OpenStreams as H3OpenStreams,
    RecvStream as H3RecvStream, SendStream as H3SendStream,
    SendStreamUnframed as H3SendStreamUnframed, StreamErrorIncoming, StreamId, WriteBuf,
};
use h3_datagram::quic_traits::{
    DatagramConnectionExt, RecvDatagram, SendDatagram, SendDatagramErrorIncoming,
};
use msquic::{
    Configuration, Connection, ConnectionEvent, ConnectionShutdownFlags, Registration, SendFlags,
    Status, StatusCode, Stream, StreamEvent, StreamOpenFlags, StreamShutdownFlags,
};
use parking_lot::{Mutex, RwLock};
use std::{
    ffi::c_void,
    future::Future,
    net::SocketAddr,
    ops::Deref,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
        Arc, OnceLock, Weak,
    },
    task::{Context, Poll},
};
use thiserror::Error;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

const DATAGRAM_RECEIVE_QUEUE_CAPACITY: usize = 256;
const NEW_STREAM_QUEUE_CAPACITY: usize = 32;
const DATAGRAM_IN_FLIGHT_CAPACITY: usize = 1024;
const STREAM_RECEIVE_QUEUE_CAPACITY: usize = 4;
const STREAM_SEND_IN_FLIGHT_CAPACITY: usize = 64;

/// Per-stream priority hint. msquic accepts 0..=0xFFFF; 0x7FFF is the
/// product default.
pub const DEFAULT_PRIORITY: u16 = 0x7FFF;

/// Datagram priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramClass {
    Bulk = 0,
    Normal = 1,
    Interactive = 2,
}

impl DatagramClass {
    pub fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Bulk,
            2 => Self::Interactive,
            _ => Self::Normal,
        }
    }

    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("msquic: {0}")]
    MsQuic(#[source] msquic::Status),
    #[error("stream closed")]
    Closed,
    #[error("datagram send rejected (peer disabled, payload too large, or queue full)")]
    DatagramRejected,
    #[error("connection going away")]
    ConnectionShutdown,
    #[error("stream id lookup failed")]
    StreamIdUnavailable,
    #[error("send_data called before the previous frame was accepted by poll_ready")]
    NotReady,
}

pub(crate) struct StreamChans {
    pub recv_tx: mpsc::Sender<RecvItem>,
    pub fin_state: Arc<FinState>,
    pub sends: Arc<InFlightSends>,
    pub send_aborted: Arc<SendAbortState>,
}

#[derive(Clone, Copy, Debug)]
enum SendAbortOutcome {
    Pending,
    Aborted(u64),
    Closed,
}

pub(crate) struct SendAbortState {
    outcome: Mutex<SendAbortOutcome>,
    notify: Notify,
}

impl SendAbortState {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(SendAbortOutcome::Pending),
            notify: Notify::new(),
        }
    }

    fn set_aborted(&self, error_code: u64) {
        let mut guard = self.outcome.lock();
        if matches!(*guard, SendAbortOutcome::Pending) {
            *guard = SendAbortOutcome::Aborted(error_code);
            drop(guard);
            self.notify.notify_waiters();
        }
    }

    fn mark_closed(&self) {
        let mut guard = self.outcome.lock();
        if matches!(*guard, SendAbortOutcome::Pending) {
            *guard = SendAbortOutcome::Closed;
            drop(guard);
            self.notify.notify_waiters();
        }
    }

    fn aborted_code(&self) -> Option<u64> {
        match *self.outcome.lock() {
            SendAbortOutcome::Aborted(code) => Some(code),
            _ => None,
        }
    }

    async fn wait(&self) -> Option<u64> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match *self.outcome.lock() {
                SendAbortOutcome::Aborted(code) => return Some(code),
                SendAbortOutcome::Closed => return None,
                SendAbortOutcome::Pending => {}
            }
            notified.await;
        }
    }
}

/// Watches peer `STOP_SENDING` (`PeerReceiveAborted`) events on streams of an
/// [`MsQuicConnection`].
#[derive(Clone)]
pub struct StreamAbortWatcher {
    state: Arc<ConnectionState>,
}

impl StreamAbortWatcher {
    /// Resolves with `Some(error_code)` when the peer sends `STOP_SENDING` on
    /// `stream_id`, or `None` if the stream or connection closes without one.
    pub async fn wait_peer_receive_aborted(&self, stream_id: u64) -> Option<u64> {
        let send_aborted = self
            .state
            .streams
            .get(&stream_id)
            .map(|entry| entry.value().send_aborted.clone())?;
        send_aborted.wait().await
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum NewStreamKind {
    Bidi,
    Uni,
}

pub(crate) struct NewStreamEvent {
    pub stream: Arc<StreamHandle>,
    pub stream_id: u64,
    pub recv_rx: mpsc::Receiver<RecvItem>,
    pub sends: Arc<InFlightSends>,
    pub fin_state: Arc<FinState>,
    pub send_aborted: Arc<SendAbortState>,
    pub closed: Arc<RwLock<Option<ConnectionErrorIncoming>>>,
}

pub(crate) struct RecvItem {
    result: Result<Bytes, StreamErrorIncoming>,
    complete_len: Option<u64>,
}

pub(crate) struct SendItem {
    pub bytes: Bytes,
    pub fin: bool,
}

pub(crate) struct FinState {
    complete: AtomicBool,
    waker: AtomicWaker,
}

impl FinState {
    fn new() -> Self {
        Self {
            complete: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        }
    }

    fn mark_complete(&self) {
        self.complete.store(true, Ordering::Release);
        self.waker.wake();
    }
}

/// Everything msquic reads after `StreamSend` or `DatagramSend` has returned.
///
/// Both calls keep the pointer to the `QUIC_BUFFER` array instead of copying
/// it (`SendRequest->Buffers = Buffers` in msquic's api.c), and a worker
/// thread reads the array, and the bytes it describes, later on: until
/// SEND_COMPLETE for a stream, until the final state change for a datagram. A
/// descriptor on the caller's stack dangles the moment the call returns, so
/// msquic copied from whatever the stack held next. A garbage length overruns
/// its send buffer, which corrupted the heap and crashed unrelated code in the
/// process (rustls, `bytes`) as SIGSEGV or SIGBUS.
///
/// The descriptor and the payload therefore share one heap allocation, handed
/// to msquic as the client context and released when msquic returns it.
struct PinnedSend {
    descriptor: [msquic::BufferRef; 1],
    /// Owns the memory `descriptor` points at.
    payload: Bytes,
}

impl PinnedSend {
    /// Pin `payload` and return the address to pass as the client context.
    fn pin(payload: Bytes) -> *mut Self {
        let descriptor = [msquic::BufferRef::from(payload.as_ref())];
        Box::into_raw(Box::new(Self {
            descriptor,
            payload,
        }))
    }

    /// The buffers to pass to msquic: none for an empty payload, which is how a
    /// FIN-only send is expressed. Borrowed from `self`, so the slice cannot
    /// outlive the reference the caller made from the pinned pointer.
    fn buffers(&self) -> &[msquic::BufferRef] {
        &self.descriptor[..usize::from(!self.payload.is_empty())]
    }
}

/// Sends msquic has not completed yet, by address. They normally leave through
/// [`InFlightSends::complete`]. A handle closed before msquic reports
/// completion never gets that event, so [`ReleaseInFlight`] frees what is left
/// once the handle's callback context is dropped, which happens after the
/// close call has returned and msquic no longer touches the buffers.
#[derive(Default)]
pub(crate) struct InFlightSends {
    addrs: Mutex<Vec<usize>>,
    count: AtomicUsize,
    ready_waker: AtomicWaker,
}

impl InFlightSends {
    fn track(&self, pinned: *mut PinnedSend) {
        self.addrs.lock().push(pinned as usize);
        self.count.fetch_add(1, Ordering::Release);
    }

    /// Track `pinned` unless `cap` sends are already in flight.
    fn try_track(&self, pinned: *mut PinnedSend, cap: usize) -> bool {
        let mut sends = self.addrs.lock();
        if sends.len() >= cap {
            return false;
        }
        sends.push(pinned as usize);
        self.count.store(sends.len(), Ordering::Release);
        true
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    fn register_waker(&self, waker: &std::task::Waker) {
        self.ready_waker.register(waker);
    }

    fn wake(&self) {
        self.ready_waker.wake();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Release a send msquic completed. Does nothing for an address that is
    /// not tracked, so the box can never be freed twice.
    #[allow(unsafe_code)]
    fn complete(&self, client_context: *const c_void) {
        let target = client_context as usize;
        let removed = {
            let mut sends = self.addrs.lock();
            if let Some(pos) = sends.iter().position(|&addr| addr == target) {
                sends.swap_remove(pos);
                self.count.store(sends.len(), Ordering::Release);
                true
            } else {
                false
            }
        };
        if removed {
            // SAFETY: the address came from `PinnedSend::pin` and was still
            // tracked, so this is its only release.
            unsafe { drop(Box::from_raw(client_context as *mut PinnedSend)) };
            self.ready_waker.wake();
        }
    }

    #[allow(unsafe_code)]
    fn release_all(&self) {
        let drained = {
            let mut sends = self.addrs.lock();
            self.count.store(0, Ordering::Release);
            std::mem::take(&mut *sends)
        };
        for address in drained {
            // SAFETY: as in `complete`; draining removes the only record.
            unsafe { drop(Box::from_raw(address as *mut PinnedSend)) };
        }
        self.ready_waker.wake();
    }
}

/// Moved into a handle's callback closure so the leftovers are released when
/// the closure, and with it the handle's context, is dropped.
struct ReleaseInFlight(Arc<InFlightSends>);

impl Drop for ReleaseInFlight {
    fn drop(&mut self) {
        self.0.release_all();
    }
}

#[allow(unsafe_code)]
fn submit_stream_send(
    stream: &Stream,
    sends: &InFlightSends,
    item: &SendItem,
) -> Result<(), Status> {
    let mut flags = SendFlags::NONE;
    if item.fin {
        flags |= SendFlags::FIN;
    }
    let pinned = PinnedSend::pin(item.bytes.clone());
    // Tracked before the call: SEND_COMPLETE can fire on a worker thread
    // before `send` returns.
    sends.track(pinned);
    // SAFETY: `pinned` stays allocated until `complete` or `release_all`, which
    // only run after msquic reports the send finished or the handle is closed,
    // and nothing else touches it until then.
    let pinned_ref = unsafe { &*pinned };
    // SAFETY: the buffers live in that same allocation, see above.
    let result = unsafe { stream.send(pinned_ref.buffers(), flags, pinned.cast()) };
    if result.is_err() {
        // msquic does not report completion for a send it refused.
        sends.complete(pinned.cast());
    }
    result
}

pub(crate) struct ConnectionState {
    streams: DashMap<u64, Arc<StreamChans>>,
    new_bidi_tx: mpsc::Sender<NewStreamEvent>,
    new_uni_tx: mpsc::Sender<NewStreamEvent>,
    datagram_tx: mpsc::Sender<Bytes>,
    closed: Arc<RwLock<Option<ConnectionErrorIncoming>>>,
    datagram_cancel: CancellationToken,
    datagram_sends: Arc<InFlightSends>,
    connected: AtomicBool,
    connected_notify: Notify,
    shutdown_complete: CancellationToken,
    started: AtomicBool,
    runtime: tokio::runtime::Handle,
}

impl ConnectionState {
    fn close(&self, err: ConnectionErrorIncoming) {
        {
            let mut guard = self.closed.write();
            if guard.is_none() {
                *guard = Some(err.clone());
            }
        }
        for entry in self.streams.iter() {
            let chans = entry.value();
            let _ = chans.recv_tx.try_send(RecvItem {
                result: Err(StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error: err.clone(),
                }),
                complete_len: None,
            });
            chans.sends.wake();
            chans.fin_state.mark_complete();
            chans.send_aborted.mark_closed();
        }
        self.datagram_cancel.cancel();
        self.connected_notify.notify_one();
    }

    fn closed_err(&self) -> Option<ConnectionErrorIncoming> {
        self.closed.read().clone()
    }
}

/// Owning handle held by the server task for the lifetime of a session.
///
/// Wraps a freshly-accepted msquic connection and its callback fan-out.
/// Implements `h3::quic::Connection<Bytes>` and
/// `h3-datagram`'s `DatagramConnectionExt<Bytes>` so it can drive
/// `h3-webtransport::server::WebTransportSession`.
pub struct MsQuicConnection {
    connection: Arc<Connection>,
    state: Arc<ConnectionState>,
    new_bidi_rx: mpsc::Receiver<NewStreamEvent>,
    new_uni_rx: mpsc::Receiver<NewStreamEvent>,
    bidi_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    uni_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    datagram_rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
    /// Last advertised max datagram length from msquic.
    pub max_datagram_size: Arc<AtomicU16>,
    /// Set once msquic emits `DatagramStateChanged { send_enabled: true }`.
    pub datagram_send_enabled: Arc<AtomicBool>,
}

impl MsQuicConnection {
    pub fn install(connection: Connection, runtime: tokio::runtime::Handle) -> Self {
        let (new_bidi_tx, new_bidi_rx) = mpsc::channel(NEW_STREAM_QUEUE_CAPACITY);
        let (new_uni_tx, new_uni_rx) = mpsc::channel(NEW_STREAM_QUEUE_CAPACITY);
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RECEIVE_QUEUE_CAPACITY);
        let max_datagram_size = Arc::new(AtomicU16::new(0));
        let datagram_send_enabled = Arc::new(AtomicBool::new(false));
        let state = Arc::new(ConnectionState {
            streams: DashMap::new(),
            new_bidi_tx,
            new_uni_tx,
            datagram_tx,
            closed: Arc::new(RwLock::new(None)),
            datagram_cancel: CancellationToken::new(),
            datagram_sends: Arc::default(),
            connected: AtomicBool::new(false),
            connected_notify: Notify::new(),
            shutdown_complete: CancellationToken::new(),
            started: AtomicBool::new(true),
            runtime,
        });
        let connection = Arc::new(connection);
        let cb_state = state.clone();
        let cb_max = max_datagram_size.clone();
        let cb_enabled = datagram_send_enabled.clone();
        let release_datagrams = ReleaseInFlight(state.datagram_sends.clone());
        connection.set_callback_handler(move |_conn_ref, event| {
            let _ = &release_datagrams;
            let hook = std::panic::AssertUnwindSafe(|| {
                on_connection_event(&cb_state, &cb_max, &cb_enabled, event);
            });
            if std::panic::catch_unwind(hook).is_err() {
                tracing::error!("panic in msquic connection callback (swallowed)");
            }
            Ok(())
        });
        Self {
            connection,
            bidi_closed: Box::pin(state.datagram_cancel.clone().cancelled_owned()),
            uni_closed: Box::pin(state.datagram_cancel.clone().cancelled_owned()),
            state,
            new_bidi_rx,
            new_uni_rx,
            datagram_rx: Mutex::new(Some(datagram_rx)),
            max_datagram_size,
            datagram_send_enabled,
        }
    }

    /// Open an outbound connection to an already policy-checked address while
    /// retaining `server_name` for TLS SNI and certificate validation.
    #[allow(unsafe_code)]
    pub async fn connect(
        registration: &Registration,
        configuration: &Configuration,
        server_name: &str,
        remote_addr: SocketAddr,
    ) -> Result<Self, AdapterError> {
        let connection =
            Connection::open(registration, |_, _| Ok(())).map_err(AdapterError::MsQuic)?;
        let remote = msquic::Addr::from(remote_addr);
        // SAFETY: `remote` has the FFI-compatible `Addr` layout and remains
        unsafe {
            msquic::Api::set_param(
                connection.as_raw(),
                msquic::ffi::QUIC_PARAM_CONN_REMOTE_ADDRESS,
                std::mem::size_of::<msquic::Addr>() as u32,
                std::ptr::from_ref(&remote).cast(),
            )
        }
        .map_err(AdapterError::MsQuic)?;

        let connected = Self::install(connection, tokio::runtime::Handle::current());
        if let Err(status) =
            connected
                .connection
                .start(configuration, server_name, remote_addr.port())
        {
            connected.state.started.store(false, Ordering::Release);
            return Err(AdapterError::MsQuic(status));
        }
        wait_for_connected(&connected.state).await?;
        Ok(connected)
    }

    /// Initiate a graceful connection shutdown with the supplied error code.
    pub fn close_with_code(&self, error_code: u64) {
        self.connection
            .shutdown(ConnectionShutdownFlags::NONE, error_code);
    }

    /// Wait for the handshake to finish. A server connection is handed over
    /// from the listener before its handshake completes, and only a connected
    /// peer has proven its address and finished TLS.
    pub async fn connected(&self) -> Result<(), AdapterError> {
        wait_for_connected(&self.state).await
    }

    /// Returns a cloneable watcher for peer `STOP_SENDING` events on streams of
    /// this connection.
    pub fn stream_abort_watcher(&self) -> StreamAbortWatcher {
        StreamAbortWatcher {
            state: self.state.clone(),
        }
    }
}

impl Drop for MsQuicConnection {
    /// Dropping the owning handle ends the session, and the peer has to hear
    /// about it. Closing an msquic handle shuts the connection down silently,
    /// and closing it right after `ConnectionShutdown` forces that silent path
    /// before the queued CONNECTION_CLOSE is sent. Either way the peer only
    /// finds out at its idle timeout. So shut down gracefully (a no-op if the
    /// connection is already shutting down) and keep the handle open on the
    /// runtime until msquic reports SHUTDOWN_COMPLETE.
    fn drop(&mut self) {
        self.connection
            .shutdown(ConnectionShutdownFlags::NONE, Code::H3_NO_ERROR.value());
        if !self.state.started.load(Ordering::Acquire) {
            return;
        }
        let connection = self.connection.clone();
        let shutdown_complete = self.state.shutdown_complete.clone();
        // If the runtime is gone the task is dropped and the handle closes now.
        self.state.runtime.spawn(async move {
            shutdown_complete.cancelled().await;
            // ConnectionClose waits for msquic's worker, so keep it off the
            // async workers.
            close_off_runtime(connection);
        });
    }
}

async fn wait_for_connected(state: &ConnectionState) -> Result<(), AdapterError> {
    loop {
        if state.connected.load(Ordering::Acquire) {
            return Ok(());
        }
        if state.closed_err().is_some() {
            return Err(AdapterError::ConnectionShutdown);
        }
        state.connected_notify.notified().await;
    }
}

#[allow(unsafe_code)]
fn send_datagram_inner(
    connection: &Arc<Connection>,
    sends: &InFlightSends,
    enabled: &AtomicBool,
    max_size: &AtomicU16,
    payload: Bytes,
    class: DatagramClass,
) -> Result<(), AdapterError> {
    if !enabled.load(Ordering::Acquire) {
        return Err(AdapterError::DatagramRejected);
    }
    let max = max_size.load(Ordering::Acquire);
    if max != 0 && payload.len() > max as usize {
        return Err(AdapterError::DatagramRejected);
    }
    // A datagram msquic cannot send right away (congestion or pacing) is
    // cancelled instead of queued: late datagrams are worthless, and a peer
    // that withholds acknowledgements must not grow the send queue.
    let mut flags = SendFlags::CANCEL_ON_BLOCKED;
    if matches!(class, DatagramClass::Interactive) {
        flags |= SendFlags::DGRAM_PRIORITY;
    }
    let pinned = PinnedSend::pin(payload);
    if !sends.try_track(pinned, DATAGRAM_IN_FLIGHT_CAPACITY) {
        // SAFETY: never tracked or handed to msquic, so this is the only owner.
        unsafe { drop(Box::from_raw(pinned)) };
        return Err(AdapterError::DatagramRejected);
    }
    // SAFETY: `pinned` stays allocated until the final state change or the
    // connection handle is closed; see `PinnedSend`.
    let pinned_ref = unsafe { &*pinned };
    // SAFETY: the buffers live in that same allocation, see above.
    let res =
        unsafe { connection.datagram_send(pinned_ref.buffers(), flags, pinned as *const c_void) };
    if let Err(e) = res {
        sends.complete(pinned as *const c_void);
        return Err(AdapterError::MsQuic(e));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn on_connection_event(
    state: &Arc<ConnectionState>,
    max_size: &AtomicU16,
    enabled: &AtomicBool,
    event: ConnectionEvent<'_>,
) {
    match event {
        ConnectionEvent::Connected { .. } => {
            state.connected.store(true, Ordering::Release);
            state.connected_notify.notify_one();
        }
        ConnectionEvent::PeerStreamStarted { stream, flags } => {
            // SAFETY: msquic transferred ownership in the callback per the
            // PEER_STREAM_STARTED contract; from_raw matches the doc.
            let owned = unsafe { Stream::from_raw(stream.as_raw()) };
            let owned = Arc::new(StreamHandle::new(owned));
            let kind = if flags.contains(StreamOpenFlags::UNIDIRECTIONAL) {
                NewStreamKind::Uni
            } else {
                NewStreamKind::Bidi
            };
            let Ok(stream_id) = owned.get_stream_id() else {
                tracing::warn!("dropping peer stream with unresolvable id");
                return;
            };
            let parts = new_stream_parts();
            owned.set_callback_handler(stream_callback(state.clone(), parts.binding.clone()));
            let evt = start_stream(state, owned, parts, stream_id);
            let tx = match kind {
                NewStreamKind::Bidi => &state.new_bidi_tx,
                NewStreamKind::Uni => &state.new_uni_tx,
            };
            if let Err(error) = tx.try_send(evt) {
                let rejected = error.into_inner();
                let _ = rejected.stream.shutdown(
                    StreamShutdownFlags::ABORT,
                    Code::H3_REQUEST_REJECTED.value(),
                );
                state.streams.remove(&stream_id);
            }
        }
        ConnectionEvent::DatagramReceived { buffer, .. } => {
            let _ = state
                .datagram_tx
                .try_send(Bytes::copy_from_slice(buffer.as_bytes()));
        }
        ConnectionEvent::DatagramStateChanged {
            send_enabled,
            max_send_length,
        } => {
            enabled.store(send_enabled, Ordering::Release);
            max_size.store(max_send_length, Ordering::Release);
        }
        ConnectionEvent::DatagramSendStateChanged {
            client_context,
            state: send_state,
        } => {
            use msquic::DatagramSendState::{
                Acknowledged, AcknowledgedSpurious, Canceled, LostDiscarded,
            };
            let is_final = matches!(
                send_state,
                Acknowledged | AcknowledgedSpurious | LostDiscarded | Canceled
            );
            if is_final && !client_context.is_null() {
                state.datagram_sends.complete(client_context);
            }
        }
        ConnectionEvent::ShutdownInitiatedByPeer { error_code } => {
            state.close(ConnectionErrorIncoming::ApplicationClose { error_code });
        }
        ConnectionEvent::ShutdownInitiatedByTransport { status, .. } => {
            let code = status.try_as_status_code().ok();
            let timeout = matches!(
                code,
                Some(msquic::StatusCode::QUIC_STATUS_CONNECTION_TIMEOUT)
                    | Some(msquic::StatusCode::QUIC_STATUS_CONNECTION_IDLE)
            );
            let err = if timeout {
                ConnectionErrorIncoming::Timeout
            } else {
                ConnectionErrorIncoming::InternalError(format!("transport shutdown: {status}"))
            };
            state.close(err);
        }
        ConnectionEvent::ShutdownComplete { .. } => {
            if state.closed.read().is_none() {
                state.close(ConnectionErrorIncoming::ApplicationClose { error_code: 0 });
            }
            state.streams.clear();
            state.shutdown_complete.cancel();
        }
        _ => {}
    }
}

/// Per-stream callback state. `chans` is kept as a `Weak` so holding the
/// callback closure open until handle drop never keeps `recv_tx` alive after
/// `ShutdownComplete`.
struct StreamBinding {
    id: OnceLock<u64>,
    chans: Weak<StreamChans>,
    sends: Arc<InFlightSends>,
}

struct StreamParts {
    binding: Arc<StreamBinding>,
    chans: Arc<StreamChans>,
    recv_rx: mpsc::Receiver<RecvItem>,
}

fn new_stream_parts() -> StreamParts {
    let (recv_tx, recv_rx) = mpsc::channel(STREAM_RECEIVE_QUEUE_CAPACITY);
    let sends = Arc::new(InFlightSends::default());
    let chans = Arc::new(StreamChans {
        recv_tx,
        fin_state: Arc::new(FinState::new()),
        sends: sends.clone(),
        send_aborted: Arc::new(SendAbortState::new()),
    });
    let binding = Arc::new(StreamBinding {
        id: OnceLock::new(),
        chans: Arc::downgrade(&chans),
        sends,
    });
    StreamParts {
        binding,
        chans,
        recv_rx,
    }
}

/// The msquic callback for one stream.
fn stream_callback(
    state: Arc<ConnectionState>,
    binding: Arc<StreamBinding>,
) -> impl for<'a> FnMut(msquic::StreamRef, StreamEvent<'a>) -> Result<(), Status> + 'static {
    let release_sends = ReleaseInFlight(binding.sends.clone());
    move |stream, ev| {
        let _ = &release_sends;
        let hook = std::panic::AssertUnwindSafe(|| on_stream_event(&state, &binding, &stream, ev));
        match std::panic::catch_unwind(hook) {
            Ok(result) => result,
            Err(_) => {
                tracing::error!(stream_id = ?binding.id.get(), "panic in msquic stream callback");
                Err(Status::new(StatusCode::QUIC_STATUS_INTERNAL_ERROR))
            }
        }
    }
}

/// Register a started stream under its id.
fn start_stream(
    state: &Arc<ConnectionState>,
    stream: Arc<StreamHandle>,
    parts: StreamParts,
    stream_id: u64,
) -> NewStreamEvent {
    let StreamParts {
        binding,
        chans,
        recv_rx,
    } = parts;
    let fin_state = chans.fin_state.clone();
    let send_aborted = chans.send_aborted.clone();
    let sends = binding.sends.clone();
    let _ = binding.id.set(stream_id);
    state.streams.insert(stream_id, chans);

    NewStreamEvent {
        stream,
        stream_id,
        recv_rx,
        sends,
        fin_state,
        send_aborted,
        closed: state.closed.clone(),
    }
}

fn on_stream_event(
    state: &ConnectionState,
    binding: &StreamBinding,
    stream: &Stream,
    event: StreamEvent<'_>,
) -> Result<(), Status> {
    if let StreamEvent::SendComplete { client_context, .. } = event {
        if !client_context.is_null() {
            binding.sends.complete(client_context);
        }
        return Ok(());
    }
    let Some(chans) = binding.chans.upgrade() else {
        return Ok(());
    };
    match event {
        StreamEvent::Receive {
            buffers,
            total_buffer_length,
            ..
        } => {
            if chans.recv_tx.is_closed() {
                let _ = stream.shutdown(
                    StreamShutdownFlags::ABORT_RECEIVE,
                    Code::H3_NO_ERROR.value(),
                );
                return Ok(());
            }
            let data = if buffers.len() == 1 {
                Bytes::copy_from_slice(buffers[0].as_bytes())
            } else {
                let mut buf = BytesMut::with_capacity(*total_buffer_length as usize);
                for b in buffers {
                    buf.extend_from_slice(b.as_bytes());
                }
                buf.freeze()
            };
            let item = RecvItem {
                result: Ok(data),
                complete_len: Some(*total_buffer_length),
            };
            return match chans.recv_tx.try_send(item) {
                Ok(()) => Err(Status::new(StatusCode::QUIC_STATUS_PENDING)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let _ = stream.shutdown(
                        StreamShutdownFlags::ABORT_RECEIVE,
                        Code::H3_NO_ERROR.value(),
                    );
                    Ok(())
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::error!(stream_id = ?binding.id.get(), "msquic receive queue full, dropping bytes");
                    Ok(())
                }
            };
        }
        StreamEvent::PeerSendShutdown => {
            let _ = chans.recv_tx.try_send(RecvItem {
                result: Ok(Bytes::new()),
                complete_len: None,
            });
        }
        StreamEvent::PeerSendAborted { error_code } => {
            let _ = chans.recv_tx.try_send(RecvItem {
                result: Err(StreamErrorIncoming::StreamTerminated { error_code }),
                complete_len: None,
            });
        }
        StreamEvent::PeerReceiveAborted { error_code } => {
            chans.send_aborted.set_aborted(error_code);
            chans.sends.wake();
            chans.fin_state.mark_complete();
        }
        StreamEvent::SendShutdownComplete { .. } => {
            chans.fin_state.mark_complete();
        }
        StreamEvent::ShutdownComplete { .. } => {
            chans.send_aborted.mark_closed();
            if let Some(key) = binding.id.get() {
                state.streams.remove(key);
            }
        }
        _ => {}
    }
    Ok(())
}

/// QUIC_PARAM_STREAM_PRIORITY — exposed as a safe wrapper over the unsafe FFI.
#[allow(unsafe_code)]
fn set_stream_priority(stream: &Stream, priority: u16) -> Result<(), AdapterError> {
    // SAFETY: handle is owned by the Arc<Stream> for the duration of this
    // call; pointer + length describe a local stack value with stable address.
    unsafe {
        msquic::Api::set_param(
            stream.as_raw(),
            msquic::PARAM_STREAM_PRIORITY,
            std::mem::size_of::<u16>() as u32,
            &priority as *const u16 as *const c_void,
        )
    }
    .map_err(AdapterError::MsQuic)
}

/// Owns an msquic stream handle. `StreamClose` waits for the connection's
/// msquic worker, so the last owner to drop on a Tokio runtime hands the close
/// to the blocking pool instead of stalling an async worker on it.
pub(crate) struct StreamHandle(Option<Stream>);

impl StreamHandle {
    fn new(stream: Stream) -> Self {
        Self(Some(stream))
    }
}

impl Deref for StreamHandle {
    type Target = Stream;

    fn deref(&self) -> &Stream {
        // Only `Drop` takes the stream out.
        self.0
            .as_ref()
            .expect("stream handle is present until drop")
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            close_off_runtime(stream);
        }
    }
}

/// Drop an msquic handle, whose close call blocks until msquic's worker has
/// processed it, on the blocking pool when called from a Tokio runtime and in
/// place otherwise (msquic's own threads, plain threads, a runtime that is
/// shutting down).
fn close_off_runtime<T: Send + 'static>(handle: T) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn_blocking(move || drop(handle));
        }
        Err(_) => drop(handle),
    }
}

pub struct MsQuicSendStream {
    pending: Option<SendItem>,
    stream: Arc<StreamHandle>,
    sends: Arc<InFlightSends>,
    stream_id: StreamId,
    fin_sent: bool,
    fin_state: Arc<FinState>,
    send_aborted: Arc<SendAbortState>,
    closed: Arc<RwLock<Option<ConnectionErrorIncoming>>>,
    #[cfg(test)]
    mock_tx: Option<tokio::sync::Mutex<mpsc::Sender<SendItem>>>,
    #[cfg(test)]
    mock_cap: usize,
}

impl MsQuicSendStream {
    fn from_event(evt: NewStreamEvent, stream_id: StreamId) -> Self {
        Self {
            pending: None,
            stream: evt.stream,
            sends: evt.sends,
            stream_id,
            fin_sent: false,
            fin_state: evt.fin_state,
            send_aborted: evt.send_aborted,
            closed: evt.closed,
            #[cfg(test)]
            mock_tx: None,
            #[cfg(test)]
            mock_cap: STREAM_SEND_IN_FLIGHT_CAPACITY,
        }
    }
}

pub struct MsQuicRecvStream {
    recv_rx: mpsc::Receiver<RecvItem>,
    stream: Arc<StreamHandle>,
    stream_id: StreamId,
    /// Set once the peer's FIN or an error has been read. A receive half
    /// dropped before that sends STOP_SENDING, so the peer stops spending
    /// flow-control credit on bytes nobody will read.
    finished: bool,
}

impl Drop for MsQuicRecvStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.stream.shutdown(
                StreamShutdownFlags::ABORT_RECEIVE,
                Code::H3_NO_ERROR.value(),
            );
        }
    }
}

pub struct MsQuicBidiStream {
    pub send: MsQuicSendStream,
    pub recv: MsQuicRecvStream,
}

impl MsQuicSendStream {
    pub fn set_priority(&self, priority: u16) -> Result<(), AdapterError> {
        set_stream_priority(&self.stream, priority)
    }
}

impl MsQuicRecvStream {
    pub fn set_priority(&self, priority: u16) -> Result<(), AdapterError> {
        set_stream_priority(&self.stream, priority)
    }
}

impl MsQuicSendStream {
    /// Hold one frame until `poll_ready` submits it.
    fn buffer_frame(&mut self, bytes: Bytes) -> Result<(), StreamErrorIncoming> {
        if self.pending.is_some() {
            return Err(stream_unknown(AdapterError::NotReady));
        }
        self.pending = Some(SendItem { bytes, fin: false });
        Ok(())
    }

    fn poll_slot(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(error_code) = self.send_aborted.aborted_code() {
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code }));
        }
        if self.closed.read().is_some() {
            return Poll::Ready(Err(stream_unknown(AdapterError::Closed)));
        }
        #[cfg(test)]
        if let Some(mock_tx) = &self.mock_tx {
            let cap = self.mock_cap;
            if let Ok(guard) = mock_tx.try_lock() {
                if guard.capacity() == 0 {
                    // Use live mock_tx capacity signaling via a tiny check? No:
                    // wait on `sends` only if capacity == 0 doesn't carry a waker,
                    // whereas PollSender was what woke in tests; see `submit_or_mock`.
                    let _ = cap;
                    return Poll::Pending;
                }
            }
            return Poll::Ready(Ok(()));
        }
        if self.sends.count() < STREAM_SEND_IN_FLIGHT_CAPACITY {
            return Poll::Ready(Ok(()));
        }
        self.sends.register_waker(cx.waker());
        std::sync::atomic::fence(Ordering::SeqCst);
        if let Some(error_code) = self.send_aborted.aborted_code() {
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code }));
        }
        if self.closed.read().is_some() {
            return Poll::Ready(Err(stream_unknown(AdapterError::Closed)));
        }
        if self.sends.count() < STREAM_SEND_IN_FLIGHT_CAPACITY {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn dispatch_item(&mut self, item: SendItem) -> Result<(), StreamErrorIncoming> {
        #[cfg(test)]
        if let Some(mock_tx) = &self.mock_tx {
            return mock_tx
                .try_lock()
                .map_err(|_| stream_unknown(AdapterError::Closed))?
                .try_send(item)
                .map_err(|_| stream_unknown(AdapterError::Closed));
        }
        submit_stream_send(&self.stream, &self.sends, &item)
            .map_err(|e| stream_unknown(AdapterError::MsQuic(e)))
    }

    /// Submit the frame buffered by `send_data`, waiting for in-flight room.
    fn poll_flush_pending(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>> {
        if self.pending.is_none() {
            return Poll::Ready(Ok(()));
        }
        match self.poll_slot(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let Some(item) = self.pending.take() else {
            return Poll::Ready(Ok(()));
        };
        Poll::Ready(self.dispatch_item(item))
    }
}

fn take_buf_bytes<B: Buf>(buf: &mut B) -> Bytes {
    let total = buf.remaining();
    if buf.chunk().len() == total {
        buf.copy_to_bytes(total)
    } else {
        let mut acc = BytesMut::with_capacity(total);
        while buf.has_remaining() {
            let chunk = buf.chunk();
            acc.extend_from_slice(chunk);
            let n = chunk.len();
            buf.advance(n);
        }
        acc.freeze()
    }
}

impl H3SendStream<Bytes> for MsQuicSendStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if self.pending.is_some() {
            self.poll_flush_pending(cx)
        } else {
            self.poll_slot(cx)
        }
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        let mut wb = data.into();
        if !wb.has_remaining() {
            return Ok(());
        }
        let bytes = take_buf_bytes(&mut wb);
        self.buffer_frame(bytes)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if !self.fin_sent {
            match self.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            match self.poll_slot(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            self.dispatch_item(SendItem {
                bytes: Bytes::new(),
                fin: true,
            })?;
            self.fin_sent = true;
        }
        if let Some(error_code) = self.send_aborted.aborted_code() {
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code }));
        }
        if self.fin_state.complete.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        self.fin_state.waker.register(cx.waker());
        if let Some(error_code) = self.send_aborted.aborted_code() {
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code }));
        }
        if self.fin_state.complete.load(Ordering::Acquire) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn reset(&mut self, reset_code: u64) {
        self.pending = None;
        let _ = self
            .stream
            .shutdown(StreamShutdownFlags::ABORT_SEND, reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.stream_id
    }
}

impl H3RecvStream for MsQuicRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        match self.recv_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finished = true;
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Some(item)) => {
                if let Some(len) = item.complete_len {
                    self.stream.receive_complete(len);
                }
                match item.result {
                    Ok(b) if b.is_empty() => {
                        self.finished = true;
                        Poll::Ready(Ok(None))
                    }
                    Ok(b) => Poll::Ready(Ok(Some(b))),
                    Err(error) => {
                        self.finished = true;
                        Poll::Ready(Err(error))
                    }
                }
            }
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.finished = true;
        let _ = self
            .stream
            .shutdown(StreamShutdownFlags::ABORT_RECEIVE, error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.stream_id
    }
}

impl H3SendStream<Bytes> for MsQuicBidiStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }
    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }
    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code)
    }
    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl H3RecvStream for MsQuicBidiStream {
    type Buf = Bytes;
    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }
    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code)
    }
    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl H3BidiStream<Bytes> for MsQuicBidiStream {
    type SendStream = MsQuicSendStream;
    type RecvStream = MsQuicRecvStream;
    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

/// Unframed write path for WebTransport raw stream data, so WT-stream bytes
/// are not wrapped in an HTTP/3 DATA frame.
impl H3SendStreamUnframed<Bytes> for MsQuicSendStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if !buf.has_remaining() {
            return Poll::Ready(Ok(0));
        }
        match self.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match self.poll_slot(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let chunk = buf.chunk();
        let n = chunk.len();
        let bytes = buf.copy_to_bytes(n);
        self.dispatch_item(SendItem { bytes, fin: false })?;
        Poll::Ready(Ok(n))
    }
}

impl H3SendStreamUnframed<Bytes> for MsQuicBidiStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

/// Cloneable opener that h3 hands out via `Connection::opener()`.
#[derive(Clone)]
pub struct MsQuicOpener {
    connection: Arc<Connection>,
    state: Arc<ConnectionState>,
}

impl MsQuicOpener {
    fn open_stream(&mut self, uni: bool) -> Result<NewStreamEvent, StreamErrorIncoming> {
        if let Some(err) = self.state.closed_err() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: err,
            });
        }
        let flags = if uni {
            StreamOpenFlags::UNIDIRECTIONAL
        } else {
            StreamOpenFlags::NONE
        };
        let parts = new_stream_parts();
        let stream = Stream::open(
            &self.connection,
            flags,
            stream_callback(self.state.clone(), parts.binding.clone()),
        )
        .map_err(|e| stream_unknown(AdapterError::MsQuic(e)))?;
        stream
            .start(msquic::StreamStartFlags::IMMEDIATE)
            .map_err(|e| stream_unknown(AdapterError::MsQuic(e)))?;
        let stream = Arc::new(StreamHandle::new(stream));
        let Ok(stream_id) = stream.get_stream_id() else {
            return Err(stream_unknown(AdapterError::StreamIdUnavailable));
        };
        Ok(start_stream(&self.state, stream, parts, stream_id))
    }
}

fn stream_unknown(err: AdapterError) -> StreamErrorIncoming {
    StreamErrorIncoming::Unknown(Box::new(err))
}

fn evt_to_send_stream(evt: NewStreamEvent) -> Result<MsQuicSendStream, AdapterError> {
    let stream_id =
        StreamId::try_from(evt.stream_id).map_err(|_| AdapterError::StreamIdUnavailable)?;
    Ok(MsQuicSendStream::from_event(evt, stream_id))
}

fn evt_to_recv_stream(evt: NewStreamEvent) -> Result<MsQuicRecvStream, AdapterError> {
    let stream_id =
        StreamId::try_from(evt.stream_id).map_err(|_| AdapterError::StreamIdUnavailable)?;
    Ok(MsQuicRecvStream {
        recv_rx: evt.recv_rx,
        stream: evt.stream,
        stream_id,
        finished: false,
    })
}

fn evt_to_bidi(evt: NewStreamEvent) -> Result<MsQuicBidiStream, AdapterError> {
    let stream_id =
        StreamId::try_from(evt.stream_id).map_err(|_| AdapterError::StreamIdUnavailable)?;
    let send = MsQuicSendStream::from_event(
        NewStreamEvent {
            stream: evt.stream.clone(),
            stream_id: evt.stream_id,
            recv_rx: mpsc::channel(1).1,
            sends: evt.sends,
            fin_state: evt.fin_state,
            send_aborted: evt.send_aborted,
            closed: evt.closed,
        },
        stream_id,
    );
    let recv = MsQuicRecvStream {
        recv_rx: evt.recv_rx,
        stream: evt.stream,
        stream_id,
        finished: false,
    };
    Ok(MsQuicBidiStream { send, recv })
}

impl H3OpenStreams<Bytes> for MsQuicOpener {
    type BidiStream = MsQuicBidiStream;
    type SendStream = MsQuicSendStream;

    fn poll_open_bidi(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        match self.open_stream(false) {
            Ok(evt) => Poll::Ready(evt_to_bidi(evt).map_err(stream_unknown)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_open_send(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        match self.open_stream(true) {
            Ok(evt) => Poll::Ready(evt_to_send_stream(evt).map_err(stream_unknown)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn close(&mut self, code: Code, _reason: &[u8]) {
        self.connection
            .shutdown(ConnectionShutdownFlags::NONE, code.value());
    }
}

impl H3OpenStreams<Bytes> for MsQuicConnection {
    type BidiStream = MsQuicBidiStream;
    type SendStream = MsQuicSendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let mut opener = MsQuicOpener {
            connection: self.connection.clone(),
            state: self.state.clone(),
        };
        opener.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let mut opener = MsQuicOpener {
            connection: self.connection.clone(),
            state: self.state.clone(),
        };
        opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, _reason: &[u8]) {
        self.connection
            .shutdown(ConnectionShutdownFlags::NONE, code.value());
    }
}

impl MsQuicConnection {
    fn closed_error(&self) -> ConnectionErrorIncoming {
        self.state
            .closed_err()
            .unwrap_or(ConnectionErrorIncoming::ApplicationClose { error_code: 0 })
    }
}

impl quic::Connection<Bytes> for MsQuicConnection {
    type RecvStream = MsQuicRecvStream;
    type OpenStreams = MsQuicOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        match self.new_uni_rx.poll_recv(cx) {
            Poll::Pending if self.uni_closed.as_mut().poll(cx).is_ready() => {
                Poll::Ready(Err(self.closed_error()))
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(evt)) => Poll::Ready(
                evt_to_recv_stream(evt)
                    .map_err(|error| ConnectionErrorIncoming::InternalError(error.to_string())),
            ),
            Poll::Ready(None) => Poll::Ready(Err(self.closed_error())),
        }
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        match self.new_bidi_rx.poll_recv(cx) {
            Poll::Pending if self.bidi_closed.as_mut().poll(cx).is_ready() => {
                Poll::Ready(Err(self.closed_error()))
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(evt)) => Poll::Ready(
                evt_to_bidi(evt)
                    .map_err(|error| ConnectionErrorIncoming::InternalError(error.to_string())),
            ),
            Poll::Ready(None) => Poll::Ready(Err(self.closed_error())),
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        MsQuicOpener {
            connection: self.connection.clone(),
            state: self.state.clone(),
        }
    }
}

#[derive(Clone)]
pub struct MsQuicDatagramSender {
    connection: Arc<Connection>,
    sends: Arc<InFlightSends>,
    enabled: Arc<AtomicBool>,
    max_size: Arc<AtomicU16>,
}

pub struct MsQuicDatagramReceiver {
    rx: mpsc::Receiver<Bytes>,
    closed: Arc<RwLock<Option<ConnectionErrorIncoming>>>,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
}

fn encoded_datagram_class(payload: &[u8]) -> DatagramClass {
    let Some(first) = payload.first() else {
        return DatagramClass::Normal;
    };
    let quarter_stream_id_len = 1usize << (first >> 6);
    payload
        .get(quarter_stream_id_len)
        .copied()
        .map(DatagramClass::from_byte)
        .unwrap_or(DatagramClass::Normal)
}

impl SendDatagram<Bytes> for MsQuicDatagramSender {
    fn send_datagram<T: Into<h3_datagram::datagram::EncodedDatagram<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), SendDatagramErrorIncoming> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(SendDatagramErrorIncoming::NotAvailable);
        }
        let mut encoded = data.into();
        let total = encoded.remaining();
        let payload = if encoded.chunk().len() == total {
            encoded.copy_to_bytes(total)
        } else {
            let mut acc = BytesMut::with_capacity(total);
            while encoded.has_remaining() {
                let chunk = encoded.chunk();
                acc.extend_from_slice(chunk);
                let n = chunk.len();
                encoded.advance(n);
            }
            acc.freeze()
        };
        let max = self.max_size.load(Ordering::Acquire);
        if max != 0 && payload.len() > max as usize {
            return Err(SendDatagramErrorIncoming::TooLarge);
        }
        let class = encoded_datagram_class(&payload);
        send_datagram_inner(
            &self.connection,
            &self.sends,
            &self.enabled,
            &self.max_size,
            payload,
            class,
        )
        .map_err(|e| match e {
            AdapterError::DatagramRejected => SendDatagramErrorIncoming::NotAvailable,
            AdapterError::ConnectionShutdown => SendDatagramErrorIncoming::ConnectionError(
                ConnectionErrorIncoming::ApplicationClose { error_code: 0 },
            ),
            AdapterError::Closed | AdapterError::StreamIdUnavailable | AdapterError::NotReady => {
                SendDatagramErrorIncoming::NotAvailable
            }
            AdapterError::MsQuic(s) => SendDatagramErrorIncoming::ConnectionError(
                ConnectionErrorIncoming::InternalError(format!("msquic datagram_send: {s}")),
            ),
        })
    }
}

impl RecvDatagram for MsQuicDatagramReceiver {
    type Buffer = Bytes;
    fn poll_incoming_datagram(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Buffer, ConnectionErrorIncoming>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            let err = self
                .closed
                .read()
                .clone()
                .unwrap_or(ConnectionErrorIncoming::ApplicationClose { error_code: 0 });
            return Poll::Ready(Err(err));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(b)) => Poll::Ready(Ok(b)),
            Poll::Ready(None) => {
                let err =
                    self.closed.read().clone().unwrap_or_else(|| {
                        ConnectionErrorIncoming::ApplicationClose { error_code: 0 }
                    });
                Poll::Ready(Err(err))
            }
        }
    }
}

impl DatagramConnectionExt<Bytes> for MsQuicConnection {
    type SendDatagramHandler = MsQuicDatagramSender;
    type RecvDatagramHandler = MsQuicDatagramReceiver;

    fn send_datagram_handler(&self) -> Self::SendDatagramHandler {
        MsQuicDatagramSender {
            connection: self.connection.clone(),
            sends: self.state.datagram_sends.clone(),
            enabled: self.datagram_send_enabled.clone(),
            max_size: self.max_datagram_size.clone(),
        }
    }

    fn recv_datagram_handler(&self) -> Self::RecvDatagramHandler {
        let rx = self.datagram_rx.lock().take().unwrap_or_else(|| {
            let (_tx, rx) = mpsc::channel(1);
            rx
        });
        MsQuicDatagramReceiver {
            rx,
            closed: self.state.closed.clone(),
            cancelled: Box::pin(self.state.datagram_cancel.clone().cancelled_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection_state() -> Arc<ConnectionState> {
        let (new_bidi_tx, _new_bidi_rx) = mpsc::channel(1);
        let (new_uni_tx, _new_uni_rx) = mpsc::channel(1);
        let (datagram_tx, _datagram_rx) = mpsc::channel(1);
        Arc::new(ConnectionState {
            streams: DashMap::new(),
            new_bidi_tx,
            new_uni_tx,
            datagram_tx,
            closed: Arc::new(RwLock::new(None)),
            datagram_cancel: CancellationToken::new(),
            datagram_sends: Arc::default(),
            connected: AtomicBool::new(false),
            connected_notify: Notify::new(),
            shutdown_complete: CancellationToken::new(),
            started: AtomicBool::new(true),
            runtime: tokio::runtime::Handle::current(),
        })
    }

    #[test]
    fn datagram_class_round_trips() {
        assert_eq!(DatagramClass::from_byte(0), DatagramClass::Bulk);
        assert_eq!(DatagramClass::from_byte(1), DatagramClass::Normal);
        assert_eq!(DatagramClass::from_byte(2), DatagramClass::Interactive);
        assert_eq!(DatagramClass::from_byte(99), DatagramClass::Normal);
        assert_eq!(DatagramClass::Interactive.to_byte(), 2);
    }

    #[test]
    fn encoded_datagram_class_skips_quarter_stream_id() {
        assert_eq!(
            encoded_datagram_class(&[0x00, 0x02, 0xaa]),
            DatagramClass::Interactive
        );
        assert_eq!(
            encoded_datagram_class(&[0x40, 0x01, 0x00, 0xaa]),
            DatagramClass::Bulk
        );
        assert_eq!(encoded_datagram_class(&[]), DatagramClass::Normal);
        assert_eq!(encoded_datagram_class(&[0xc0]), DatagramClass::Normal);
    }

    #[tokio::test]
    async fn datagram_receiver_delivers_callback_payload() {
        let (tx, rx) = mpsc::channel(1);
        let closed = Arc::new(RwLock::new(None));
        let cancel = CancellationToken::new();
        let mut receiver = MsQuicDatagramReceiver {
            rx,
            closed,
            cancelled: Box::pin(cancel.cancelled_owned()),
        };
        tx.send(Bytes::from_static(b"datagram")).await.unwrap();
        let payload = std::future::poll_fn(|cx| receiver.poll_incoming_datagram(cx))
            .await
            .unwrap();
        assert_eq!(payload.as_ref(), b"datagram");
    }

    #[tokio::test]
    async fn datagram_receiver_wakes_on_connection_shutdown() {
        let (_tx, rx) = mpsc::channel(1);
        let closed = Arc::new(RwLock::new(Some(
            ConnectionErrorIncoming::ApplicationClose { error_code: 77 },
        )));
        let cancel = CancellationToken::new();
        let mut receiver = MsQuicDatagramReceiver {
            rx,
            closed,
            cancelled: Box::pin(cancel.clone().cancelled_owned()),
        };
        cancel.cancel();
        let err = std::future::poll_fn(|cx| receiver.poll_incoming_datagram(cx))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectionErrorIncoming::ApplicationClose { error_code: 77 }
        ));
    }

    #[tokio::test]
    async fn outbound_connect_waiter_observes_connected_event() {
        let state = connection_state();
        let waiter = tokio::spawn({
            let state = state.clone();
            async move { wait_for_connected(&state).await }
        });
        state.connected.store(true, Ordering::Release);
        state.connected_notify.notify_one();
        waiter.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn outbound_connect_waiter_observes_shutdown() {
        let state = connection_state();
        let waiter = tokio::spawn({
            let state = state.clone();
            async move { wait_for_connected(&state).await }
        });
        state.close(ConnectionErrorIncoming::ApplicationClose { error_code: 9 });
        let err = waiter.await.unwrap().unwrap_err();
        assert!(matches!(err, AdapterError::ConnectionShutdown));
    }

    #[allow(unsafe_code)]
    fn send_stream(capacity: usize) -> (MsQuicSendStream, mpsc::Receiver<SendItem>) {
        let (send_tx, send_rx) = mpsc::channel(capacity);
        // A null handle is never passed to msquic here and closing it is a no-op.
        // SAFETY: `Stream::from_raw` only wraps the pointer.
        let stream = unsafe { Stream::from_raw(std::ptr::null_mut()) };
        let send = MsQuicSendStream {
            pending: None,
            stream: Arc::new(StreamHandle::new(stream)),
            sends: Arc::default(),
            stream_id: StreamId::try_from(0).unwrap(),
            fin_sent: false,
            fin_state: Arc::new(FinState::new()),
            send_aborted: Arc::new(SendAbortState::new()),
            closed: Arc::new(RwLock::new(None)),
            mock_tx: Some(tokio::sync::Mutex::new(send_tx)),
            mock_cap: capacity,
        };
        (send, send_rx)
    }

    fn poll<T>(poll: impl FnOnce(&mut Context<'_>) -> Poll<T>) -> Poll<T> {
        poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
    }

    #[test]
    fn send_data_then_poll_ready_queues_the_frame() {
        // The order h3 uses: write the frame, then wait for it to be accepted.
        let (mut send, mut worker) = send_stream(2);
        send.buffer_frame(Bytes::from_static(b"one")).unwrap();
        assert!(
            worker.try_recv().is_err(),
            "nothing is queued before poll_ready"
        );
        assert!(matches!(
            poll(|cx| send.poll_ready(cx)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(worker.try_recv().unwrap().bytes.as_ref(), b"one");
        // Ready again with nothing buffered.
        assert!(matches!(
            poll(|cx| send.poll_ready(cx)),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn poll_ready_applies_backpressure_when_the_worker_queue_is_full() {
        let (mut send, mut worker) = send_stream(1);
        send.buffer_frame(Bytes::from_static(b"one")).unwrap();
        assert!(matches!(
            poll(|cx| send.poll_ready(cx)),
            Poll::Ready(Ok(()))
        ));

        send.buffer_frame(Bytes::from_static(b"two")).unwrap();
        assert!(poll(|cx| send.poll_ready(cx)).is_pending(), "queue is full");
        // The second frame is still held, so a third write is refused.
        assert!(send.buffer_frame(Bytes::from_static(b"three")).is_err());

        assert_eq!(worker.try_recv().unwrap().bytes.as_ref(), b"one");
        assert!(matches!(
            poll(|cx| send.poll_ready(cx)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(worker.try_recv().unwrap().bytes.as_ref(), b"two");
    }

    #[test]
    fn finish_flushes_the_buffered_frame_before_the_fin() {
        let (mut send, mut worker) = send_stream(4);
        send.buffer_frame(Bytes::from_static(b"last")).unwrap();
        // The FIN cannot complete here (no msquic), but it must queue after the frame.
        assert!(poll(|cx| send.poll_finish(cx)).is_pending());
        let frame = worker.try_recv().unwrap();
        assert_eq!((frame.bytes.as_ref(), frame.fin), (&b"last"[..], false));
        let fin = worker.try_recv().unwrap();
        assert_eq!((fin.bytes.len(), fin.fin), (0, true));
    }

    /// Payload that counts how many times it has been freed.
    struct Counted(&'static [u8], Arc<std::sync::atomic::AtomicUsize>);

    impl AsRef<[u8]> for Counted {
        fn as_ref(&self) -> &[u8] {
            self.0
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn pinned_send_describes_its_own_payload() {
        let pinned = PinnedSend::pin(Bytes::from_static(b"payload"));
        // SAFETY: just pinned, released below.
        let buffers = unsafe { &*pinned }.buffers();
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0].as_bytes(), b"payload");
        // The descriptor array lives inside the allocation msquic is given, not
        // in the caller's frame, so it outlives the call that submits it.
        let array = buffers.as_ptr() as usize;
        assert!(
            array >= pinned as usize && array < pinned as usize + std::mem::size_of::<PinnedSend>()
        );
        // SAFETY: matches `pin`.
        unsafe { drop(Box::from_raw(pinned)) };
    }

    #[test]
    #[allow(unsafe_code)]
    fn pinned_send_without_payload_passes_no_buffers() {
        let pinned = PinnedSend::pin(Bytes::new());
        // SAFETY: just pinned, released below.
        assert!(unsafe { &*pinned }.buffers().is_empty());
        // SAFETY: matches `pin`.
        unsafe { drop(Box::from_raw(pinned)) };
    }

    #[test]
    fn in_flight_sends_release_each_send_exactly_once() {
        let freed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pin = |data| PinnedSend::pin(Bytes::from_owner(Counted(data, freed.clone())));
        let sends = InFlightSends::default();
        let (a, b, c) = (pin(b"a"), pin(b"b"), pin(b"c"));
        for pinned in [a, b, c] {
            sends.track(pinned);
        }

        sends.complete(a.cast());
        assert_eq!(freed.load(Ordering::SeqCst), 1);
        // A repeat completion, or an address that was never tracked, frees nothing.
        sends.complete(a.cast());
        sends.complete(std::ptr::NonNull::<u8>::dangling().as_ptr().cast());
        assert_eq!(freed.load(Ordering::SeqCst), 1);

        // What msquic never completed is freed when the handle's context drops.
        drop(ReleaseInFlight(Arc::new(sends)));
        assert_eq!(freed.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn datagram_in_flight_sends_are_capped() {
        let sends = InFlightSends::default();
        let pinned: Vec<_> = (0..3)
            .map(|_| PinnedSend::pin(Bytes::from_static(b"d")))
            .collect();
        assert!(sends.try_track(pinned[0], 2));
        assert!(sends.try_track(pinned[1], 2));
        assert!(
            !sends.try_track(pinned[2], 2),
            "the cap refuses a third send"
        );
        assert_eq!(sends.len(), 2);
        // A completion frees room again.
        sends.complete(pinned[0].cast());
        assert!(sends.try_track(pinned[2], 2));
        sends.release_all();
        assert_eq!(sends.len(), 0);
    }

    #[tokio::test]
    async fn accept_calls_end_once_the_connection_closes() {
        // The accept queues' senders live in the shared state for as long as
        // the connection does, so only the close signal can end a pending
        // accept.
        let state = connection_state();
        let mut bidi_closed = Box::pin(state.datagram_cancel.clone().cancelled_owned());
        assert!(poll(|cx| bidi_closed.as_mut().poll(cx)).is_pending());
        state.close(ConnectionErrorIncoming::ApplicationClose { error_code: 3 });
        assert!(poll(|cx| bidi_closed.as_mut().poll(cx)).is_ready());
    }

    #[test]
    fn stream_id_unavailable_maps_to_unknown_error() {
        let err = stream_unknown(AdapterError::StreamIdUnavailable);
        match err {
            StreamErrorIncoming::Unknown(inner) => {
                assert_eq!(inner.to_string(), "stream id lookup failed");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }
}
