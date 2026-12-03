//! Bidirectional WT bidi-stream pumps for TCP and upstream WebTransport proxying.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h3::quic::{
    BidiStream as H3BidiStream, RecvStream as _, SendStream as _, SendStreamUnframed as _,
    StreamErrorIncoming,
};
use h3_webtransport::server::WebTransportSession;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::debug;
use wisp_dos::DatagramDecision;
use wisp_inspect::{InspectionDecision, Inspector};
use wisp_proxy::TcpConnector;
use wisp_quic_msquic::adapter::{MsQuicConnection, StreamAbortWatcher};
use wisp_wire::{
    datagram_class, datagram_kind, try_parse_bidi_stream_header, wt_proxy_cap, BidiStreamKind,
};
use wisp_wisp_server::ProxyController;

use crate::control_io::{drain_buf, WtBidiRecv, WtBidiSend};
use crate::limits::{idle_expired, idle_limit, Activity, SessionLimits};
use crate::serve::DatagramEgress;
use crate::wt_proxy::{WtProxyError, WtProxyRegistry, WtProxySession};

pub(crate) const CLOSE_NETWORK_ERROR: u8 = 0x03;
pub(crate) const CLOSE_HOST_BLOCKED: u8 = 0x48;
const CLOSE_THROTTLED: u8 = 0x49;

const WT_COALESCE_MAX_CHUNKS: usize = 64;
const WT_COALESCE_MAX_BYTES: usize = 256 * 1024;
const IO_READ_CHUNK_BYTES: usize = 64 * 1024;
const IO_READ_MIN_SPARE: usize = 16 * 1024;
/// Upper bound for waiting on peer FIN acknowledgement when closing a bridged
/// WebTransport stream so an unresponsive peer cannot pin stream slots forever.
const WT_FINISH_TIMEOUT: Duration = Duration::from_secs(5);

const WT_H3_ERROR_FIRST: u64 = 0x52e4_a40f_a8db;
const WT_H3_ERROR_LAST: u64 = 0x52e5_ac98_3162;

/// Map a 32-bit WebTransport application error code into the HTTP/3 error code
/// space (`draft-ietf-webtrans-http3` §4.3).
pub(crate) const fn wt_error_to_h3(code: u32) -> u64 {
    let c = code as u64;
    WT_H3_ERROR_FIRST + c + c / 0x1e
}

/// Map an HTTP/3 error code back into the 32-bit WebTransport application error
/// code space, returning `None` for non-WebTransport or greased HTTP/3 codes.
pub(crate) const fn h3_error_to_wt(code: u64) -> Option<u32> {
    if code < WT_H3_ERROR_FIRST || code > WT_H3_ERROR_LAST {
        return None;
    }
    if (code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    let shifted = code - WT_H3_ERROR_FIRST;
    Some((shifted - shifted / 0x1f) as u32)
}

#[derive(Debug, Error)]
pub(crate) enum BridgeError {
    #[error("io: {0}")]
    Io(String),
    #[error("proxy: {0}")]
    Proxy(String),
    #[error("bad stream header: {0}")]
    BadHeader(String),
}

pub(crate) async fn write_all_chunks<W: AsyncWrite + Unpin>(
    writer: &mut W,
    chunks: &mut [Bytes],
) -> std::io::Result<()> {
    let mut first = 0;
    while first < chunks.len() {
        let pending = &chunks[first..];
        let written = if pending.len() == 1 {
            writer.write(&pending[0]).await?
        } else {
            let count = pending.len().min(WT_COALESCE_MAX_CHUNKS);
            let slices: [std::io::IoSlice<'_>; WT_COALESCE_MAX_CHUNKS] =
                std::array::from_fn(|index| match pending.get(index) {
                    Some(chunk) if index < count => std::io::IoSlice::new(chunk),
                    _ => std::io::IoSlice::new(&[]),
                });
            writer.write_vectored(&slices[..count]).await?
        };
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        let mut left = written;
        while left > 0 {
            let chunk = &mut chunks[first];
            if left < chunk.len() {
                chunk.advance(left);
                left = 0;
            } else {
                left -= chunk.len();
                first += 1;
            }
        }
    }
    Ok(())
}

fn refuse_stream(send: &mut WtBidiSend, recv: &mut WtBidiRecv, code: u8) {
    send.reset(u64::from(code));
    recv.stop_sending(u64::from(code));
}

fn refuse_wt_stream(send: &mut WtBidiSend, recv: &mut WtBidiRecv, wt_code: u32) {
    let h3_code = wt_error_to_h3(wt_code);
    send.reset(h3_code);
    recv.stop_sending(h3_code);
}

pub(crate) async fn send_wt_uni_reply(
    session: Arc<WebTransportSession<MsQuicConnection, Bytes>>,
    mut frame: Bytes,
) {
    let mut stream = match session.open_uni(session.session_id()).await {
        Ok(stream) => stream,
        Err(error) => {
            debug!(error = ?error, "wisp: WT proxy uni reply open failed");
            return;
        }
    };
    while frame.has_remaining() {
        match std::future::poll_fn(|cx| stream.poll_send(cx, &mut frame)).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
    let _ = tokio::time::timeout(
        WT_FINISH_TIMEOUT,
        std::future::poll_fn(|cx| stream.poll_finish(cx)),
    )
    .await;
}

pub(crate) fn public_proxy_error(error: &WtProxyError) -> String {
    match error {
        WtProxyError::InvalidUrl(_) => "invalid upstream URL",
        WtProxyError::Destination(_) => "upstream destination rejected",
        WtProxyError::CertHashesDisabled => "certificate hashes disabled",
        WtProxyError::UnsupportedCertHashes => "no supported certificate hashes",
        WtProxyError::SessionLimit => "upstream session limit reached",
        WtProxyError::Timeout => "upstream connection timed out",
        WtProxyError::Tls(_) | WtProxyError::NoTrustRoots | WtProxyError::Connect(_) => {
            "upstream connection failed"
        }
        WtProxyError::SessionIdsExhausted => "upstream session ids exhausted",
    }
    .to_owned()
}

pub(crate) fn clamp_close_reason(reason: &str) -> String {
    const MAX_REASON_BYTES: usize = 1024;
    if reason.len() <= MAX_REASON_BYTES {
        return reason.to_owned();
    }
    let mut end = MAX_REASON_BYTES;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_owned()
}

async fn pump_wt_recv_to_io<W: AsyncWrite + Unpin>(
    recv: &mut WtBidiRecv,
    io_write: &mut W,
    activity: &Activity,
    limits: &SessionLimits,
    label: &'static str,
) -> Result<(), BridgeError> {
    let mut batch: Vec<Bytes> = Vec::with_capacity(WT_COALESCE_MAX_CHUNKS);
    loop {
        let chunk = std::future::poll_fn(|cx| recv.poll_data(cx))
            .await
            .map_err(|e| BridgeError::Io(format!("{label} WT recv: {e:?}")))?;
        // Coalesce chunks already buffered inside msquic before doing an
        // upstream write syscall.
        let mut next = Ok(chunk);
        let mut batch_bytes = 0;
        let end = loop {
            match next {
                Ok(Some(mut b)) if b.has_remaining() => {
                    if !limits.tcp_bytes_allowed(b.remaining() as u64) {
                        break Some(Err(BridgeError::Io(
                            "client->upstream byte rate exceeded".into(),
                        )));
                    }
                    batch_bytes += b.remaining();
                    batch.push(b.copy_to_bytes(b.remaining()));
                }
                Ok(Some(_)) => {}
                Ok(None) => break Some(Ok(())),
                Err(e) => break Some(Err(BridgeError::Io(format!("{label} WT recv: {e:?}")))),
            }
            if batch.len() >= WT_COALESCE_MAX_CHUNKS || batch_bytes >= WT_COALESCE_MAX_BYTES {
                break None;
            }
            let polled = {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                recv.poll_data(&mut cx)
            };
            next = match polled {
                std::task::Poll::Ready(result) => result,
                std::task::Poll::Pending => break None,
            };
        };
        if !batch.is_empty() {
            activity.touch();
            write_all_chunks(io_write, &mut batch)
                .await
                .map_err(|e| BridgeError::Io(format!("{label} write: {e}")))?;
            batch.clear();
        }
        match end {
            None => {}
            Some(Ok(())) => {
                let _ = io_write.shutdown().await;
                return Ok(());
            }
            Some(Err(e)) => return Err(e),
        }
    }
}

async fn pump_io_to_wt_send<R: AsyncRead + Unpin>(
    io_read: &mut R,
    send: &mut WtBidiSend,
    activity: &Activity,
    limits: &SessionLimits,
    label: &'static str,
) -> Result<(), BridgeError> {
    let mut buf = BytesMut::with_capacity(IO_READ_CHUNK_BYTES);
    loop {
        if buf.capacity() < IO_READ_MIN_SPARE {
            buf.reserve(IO_READ_CHUNK_BYTES);
        }
        let n = io_read
            .read_buf(&mut buf)
            .await
            .map_err(|e| BridgeError::Io(format!("{label} read: {e}")))?;
        if n == 0 {
            std::future::poll_fn(|cx| send.poll_finish(cx))
                .await
                .map_err(|e| BridgeError::Io(format!("{label} WT finish: {e:?}")))?;
            return Ok(());
        }
        activity.touch();
        if !limits.tcp_bytes_allowed(n as u64) {
            return Err(BridgeError::Io(
                "upstream->client byte rate exceeded".into(),
            ));
        }
        let mut chunk = buf.split().freeze();
        while chunk.has_remaining() {
            let wrote = std::future::poll_fn(|cx| send.poll_send(cx, &mut chunk))
                .await
                .map_err(|e| BridgeError::Io(format!("{label} WT send: {e:?}")))?;
            if wrote == 0 {
                return Err(BridgeError::Io(format!("{label} WT send returned 0")));
            }
        }
    }
}

/// Pumps data in both directions between a downstream WebTransport bidi stream
/// and an async `Read`/`Write` upstream (either TCP or an upstream WT stream).
async fn pump_wt_duplex_to_io<R, W>(
    (mut send, mut recv): (WtBidiSend, WtBidiRecv),
    mut io_read: R,
    mut io_write: W,
    limits: SessionLimits,
    idle: Option<Duration>,
    cancel: Option<CancellationToken>,
    label: &'static str,
) -> Result<(), BridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let wt_to_io = pump_wt_recv_to_io(&mut recv, &mut io_write, &activity, &limits, label);
    let io_to_wt = pump_io_to_wt_send(&mut io_read, &mut send, &activity, &limits, label);

    let cancelled = async {
        match &cancel {
            Some(token) => token.cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = cancelled => Ok(()),
        _ = idle_expired(&activity, idle) => {
            Err(BridgeError::Io(format!("{label} bridge idle timeout")))
        }
        result = async {
            let (a, b) = tokio::join!(wt_to_io, io_to_wt);
            a?;
            b
        } => result,
    }
}

/// Reads the bidi header (priority + kind + tail) off the first bytes, then
/// bridges either a TCP destination or a negotiated upstream WT session.
pub(crate) async fn bridge_one_stream(
    bidi: h3_webtransport::stream::BidiStream<
        <MsQuicConnection as h3::quic::OpenStreams<Bytes>>::BidiStream,
        Bytes,
    >,
    connector: Arc<TcpConnector>,
    wt_proxies: Option<Arc<WtProxyRegistry>>,
    proxy_controller: Option<Arc<ProxyController>>,
    limits: &SessionLimits,
) -> Result<(), BridgeError> {
    let (mut send, mut recv) = H3BidiStream::<Bytes>::split(bidi);

    let header_timeout =
        Duration::from_millis(limits.options.handshake_timeout_ms.unwrap_or(10_000).max(1));
    let max_stream_header = usize::try_from(limits.options.max_host_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(16);
    let mut rx_buf = BytesMut::with_capacity(1024);
    let parsed = tokio::time::timeout(header_timeout, async {
        loop {
            match try_parse_bidi_stream_header(&rx_buf)
                .map_err(|e| BridgeError::BadHeader(e.to_string()))?
            {
                Some((h, n)) => return Ok::<_, BridgeError>(Some((h, n))),
                None => {
                    if rx_buf.len() >= max_stream_header {
                        return Err(BridgeError::BadHeader(
                            "stream header exceeds configured host limit".to_owned(),
                        ));
                    }
                    let chunk = std::future::poll_fn(|cx| recv.poll_data(cx))
                        .await
                        .map_err(|e| BridgeError::Io(format!("wt recv (header): {e:?}")))?;
                    match chunk {
                        Some(b) => drain_buf(&mut rx_buf, b),
                        None => return Ok(None),
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| BridgeError::Io("stream header read timed out".into()))??;
    let (header, consumed) = match parsed {
        Some(v) => v,
        None => return Ok(()),
    };
    let _ = rx_buf.split_to(consumed);
    let Some(_stream_guard) = limits.try_admit_stream_with(|| match &header.kind {
        BidiStreamKind::Tcp { hostname, port } => {
            format!("{}:{port}", hostname.to_ascii_lowercase())
        }
        BidiStreamKind::WtProxySub { session_id } | BidiStreamKind::WtProxyUni { session_id } => {
            format!("wt-proxy:{session_id}")
        }
    }) else {
        send.reset(0x04);
        recv.stop_sending(0x04);
        return Err(BridgeError::Io(
            "WebTransport concurrent stream cap reached".to_owned(),
        ));
    };

    match header.kind {
        BidiStreamKind::Tcp { hostname, port } => {
            if !limits.options.allow_tcp_streams {
                refuse_stream(&mut send, &mut recv, CLOSE_HOST_BLOCKED);
                return Err(BridgeError::Proxy("TCP streams are disabled".to_owned()));
            }
            let Some(normalized) = limits.tcp_destination_allowed(&hostname, port) else {
                refuse_stream(&mut send, &mut recv, CLOSE_HOST_BLOCKED);
                return Err(BridgeError::Proxy(
                    "destination blocked by policy".to_owned(),
                ));
            };
            if !limits.tcp_open_allowed(&normalized) {
                debug!(
                    host = ?hostname,
                    port,
                    "wisp: WT TCP rejected: stream-open or DNS rate limit"
                );
                refuse_stream(&mut send, &mut recv, CLOSE_THROTTLED);
                return Err(BridgeError::Proxy(
                    "TCP stream or DNS rate limit exceeded".to_owned(),
                ));
            }
            if limits.options.protocol_inspection {
                let inspection_max = usize::try_from(limits.options.protocol_inspection_max_bytes)
                    .unwrap_or(usize::MAX);
                let inspection_timeout = Duration::from_millis(
                    limits
                        .options
                        .protocol_inspection_timeout_ms
                        .unwrap_or(10_000)
                        .max(1),
                );
                let mut inspector = Inspector::new(Some(&hostname));
                tokio::time::timeout(inspection_timeout, async {
                    loop {
                        let inspected_len = rx_buf.len().min(inspection_max);
                        match inspector.feed(&rx_buf[..inspected_len], &limits.options) {
                            InspectionDecision::Allow(_) => {
                                return Ok::<(), BridgeError>(());
                            }
                            InspectionDecision::Block { reason } => {
                                return Err(BridgeError::BadHeader(format!(
                                    "protocol inspection rejected stream: {reason:?}"
                                )));
                            }
                            InspectionDecision::NeedMore if rx_buf.len() >= inspection_max => {
                                return Err(BridgeError::BadHeader(
                                    "protocol inspection buffer exhausted".to_owned(),
                                ));
                            }
                            InspectionDecision::NeedMore => {}
                        }
                        let chunk = std::future::poll_fn(|cx| recv.poll_data(cx))
                            .await
                            .map_err(|e| BridgeError::Io(format!("wt recv (inspection): {e:?}")))?;
                        match chunk {
                            Some(bytes) => drain_buf(&mut rx_buf, bytes),
                            None => {
                                return Err(BridgeError::BadHeader(
                                    "stream ended during protocol inspection".to_owned(),
                                ));
                            }
                        }
                    }
                })
                .await
                .map_err(|_| BridgeError::Io("protocol inspection timed out".to_owned()))?
                .inspect_err(|_| refuse_stream(&mut send, &mut recv, CLOSE_HOST_BLOCKED))?;
            }
            let leftover = rx_buf.split().freeze();
            if !leftover.is_empty() && !limits.tcp_bytes_allowed(leftover.len() as u64) {
                return Err(BridgeError::Io(
                    "client->upstream byte rate exceeded".to_owned(),
                ));
            }
            let dialed = match proxy_controller.as_ref() {
                Some(controller) => controller
                    .connect_tcp_checked(&normalized, &hostname, port, &limits.policy)
                    .await
                    .map(|(stream, _)| stream)
                    .map_err(|e| BridgeError::Proxy(e.to_string())),
                None if limits.options.force_proxy => Err(BridgeError::Proxy(
                    "force_proxy requires proxy control".to_owned(),
                )),
                None => connector
                    .connect_checked(&normalized, port)
                    .await
                    .map_err(|e| BridgeError::Proxy(e.to_string())),
            };
            let tcp = match dialed {
                Ok(tcp) => tcp,
                Err(error) => {
                    refuse_stream(&mut send, &mut recv, CLOSE_NETWORK_ERROR);
                    return Err(error);
                }
            };
            let (tcp_read, mut tcp_write) = tcp.into_split();

            if leftover.has_remaining() {
                tcp_write
                    .write_all(&leftover)
                    .await
                    .map_err(|e| BridgeError::Io(format!("tcp write (initial): {e}")))?;
            }

            let idle = idle_limit(limits.options.stream_idle_timeout_ms, 600_000);
            let res = pump_wt_duplex_to_io(
                (send, recv),
                tcp_read,
                tcp_write,
                limits.clone(),
                idle,
                None,
                "tcp",
            )
            .await;
            if let Err(BridgeError::Io(ref msg)) = res {
                if msg.ends_with("bridge idle timeout") {
                    debug!(host = ?hostname, port, "wisp: TCP bridge idle, closing");
                    return Ok(());
                }
            }
            res
        }
        BidiStreamKind::WtProxySub { session_id } => {
            let Some(registry) = wt_proxies else {
                refuse_wt_stream(&mut send, &mut recv, 0x04);
                return Err(BridgeError::BadHeader(
                    "WebTransport proxy extension was not negotiated".to_owned(),
                ));
            };
            let Some(upstream) = registry.get(session_id) else {
                refuse_wt_stream(&mut send, &mut recv, 0x04);
                return Err(BridgeError::BadHeader(format!(
                    "unknown WT_PROXY_SUB session {session_id}"
                )));
            };
            bridge_downstream_to_upstream(
                (send, recv),
                rx_buf.freeze(),
                upstream,
                header.priority,
                limits,
            )
            .await
        }
        BidiStreamKind::WtProxyUni { session_id } => {
            let Some(registry) = wt_proxies else {
                refuse_wt_stream(&mut send, &mut recv, 0x04);
                return Err(BridgeError::BadHeader(
                    "WebTransport proxy extension was not negotiated".to_owned(),
                ));
            };
            let Some(upstream) = registry.get(session_id) else {
                refuse_wt_stream(&mut send, &mut recv, 0x04);
                return Err(BridgeError::BadHeader(format!(
                    "unknown WT_PROXY_UNI session {session_id}"
                )));
            };
            bridge_downstream_uni_to_upstream(
                (send, recv),
                rx_buf.freeze(),
                upstream,
                header.priority,
                limits,
            )
            .await
        }
    }
}

async fn bridge_downstream_to_upstream(
    (mut downstream_send, mut downstream_recv): (WtBidiSend, WtBidiRecv),
    initial: Bytes,
    upstream: Arc<WtProxySession>,
    priority: i32,
    limits: &SessionLimits,
) -> Result<(), BridgeError> {
    let _permit = match upstream.stream_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
            return Err(BridgeError::Io(
                "WebTransport proxy stream cap reached".to_owned(),
            ));
        }
    };
    if !limits.stream_open_allowed() {
        refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
        return Err(BridgeError::Io(
            "WebTransport proxy stream-open rate exceeded".to_owned(),
        ));
    }
    let open_timeout =
        Duration::from_millis(limits.options.connect_timeout_ms.unwrap_or(10_000).max(1));
    let (mut upstream_send, upstream_recv) =
        match tokio::time::timeout(open_timeout, upstream.session.open_bi()).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x03);
                return Err(BridgeError::Io(format!(
                    "upstream WebTransport stream open: {error}"
                )));
            }
            Err(_) => {
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x03);
                return Err(BridgeError::Io(
                    "upstream WebTransport stream open timed out".to_owned(),
                ));
            }
        };
    let _ = upstream_send.set_priority(priority);

    if !initial.is_empty() {
        if !limits.tcp_bytes_allowed(initial.len() as u64) {
            return Err(BridgeError::Io(
                "client->upstream byte rate exceeded".to_owned(),
            ));
        }
        upstream_send
            .write_all(&initial)
            .await
            .map_err(|e| BridgeError::Io(format!("upstream WT initial write: {e}")))?;
    }

    let idle = idle_limit(limits.options.stream_idle_timeout_ms, 600_000);
    pump_wt_duplex_to_io(
        (downstream_send, downstream_recv),
        upstream_recv,
        upstream_send,
        limits.clone(),
        idle,
        Some(upstream.cancel.clone()),
        "upstream WT",
    )
    .await
}

async fn bridge_downstream_uni_to_upstream(
    (mut downstream_send, mut downstream_recv): (WtBidiSend, WtBidiRecv),
    initial: Bytes,
    upstream: Arc<WtProxySession>,
    priority: i32,
    limits: &SessionLimits,
) -> Result<(), BridgeError> {
    let _permit = match upstream.stream_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
            return Err(BridgeError::Io(
                "WebTransport proxy stream cap reached".to_owned(),
            ));
        }
    };
    if !limits.stream_open_allowed() {
        refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
        return Err(BridgeError::Io(
            "WebTransport proxy stream-open rate exceeded".to_owned(),
        ));
    }
    let open_timeout =
        Duration::from_millis(limits.options.connect_timeout_ms.unwrap_or(10_000).max(1));
    let mut upstream_send =
        match tokio::time::timeout(open_timeout, upstream.session.open_uni()).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x03);
                return Err(BridgeError::Io(format!(
                    "upstream WebTransport uni stream open: {error}"
                )));
            }
            Err(_) => {
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x03);
                return Err(BridgeError::Io(
                    "upstream WebTransport uni stream open timed out".to_owned(),
                ));
            }
        };
    let _ = upstream_send.set_priority(priority);

    if !initial.is_empty() {
        if !limits.tcp_bytes_allowed(initial.len() as u64) {
            let _ = upstream_send.reset(0x04);
            refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
            return Err(BridgeError::Io(
                "client->upstream byte rate exceeded".to_owned(),
            ));
        }
        match upstream_send.write_chunk(initial).await {
            Ok(()) => {}
            Err(web_transport_quinn::WriteError::Stopped(wt_code)) => {
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, wt_code);
                return Ok(());
            }
            Err(error) => {
                let _ = upstream_send.reset(u32::from(CLOSE_NETWORK_ERROR));
                refuse_wt_stream(
                    &mut downstream_send,
                    &mut downstream_recv,
                    u32::from(CLOSE_NETWORK_ERROR),
                );
                return Err(BridgeError::Io(format!(
                    "upstream WT uni initial write: {error}"
                )));
            }
        }
    }

    let activity = Activity::new();
    let idle = idle_limit(limits.options.stream_idle_timeout_ms, 600_000);
    let mut batch: Vec<Bytes> = Vec::with_capacity(WT_COALESCE_MAX_CHUNKS);
    loop {
        let first = tokio::select! {
            biased;
            _ = upstream.cancel.cancelled() => {
                let _ = upstream_send.reset(0);
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0);
                return Ok(());
            }
            stopped = upstream_send.stopped() => {
                let wt_code = match stopped {
                    Ok(Some(code)) => code,
                    _ => u32::from(CLOSE_NETWORK_ERROR),
                };
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, wt_code);
                return Ok(());
            }
            _ = idle_expired(&activity, idle) => {
                let _ = upstream_send.reset(u32::from(CLOSE_NETWORK_ERROR));
                refuse_wt_stream(
                    &mut downstream_send,
                    &mut downstream_recv,
                    u32::from(CLOSE_NETWORK_ERROR),
                );
                return Err(BridgeError::Io("upstream WT uni bridge idle timeout".to_owned()));
            }
            res = std::future::poll_fn(|cx| downstream_recv.poll_data(cx)) => res,
        };

        let mut next = first;
        let mut batch_bytes = 0usize;
        enum RecvEnd {
            Continue,
            Eof,
            PeerReset(u32),
            RateLimit,
            IoError(String),
        }
        let end = loop {
            match next {
                Ok(Some(mut b)) if b.has_remaining() => {
                    if !limits.tcp_bytes_allowed(b.remaining() as u64) {
                        break RecvEnd::RateLimit;
                    }
                    batch_bytes += b.remaining();
                    batch.push(b.copy_to_bytes(b.remaining()));
                }
                Ok(Some(_)) => {}
                Ok(None) => break RecvEnd::Eof,
                Err(StreamErrorIncoming::StreamTerminated { error_code }) => {
                    let wt_code =
                        h3_error_to_wt(error_code).unwrap_or(u32::from(CLOSE_NETWORK_ERROR));
                    break RecvEnd::PeerReset(wt_code);
                }
                Err(e) => break RecvEnd::IoError(format!("upstream WT uni WT recv: {e:?}")),
            }
            if batch.len() >= WT_COALESCE_MAX_CHUNKS || batch_bytes >= WT_COALESCE_MAX_BYTES {
                break RecvEnd::Continue;
            }
            let polled = {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                downstream_recv.poll_data(&mut cx)
            };
            next = match polled {
                std::task::Poll::Ready(result) => result,
                std::task::Poll::Pending => break RecvEnd::Continue,
            };
        };

        if !batch.is_empty() {
            activity.touch();
            let write_res = tokio::select! {
                biased;
                _ = upstream.cancel.cancelled() => {
                    let _ = upstream_send.reset(0);
                    refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0);
                    return Ok(());
                }
                _ = idle_expired(&activity, idle) => {
                    let _ = upstream_send.reset(u32::from(CLOSE_NETWORK_ERROR));
                    refuse_wt_stream(
                        &mut downstream_send,
                        &mut downstream_recv,
                        u32::from(CLOSE_NETWORK_ERROR),
                    );
                    return Err(BridgeError::Io("upstream WT uni bridge idle timeout".to_owned()));
                }
                res = upstream_send.write_all_chunks(&mut batch) => res,
            };
            batch.clear();
            match write_res {
                Ok(()) => {}
                Err(web_transport_quinn::WriteError::Stopped(wt_code)) => {
                    refuse_wt_stream(&mut downstream_send, &mut downstream_recv, wt_code);
                    return Ok(());
                }
                Err(error) => {
                    let _ = upstream_send.reset(u32::from(CLOSE_NETWORK_ERROR));
                    refuse_wt_stream(
                        &mut downstream_send,
                        &mut downstream_recv,
                        u32::from(CLOSE_NETWORK_ERROR),
                    );
                    return Err(BridgeError::Io(format!("upstream WT uni write: {error}")));
                }
            }
        }

        match end {
            RecvEnd::Continue => {}
            RecvEnd::Eof => {
                let _ = upstream_send.finish();
                let _ = tokio::time::timeout(
                    WT_FINISH_TIMEOUT,
                    std::future::poll_fn(|cx| downstream_send.poll_finish(cx)),
                )
                .await;
                return Ok(());
            }
            RecvEnd::PeerReset(wt_code) => {
                let _ = upstream_send.reset(wt_code);
                downstream_send.reset(wt_error_to_h3(wt_code));
                return Ok(());
            }
            RecvEnd::RateLimit => {
                let _ = upstream_send.reset(0x04);
                refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x04);
                return Err(BridgeError::Io(
                    "client->upstream byte rate exceeded".to_owned(),
                ));
            }
            RecvEnd::IoError(msg) => {
                let _ = upstream_send.reset(u32::from(CLOSE_NETWORK_ERROR));
                refuse_wt_stream(
                    &mut downstream_send,
                    &mut downstream_recv,
                    u32::from(CLOSE_NETWORK_ERROR),
                );
                return Err(BridgeError::Io(msg));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pump_upstream_session(
    registry: Arc<WtProxyRegistry>,
    upstream: Arc<WtProxySession>,
    downstream: Arc<WebTransportSession<MsQuicConnection, Bytes>>,
    abort_watcher: StreamAbortWatcher,
    wt_proxy_caps: u32,
    datagram_tx: mpsc::Sender<DatagramEgress>,
    limits: SessionLimits,
    tasks: TaskTracker,
) {
    let datagram_upstream = upstream.clone();
    let datagram_limits = limits.clone();
    tasks.spawn(async move {
        loop {
            let datagram = tokio::select! {
                _ = datagram_upstream.cancel.cancelled() => return,
                result = datagram_upstream.session.read_datagram() => result,
            };
            let payload = match datagram {
                Ok(payload) => payload,
                Err(error) => {
                    debug!(session_id = datagram_upstream.id, error = %error, "wisp: upstream WT datagram reader ended");
                    return;
                }
            };
            match datagram_limits.datagram_decision(payload.len() as u64) {
                DatagramDecision::Allow => {}
                DatagramDecision::Drop => continue,
                DatagramDecision::Close => {
                    datagram_upstream.close(0x04, b"datagram rate exceeded");
                    return;
                }
            }
            let frame = wisp_wire::encode_datagram(
                datagram_class::NORMAL,
                datagram_kind::WT_PROXY,
                datagram_upstream.id,
                &payload,
            );
            match datagram_tx.try_send(DatagramEgress::new(frame)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(
                        session_id = datagram_upstream.id,
                        "wisp: WT proxy datagram egress queue full"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    });

    let stream_upstream = upstream.clone();
    let stream_downstream = downstream.clone();
    let stream_limits = limits.clone();
    let stream_tasks = tasks.clone();
    tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stream_upstream.cancel.cancelled() => return,
                result = stream_upstream.session.accept_bi() => result,
            };
            let (mut upstream_send, mut upstream_recv) = match accepted {
                Ok(stream) => stream,
                Err(error) => {
                    debug!(session_id = stream_upstream.id, error = %error, "wisp: upstream WT bidi accept ended");
                    return;
                }
            };
            let permit = match stream_upstream.stream_slots.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    debug!(
                        session_id = stream_upstream.id,
                        "wisp: upstream WT bidi rejected by stream cap"
                    );
                    let _ = upstream_send.reset(0x04);
                    let _ = upstream_recv.stop(0x04);
                    continue;
                }
            };
            if !stream_upstream.allow_upstream_stream_open() {
                debug!(
                    session_id = stream_upstream.id,
                    "wisp: upstream WT bidi rejected by per-session stream-open limit"
                );
                let _ = upstream_send.reset(0x04);
                let _ = upstream_recv.stop(0x04);
                continue;
            }
            let downstream = stream_downstream.clone();
            let upstream = stream_upstream.clone();
            let limits = stream_limits.clone();
            let priority = upstream_send.priority().unwrap_or(0);
            stream_tasks.spawn(async move {
                let open_timeout = Duration::from_millis(
                    limits.options.connect_timeout_ms.unwrap_or(10_000).max(1),
                );
                let downstream_bidi = match tokio::time::timeout(
                    open_timeout,
                    downstream.open_bi(downstream.session_id()),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        debug!(session_id = upstream.id, error = ?error, "wisp: downstream WT bidi open failed");
                        return;
                    }
                    Err(_) => {
                        debug!(
                            session_id = upstream.id,
                            "wisp: downstream WT bidi open timed out"
                        );
                        return;
                    }
                };
                let (mut downstream_send, downstream_recv) =
                    H3BidiStream::<Bytes>::split(downstream_bidi);
                let mut header =
                    wisp_wire::encode_wt_proxy_sub_stream_header(upstream.id, priority);
                while header.has_remaining() {
                    match std::future::poll_fn(|cx| downstream_send.poll_send(cx, &mut header))
                        .await
                    {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
                if let Err(error) = bridge_upstream_to_downstream(
                    (upstream_send, upstream_recv),
                    (downstream_send, downstream_recv),
                    upstream,
                    limits,
                    permit,
                )
                .await
                {
                    debug!(error = %error, "wisp: upstream-initiated WT stream bridge ended");
                }
            });
        }
    });

    let uni_upstream = upstream.clone();
    let uni_downstream = downstream.clone();
    let uni_abort_watcher = abort_watcher;
    let uni_limits = limits;
    let uni_tasks = tasks.clone();
    let allow_uni = (wt_proxy_caps & wt_proxy_cap::UNI_STREAMS) != 0;
    tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = uni_upstream.cancel.cancelled() => return,
                result = uni_upstream.session.accept_uni() => result,
            };
            let mut upstream_recv = match accepted {
                Ok(stream) => stream,
                Err(error) => {
                    debug!(session_id = uni_upstream.id, error = %error, "wisp: upstream WT uni accept ended");
                    return;
                }
            };
            if !allow_uni {
                let _ = upstream_recv.stop(0x04);
                continue;
            }
            let permit = match uni_upstream.stream_slots.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    debug!(
                        session_id = uni_upstream.id,
                        "wisp: upstream WT uni rejected by stream cap"
                    );
                    let _ = upstream_recv.stop(0x04);
                    continue;
                }
            };
            if !uni_upstream.allow_upstream_stream_open() {
                debug!(
                    session_id = uni_upstream.id,
                    "wisp: upstream WT uni rejected by per-session stream-open limit"
                );
                let _ = upstream_recv.stop(0x04);
                continue;
            }
            let downstream = uni_downstream.clone();
            let upstream = uni_upstream.clone();
            let abort_watcher = uni_abort_watcher.clone();
            let limits = uni_limits.clone();
            uni_tasks.spawn(async move {
                let open_timeout = Duration::from_millis(
                    limits.options.connect_timeout_ms.unwrap_or(10_000).max(1),
                );
                let downstream_bidi = match tokio::time::timeout(
                    open_timeout,
                    downstream.open_bi(downstream.session_id()),
                )
                .await
                {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        let _ = upstream_recv.stop(0x03);
                        debug!(session_id = upstream.id, error = ?error, "wisp: downstream WT bidi open failed for uni stream");
                        return;
                    }
                    Err(_) => {
                        let _ = upstream_recv.stop(0x03);
                        debug!(
                            session_id = upstream.id,
                            "wisp: downstream WT bidi open timed out for uni stream"
                        );
                        return;
                    }
                };
                let (mut downstream_send, mut downstream_recv) =
                    H3BidiStream::<Bytes>::split(downstream_bidi);
                // Upstream WebTransport unidirectional streams carry no priority header in
                // web-transport-quinn, so the proxied WT_PROXY_UNI header uses priority 0.
                let mut header = wisp_wire::encode_wt_proxy_uni_stream_header(upstream.id, 0);
                while header.has_remaining() {
                    match std::future::poll_fn(|cx| downstream_send.poll_send(cx, &mut header))
                        .await
                    {
                        Ok(0) | Err(_) => {
                            let _ = upstream_recv.stop(0x03);
                            refuse_wt_stream(&mut downstream_send, &mut downstream_recv, 0x03);
                            return;
                        }
                        Ok(_) => {}
                    }
                }
                downstream_recv.stop_sending(wt_error_to_h3(0));
                if let Err(error) = bridge_upstream_uni_to_downstream(
                    upstream_recv,
                    downstream_send,
                    upstream,
                    abort_watcher,
                    limits,
                    permit,
                )
                .await
                {
                    debug!(error = %error, "wisp: upstream-initiated WT uni stream bridge ended");
                }
            });
        }
    });

    tasks.spawn(async move {
        let closed = upstream.session.closed().await;
        let (code, reason) = match closed {
            web_transport_quinn::SessionError::WebTransportError(
                web_transport_quinn::WebTransportError::Closed(code, reason),
            ) => (code, clamp_close_reason(&reason)),
            error => (0, clamp_close_reason(&error.to_string())),
        };
        registry.remove(upstream.id, code, reason.as_bytes());
        send_wt_uni_reply(
            downstream,
            wisp_wire::encode_wt_proxy_close_frame(upstream.id, code, &reason),
        )
        .await;
    });
}

async fn bridge_upstream_to_downstream(
    (upstream_send, upstream_recv): (
        web_transport_quinn::SendStream,
        web_transport_quinn::RecvStream,
    ),
    (downstream_send, downstream_recv): (WtBidiSend, WtBidiRecv),
    upstream: Arc<WtProxySession>,
    limits: SessionLimits,
    _permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<(), BridgeError> {
    let idle = idle_limit(limits.options.stream_idle_timeout_ms, 600_000);
    pump_wt_duplex_to_io(
        (downstream_send, downstream_recv),
        upstream_recv,
        upstream_send,
        limits,
        idle,
        Some(upstream.cancel.clone()),
        "upstream WT",
    )
    .await
}

async fn bridge_upstream_uni_to_downstream(
    mut upstream_recv: web_transport_quinn::RecvStream,
    mut downstream_send: WtBidiSend,
    upstream: Arc<WtProxySession>,
    abort_watcher: StreamAbortWatcher,
    limits: SessionLimits,
    _permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<(), BridgeError> {
    let activity = Activity::new();
    let idle = idle_limit(limits.options.stream_idle_timeout_ms, 600_000);
    let stream_id = downstream_send.send_id().into_inner();
    loop {
        let chunk_res = tokio::select! {
            biased;
            _ = upstream.cancel.cancelled() => {
                let _ = upstream_recv.stop(0);
                downstream_send.reset(wt_error_to_h3(0));
                return Ok(());
            }
            aborted = abort_watcher.wait_peer_receive_aborted(stream_id) => {
                let wt_code = aborted
                    .and_then(h3_error_to_wt)
                    .unwrap_or(u32::from(CLOSE_NETWORK_ERROR));
                let _ = upstream_recv.stop(wt_code);
                downstream_send.reset(wt_error_to_h3(wt_code));
                return Ok(());
            }
            _ = idle_expired(&activity, idle) => {
                let _ = upstream_recv.stop(u32::from(CLOSE_NETWORK_ERROR));
                downstream_send.reset(wt_error_to_h3(u32::from(CLOSE_NETWORK_ERROR)));
                return Err(BridgeError::Io("upstream WT uni bridge idle timeout".to_owned()));
            }
            res = upstream_recv.read_chunk(IO_READ_CHUNK_BYTES, true) => res,
        };
        match chunk_res {
            Ok(Some(chunk)) => {
                activity.touch();
                if !limits.tcp_bytes_allowed(chunk.bytes.len() as u64) {
                    let _ = upstream_recv.stop(0x04);
                    downstream_send.reset(wt_error_to_h3(0x04));
                    return Err(BridgeError::Io(
                        "upstream->client byte rate exceeded".to_owned(),
                    ));
                }
                let mut data = chunk.bytes;
                while data.has_remaining() {
                    let send_res = tokio::select! {
                        biased;
                        _ = upstream.cancel.cancelled() => {
                            let _ = upstream_recv.stop(0);
                            downstream_send.reset(wt_error_to_h3(0));
                            return Ok(());
                        }
                        _ = idle_expired(&activity, idle) => {
                            let _ = upstream_recv.stop(u32::from(CLOSE_NETWORK_ERROR));
                            downstream_send.reset(wt_error_to_h3(u32::from(CLOSE_NETWORK_ERROR)));
                            return Err(BridgeError::Io("upstream WT uni bridge idle timeout".to_owned()));
                        }
                        res = std::future::poll_fn(|cx| downstream_send.poll_send(cx, &mut data)) => res,
                    };
                    match send_res {
                        Ok(0) => {
                            let _ = upstream_recv.stop(u32::from(CLOSE_NETWORK_ERROR));
                            downstream_send.reset(wt_error_to_h3(u32::from(CLOSE_NETWORK_ERROR)));
                            return Err(BridgeError::Io(
                                "upstream WT uni WT send returned 0".to_owned(),
                            ));
                        }
                        Ok(_) => {}
                        Err(StreamErrorIncoming::StreamTerminated { error_code }) => {
                            let wt_code = h3_error_to_wt(error_code)
                                .unwrap_or(u32::from(CLOSE_NETWORK_ERROR));
                            let _ = upstream_recv.stop(wt_code);
                            downstream_send.reset(wt_error_to_h3(wt_code));
                            return Ok(());
                        }
                        Err(e) => {
                            let _ = upstream_recv.stop(u32::from(CLOSE_NETWORK_ERROR));
                            downstream_send.reset(wt_error_to_h3(u32::from(CLOSE_NETWORK_ERROR)));
                            return Err(BridgeError::Io(format!("upstream WT uni WT send: {e:?}")));
                        }
                    }
                }
            }
            Ok(None) => {
                let _ = tokio::time::timeout(
                    WT_FINISH_TIMEOUT,
                    std::future::poll_fn(|cx| downstream_send.poll_finish(cx)),
                )
                .await;
                return Ok(());
            }
            Err(web_transport_quinn::ReadError::Reset(wt_code)) => {
                downstream_send.reset(wt_error_to_h3(wt_code));
                return Ok(());
            }
            Err(error) => {
                let _ = upstream_recv.stop(u32::from(CLOSE_NETWORK_ERROR));
                downstream_send.reset(wt_error_to_h3(u32::from(CLOSE_NETWORK_ERROR)));
                return Err(BridgeError::Io(format!("upstream WT uni read: {error}")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wt_h3_error_code_mapping_roundtrips_and_rejects_grease() {
        for code in [0u32, 1, 3, 4, 29, 30, 31, 0x42, 0x1234_5678, u32::MAX] {
            let h3 = wt_error_to_h3(code);
            assert!((WT_H3_ERROR_FIRST..=WT_H3_ERROR_LAST).contains(&h3));
            assert_ne!(
                (h3 - 0x21) % 0x1f,
                0,
                "mapped code {code} hit grease {h3:#x}"
            );
            assert_eq!(h3_error_to_wt(h3), Some(code));
        }
        // Outside range -> None
        assert_eq!(h3_error_to_wt(0), None);
        assert_eq!(h3_error_to_wt(WT_H3_ERROR_FIRST - 1), None);
        assert_eq!(h3_error_to_wt(WT_H3_ERROR_LAST + 1), None);
        // Greased HTTP/3 code right between wt_error_to_h3(29) and wt_error_to_h3(30) -> None
        let grease = wt_error_to_h3(29) + 1;
        assert_eq!(wt_error_to_h3(30), grease + 1);
        assert_eq!((grease - 0x21) % 0x1f, 0);
        assert_eq!(h3_error_to_wt(grease), None);
    }
}
