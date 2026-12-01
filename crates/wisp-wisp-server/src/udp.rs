//! Per-flow UDP bridge. UDP is supported only when the UDP extension
//! (0x01) is negotiated.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tracing::{debug, warn};
use wisp_dos::{DatagramDecision, PreparedDatagramLimiter};
use wisp_proxy::{NormalizedHost, ProxyError};
use wisp_wisp::{
    close_reason, encode_close, encode_continue, write_data_header, PACKET_HEADER_LEN,
};

use crate::context::ServerContext;
use crate::egress::{EgressSender, WispMessage};

/// Upstream datagrams smaller than this are copied out of the shared 65 KiB
/// receive buffer so queued frames do not pin 65 KiB of heap per small packet.
const COPY_DATAGRAMS_BELOW: usize = 4 * 1024;
const UDP_RECV_CAP: usize = PACKET_HEADER_LEN + 65_536;

#[derive(Debug)]
pub enum UdpStreamMsg {
    Data(Bytes),
    Close,
}

/// The mux's handle on one UDP flow. `generation` tells a flow apart from an
/// earlier one that used the same wire stream ID, and `abort` ends the task
/// even while it is still resolving the destination.
#[derive(Clone)]
pub(crate) struct UdpHandle {
    tx: mpsc::Sender<UdpStreamMsg>,
    pub(crate) generation: u64,
    abort: AbortHandle,
}

impl UdpHandle {
    pub(crate) fn try_send(
        &self,
        msg: UdpStreamMsg,
    ) -> Result<(), mpsc::error::TrySendError<UdpStreamMsg>> {
        self.tx.try_send(msg)
    }

    pub(crate) async fn send(
        &self,
        msg: UdpStreamMsg,
    ) -> Result<(), mpsc::error::SendError<UdpStreamMsg>> {
        self.tx.send(msg).await
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub(crate) fn abort(&self) {
        self.abort.abort();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_udp_stream(
    stream_id: u32,
    generation: u64,
    hostname: String,
    port: u16,
    checked: Result<NormalizedHost, ProxyError>,
    ctx: ServerContext,
    egress: EgressSender,
    done_tx: mpsc::Sender<(u32, u64)>,
) -> UdpHandle {
    let (tx, rx) = mpsc::channel::<UdpStreamMsg>(2048);
    let task = tokio::spawn(async move {
        run_udp(stream_id, hostname, port, checked, ctx, egress, rx).await;
        let _ = done_tx.send((stream_id, generation)).await;
    });
    UdpHandle {
        tx,
        generation,
        abort: task.abort_handle(),
    }
}

async fn send_close(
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

async fn run_udp(
    stream_id: u32,
    hostname: String,
    port: u16,
    checked: Result<NormalizedHost, ProxyError>,
    ctx: ServerContext,
    egress: EgressSender,
    mut rx: mpsc::Receiver<UdpStreamMsg>,
) {
    let host = match checked {
        Ok(host) => host,
        Err(e) => {
            if let Some(rejections) = ctx.reject_log.admit() {
                warn!(stream_id, ?hostname, port, error = ?e.to_string(), rejections, "wisp udp host policy reject");
            }
            send_close(&egress, &ctx.cancel, stream_id, close_reason::HOST_BLOCKED).await;
            return;
        }
    };

    // UDP cannot go through a proxy. Where TCP to this host would be
    // proxied, a direct flow would show the server's own address, so it is
    // refused instead.
    let proxied = match ctx.proxy_controller.as_ref() {
        Some(controller) => controller.routes_through_proxy(&host.to_string()),
        None => ctx.options.force_proxy,
    };
    if proxied {
        if let Some(rejections) = ctx.reject_log.admit() {
            warn!(
                stream_id,
                ?hostname,
                port,
                rejections,
                "wisp udp rejected: destination requires a proxy"
            );
        }
        send_close(&egress, &ctx.cancel, stream_id, close_reason::HOST_BLOCKED).await;
        return;
    }

    let peer = match ctx.policy.resolve_checked(&host, port).await {
        Ok(addrs) => addrs[0],
        Err(e) => {
            if let Some(rejections) = ctx.reject_log.admit() {
                warn!(stream_id, ?hostname, port, error = ?e.to_string(), rejections, "wisp udp connect rejected");
            }
            send_close(
                &egress,
                &ctx.cancel,
                stream_id,
                close_reason::UNREACHABLE_HOST,
            )
            .await;
            return;
        }
    };
    let bind_addr = if peer.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            warn!(stream_id, error = %e, "wisp udp bind failed");
            send_close(&egress, &ctx.cancel, stream_id, close_reason::NETWORK_ERROR).await;
            return;
        }
    };
    if let Err(e) = socket.connect(peer).await {
        warn!(stream_id, ?hostname, port, error = ?e.to_string(), "wisp udp connect failed");
        send_close(
            &egress,
            &ctx.cancel,
            stream_id,
            close_reason::UNREACHABLE_HOST,
        )
        .await;
        return;
    }

    let buffer_size = ctx.server_options.buffer_size;
    tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return,
        r = egress.send(WispMessage::Binary(encode_continue(stream_id, buffer_size))) => {
            if r.is_err() {
                return;
            }
        }
    };

    let dgram_limiter =
        PreparedDatagramLimiter::new(&ctx.client_ip, &ctx.conn_dos, &ctx.options, &ctx.dos_store);
    let meter_udp = dgram_limiter.is_active();
    let idle = ctx
        .options
        .stream_idle_timeout_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);
    let mut last_activity = tokio::time::Instant::now();
    let idle_step = idle.map_or(Duration::from_secs(3600), |d| {
        (d / 2).max(Duration::from_millis(1))
    });
    let idle_timer = tokio::time::sleep(idle_step);
    tokio::pin!(idle_timer);
    let cancelled = ctx.cancel.cancelled();
    tokio::pin!(cancelled);

    let mut recv_buf = BytesMut::with_capacity(UDP_RECV_CAP);
    loop {
        if recv_buf.capacity() < UDP_RECV_CAP {
            recv_buf.reserve(UDP_RECV_CAP - recv_buf.capacity());
        }
        recv_buf.resize(PACKET_HEADER_LEN, 0);

        tokio::select! {
            biased;
            res = socket.recv_buf(&mut recv_buf) => match res {
                Ok(n) => {
                    last_activity = tokio::time::Instant::now();
                    if meter_udp {
                        match dgram_limiter.check(&ctx.conn_dos, n as u64) {
                            DatagramDecision::Allow => {}
                            DatagramDecision::Drop => {
                                if let Some(drops) = ctx.reject_log.admit() {
                                    debug!(
                                        stream_id,
                                        bytes = n,
                                        drops,
                                        "wisp udp datagram dropped: rate limit (WISP_DATAGRAM_DROPPED)",
                                    );
                                }
                                continue;
                            }
                            DatagramDecision::Close => {
                                warn!(
                                    stream_id,
                                    "wisp: closing connection: sustained datagram rate exceeded (WISP_DATAGRAM_RATE_LIMITED)",
                                );
                                send_close(&egress, &ctx.cancel, 0, close_reason::CONN_THROTTLED).await;
                                break;
                            }
                        }
                    }
                    write_data_header(stream_id, &mut recv_buf);
                    let frame = if n < COPY_DATAGRAMS_BELOW {
                        let out = Bytes::copy_from_slice(&recv_buf);
                        recv_buf.clear();
                        out
                    } else {
                        recv_buf.split().freeze()
                    };
                    let send_res = tokio::select! {
                        biased;
                        _ = &mut cancelled => break,
                        r = egress.send(WispMessage::Binary(frame)) => r,
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    warn!(stream_id, error = %e, "wisp udp recv error");
                    send_close(&egress, &ctx.cancel, stream_id, close_reason::NETWORK_ERROR).await;
                    break;
                }
            },
            msg = rx.recv() => match msg {
                Some(UdpStreamMsg::Data(payload)) => {
                    last_activity = tokio::time::Instant::now();
                    if meter_udp {
                        match dgram_limiter.check(&ctx.conn_dos, payload.len() as u64) {
                            DatagramDecision::Allow => {}
                            DatagramDecision::Drop => {
                                if let Some(drops) = ctx.reject_log.admit() {
                                    debug!(
                                        stream_id,
                                        bytes = payload.len(),
                                        drops,
                                        "wisp udp outbound datagram dropped: rate limit",
                                    );
                                }
                                continue;
                            }
                            DatagramDecision::Close => {
                                warn!(
                                    stream_id,
                                    "wisp: closing connection: sustained outbound datagram rate exceeded",
                                );
                                send_close(&egress, &ctx.cancel, 0, close_reason::CONN_THROTTLED).await;
                                break;
                            }
                        }
                    }
                    let send_res = match socket.try_send(&payload) {
                        Ok(n) => Ok(n),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            tokio::select! {
                                biased;
                                _ = &mut cancelled => break,
                                r = socket.send(&payload) => r,
                            }
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = send_res {
                        warn!(stream_id, error = %e, "wisp udp send error");
                        send_close(&egress, &ctx.cancel, stream_id, close_reason::NETWORK_ERROR).await;
                        break;
                    }
                }
                Some(UdpStreamMsg::Close) | None => break,
            },
            _ = &mut cancelled => break,
            _ = &mut idle_timer, if idle.is_some() => {
                if let Some(limit) = idle {
                    if last_activity.elapsed() >= limit {
                        send_close(&egress, &ctx.cancel, stream_id, close_reason::TRANSFER_TIMEOUT).await;
                        break;
                    }
                    idle_timer.as_mut().reset(tokio::time::Instant::now() + idle_step);
                }
            }
        }
    }
}
