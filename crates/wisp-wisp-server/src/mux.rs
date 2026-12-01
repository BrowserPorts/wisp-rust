use std::collections::HashMap;

use bytes::Bytes;
use tokio::sync::mpsc;
use wisp_dos::{is_dns_resolution_allowed, is_tcp_stream_open_allowed};
use wisp_proxy::NormalizedHost;
use wisp_wisp::{close_reason, encode_close, encode_continue, encode_fin, stream_type, WispPacket};

use crate::context::{ServerContext, ServerError, StreamCaps};
use crate::egress::{EgressSender, WispMessage};
use crate::handshake::NegotiatedExtensions;
use crate::stream::{
    drop_slot, flush_batch, shutdown_upstream_write, spawn_tcp_connect, write_upstream,
    StreamTable, TcpEvent, TcpStreamSlot, WriteOutcome,
};
use crate::tunnel::Tunnels;
use crate::udp::{spawn_udp_stream, UdpHandle, UdpStreamMsg};

/// UDP flows by wire stream ID.
pub(crate) type UdpStreams = HashMap<u32, UdpHandle>;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_data(
    stream_id: u32,
    payload: Bytes,
    streams: &mut StreamTable,
    udp_streams: &mut UdpStreams,
    tunnels: &Tunnels,
    caps: &mut StreamCaps,
    dirty: Option<&mut Vec<u32>>,
    ctx: &ServerContext,
    egress: &EgressSender,
    tcp_events: &mpsc::Sender<TcpEvent>,
) -> Result<(), ServerError> {
    if stream_id == 0 {
        return Err(ServerError::ProtocolViolation(
            "stream_id 0 reserved for control channel",
        ));
    }
    if tunnels.contains(stream_id) {
        tunnels.data(stream_id, payload);
        return Ok(());
    }
    if let Some(slot) = streams.get_mut(stream_id) {
        let outcome = if slot.client_fin {
            WriteOutcome::DropStream(close_reason::UNKNOWN)
        } else {
            write_upstream(
                slot,
                payload,
                stream_id,
                dirty.is_some(),
                ctx,
                egress,
                tcp_events,
            )
        };
        match outcome {
            WriteOutcome::DropStream(reason) => {
                close_tcp_stream(stream_id, reason, streams, caps, egress).await?;
            }
            WriteOutcome::SendContinue(credit) => {
                egress
                    .send(WispMessage::Binary(encode_continue(stream_id, credit)))
                    .await
                    .map_err(|()| ServerError::ClientClosed)?;
            }
            WriteOutcome::Deferred { first } => {
                if let (true, Some(dirty)) = (first, dirty) {
                    dirty.push(stream_id);
                }
            }
            WriteOutcome::Ok => {}
        }
    } else if let Some(udp) = udp_streams.get(&stream_id) {
        match udp.try_send(UdpStreamMsg::Data(payload)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(msg)) => {
                let tx = udp.clone();
                if tx.send(msg).await.is_err() {
                    udp_streams.remove(&stream_id);
                    caps.release(stream_id);
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                udp_streams.remove(&stream_id);
                caps.release(stream_id);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_packet(
    packet: WispPacket,
    streams: &mut StreamTable,
    udp_streams: &mut UdpStreams,
    tunnels: &mut Tunnels,
    caps: &mut StreamCaps,
    ctx: &ServerContext,
    negotiated: &NegotiatedExtensions,
    egress: &EgressSender,
    stream_done_tx: &mpsc::Sender<(u32, u64)>,
    tcp_events: &mpsc::Sender<TcpEvent>,
) -> Result<(), ServerError> {
    match packet {
        WispPacket::Connect(conn) => {
            if conn.stream_id == 0 {
                return Err(ServerError::ProtocolViolation(
                    "stream_id 0 reserved for control channel",
                ));
            }
            if streams.contains(conn.stream_id) || tunnels.contains(conn.stream_id) {
                return Err(ServerError::StreamCollision(conn.stream_id));
            }
            if let Some(existing) = udp_streams.get(&conn.stream_id) {
                if existing.is_closed() {
                    udp_streams.remove(&conn.stream_id);
                    caps.release(conn.stream_id);
                } else {
                    return Err(ServerError::StreamCollision(conn.stream_id));
                }
            }
            let checked = if conn.stream_type == stream_type::UDP {
                ctx.policy.check_udp_host(&conn.hostname, conn.port)
            } else {
                ctx.policy.check_host(&conn.hostname, conn.port)
            };
            let dns_allowed = match &checked {
                Ok(NormalizedHost::Name(name)) => {
                    is_dns_resolution_allowed(&ctx.client_ip, name, &ctx.options, &ctx.dos_store)
                }
                _ => true,
            };
            if !dns_allowed {
                if let Some(rejections) = ctx.reject_log.admit() {
                    tracing::info!(
                        stream_id = conn.stream_id,
                        host = ?conn.hostname,
                        rejections,
                        "wisp connect rejected: dns resolution rate limit"
                    );
                }
                let _ = egress
                    .send(WispMessage::Binary(encode_close(
                        conn.stream_id,
                        close_reason::CONN_THROTTLED,
                    )))
                    .await;
                return Ok(());
            }
            match conn.stream_type {
                stream_type::TCP if ctx.server_options.allow_tcp_streams => {
                    if !is_tcp_stream_open_allowed(
                        &ctx.client_ip,
                        &ctx.conn_dos,
                        &ctx.options,
                        &ctx.dos_store,
                    ) {
                        if let Some(rejections) = ctx.reject_log.admit() {
                            tracing::info!(
                                stream_id = conn.stream_id,
                                host = ?conn.hostname,
                                port = conn.port,
                                rejections,
                                "wisp tcp connect rejected: stream-open rate limit"
                            );
                        }
                        let _ = egress
                            .send(WispMessage::Binary(encode_close(
                                conn.stream_id,
                                close_reason::CONN_THROTTLED,
                            )))
                            .await;
                        return Ok(());
                    }
                    let generation = match caps.try_admit(conn.stream_id, &conn.hostname, conn.port)
                    {
                        Ok(generation) => generation,
                        Err(reason) => {
                            if let Some(rejections) = ctx.reject_log.admit() {
                                tracing::info!(
                                    stream_id = conn.stream_id,
                                    host = ?conn.hostname,
                                    port = conn.port,
                                    ?reason,
                                    rejections,
                                    "wisp tcp connect rejected: stream cap"
                                );
                            }
                            let _ = egress
                                .send(WispMessage::Binary(encode_close(
                                    conn.stream_id,
                                    close_reason::CONN_THROTTLED,
                                )))
                                .await;
                            return Ok(());
                        }
                    };
                    let mut slot = TcpStreamSlot::connecting_for(generation, Some(&conn.hostname));
                    if let Ok(host) = &checked {
                        if ctx.policy.admitted_only_by_host_rule(host, conn.port) {
                            slot.skip_inspection();
                        }
                    }
                    slot.set_dial(spawn_tcp_connect(
                        conn.stream_id,
                        generation,
                        conn.hostname,
                        conn.port,
                        checked,
                        negotiated.tcp_half_close,
                        slot.activity(),
                        ctx.clone(),
                        egress.clone(),
                        tcp_events.clone(),
                    ));
                    streams.insert(conn.stream_id, slot);
                }
                stream_type::UDP if negotiated.udp => {
                    if !is_tcp_stream_open_allowed(
                        &ctx.client_ip,
                        &ctx.conn_dos,
                        &ctx.options,
                        &ctx.dos_store,
                    ) {
                        if let Some(rejections) = ctx.reject_log.admit() {
                            tracing::info!(
                                stream_id = conn.stream_id,
                                host = ?conn.hostname,
                                port = conn.port,
                                rejections,
                                "wisp udp connect rejected: stream-open rate limit"
                            );
                        }
                        let _ = egress
                            .send(WispMessage::Binary(encode_close(
                                conn.stream_id,
                                close_reason::CONN_THROTTLED,
                            )))
                            .await;
                        return Ok(());
                    }
                    let generation = match caps.try_admit(conn.stream_id, &conn.hostname, conn.port)
                    {
                        Ok(generation) => generation,
                        Err(reason) => {
                            if let Some(rejections) = ctx.reject_log.admit() {
                                tracing::info!(
                                    stream_id = conn.stream_id,
                                    host = ?conn.hostname,
                                    port = conn.port,
                                    ?reason,
                                    rejections,
                                    "wisp udp connect rejected: stream cap"
                                );
                            }
                            let _ = egress
                                .send(WispMessage::Binary(encode_close(
                                    conn.stream_id,
                                    close_reason::CONN_THROTTLED,
                                )))
                                .await;
                            return Ok(());
                        }
                    };
                    let udp = spawn_udp_stream(
                        conn.stream_id,
                        generation,
                        conn.hostname,
                        conn.port,
                        checked,
                        ctx.clone(),
                        egress.clone(),
                        stream_done_tx.clone(),
                    );
                    udp_streams.insert(conn.stream_id, udp);
                }
                _ => {
                    let _ = egress
                        .send(WispMessage::Binary(encode_close(
                            conn.stream_id,
                            close_reason::INVALID_INFO,
                        )))
                        .await;
                }
            }
        }
        WispPacket::Data(data) => {
            return handle_data(
                data.stream_id,
                data.payload,
                streams,
                udp_streams,
                tunnels,
                caps,
                None,
                ctx,
                egress,
                tcp_events,
            )
            .await;
        }
        WispPacket::Continue(_) => {}
        WispPacket::Close(close) => {
            if close.stream_id == 0 {
                return Err(ServerError::ProtocolViolation(
                    "stream_id 0 reserved for control channel",
                ));
            }
            if tunnels.contains(close.stream_id) {
                tunnels.on_close(close.stream_id);
            } else if let Some(slot) = streams.remove(close.stream_id) {
                drop_slot(slot);
                caps.release(close.stream_id);
            } else if let Some(udp) = udp_streams.remove(&close.stream_id) {
                let _ = udp.try_send(UdpStreamMsg::Close);
                udp.abort();
                caps.release(close.stream_id);
            }
        }
        WispPacket::Info(_) => {
            return Err(ServerError::ProtocolViolation(
                "repeat INFO after handshake",
            ));
        }
        WispPacket::Fin(fin) => {
            if !negotiated.tcp_half_close {
                return Err(ServerError::ProtocolViolation(
                    "FIN without negotiated TCP half-close",
                ));
            }
            if fin.stream_id == 0 {
                return Err(ServerError::ProtocolViolation(
                    "stream_id 0 reserved for control channel",
                ));
            }
            if udp_streams.contains_key(&fin.stream_id) {
                return Err(ServerError::ProtocolViolation("FIN on a UDP stream"));
            }
            if tunnels.contains(fin.stream_id) {
                return Err(ServerError::ProtocolViolation("FIN on an IP tunnel"));
            }
            let Some(slot) = streams.get_mut(fin.stream_id) else {
                return Ok(());
            };
            let outcome = if slot.client_fin {
                WriteOutcome::DropStream(close_reason::UNKNOWN)
            } else {
                slot.client_fin = true;
                shutdown_upstream_write(slot).await
            };
            if let WriteOutcome::DropStream(reason) = outcome {
                return close_tcp_stream(fin.stream_id, reason, streams, caps, egress).await;
            }
            return release_finished(fin.stream_id, streams, caps, egress).await;
        }
        WispPacket::Tunnel(tunnel) => {
            let taken =
                streams.contains(tunnel.stream_id) || udp_streams.contains_key(&tunnel.stream_id);
            return tunnels
                .on_tunnel(tunnel.stream_id, tunnel.capsules, taken, ctx, egress)
                .await;
        }
    }
    Ok(())
}

pub(crate) async fn flush_dirty(
    dirty: &mut Vec<u32>,
    streams: &mut StreamTable,
    caps: &mut StreamCaps,
    ctx: &ServerContext,
    egress: &EgressSender,
    tcp_events: &mpsc::Sender<TcpEvent>,
) -> Result<(), ServerError> {
    for stream_id in dirty.drain(..) {
        let Some(slot) = streams.get_mut(stream_id) else {
            continue;
        };
        match flush_batch(slot, stream_id, ctx, egress, tcp_events) {
            WriteOutcome::DropStream(reason) => {
                close_tcp_stream(stream_id, reason, streams, caps, egress).await?;
            }
            WriteOutcome::SendContinue(credit) => {
                egress
                    .send(WispMessage::Binary(encode_continue(stream_id, credit)))
                    .await
                    .map_err(|()| ServerError::ClientClosed)?;
            }
            WriteOutcome::Ok | WriteOutcome::Deferred { .. } => {}
        }
    }
    Ok(())
}

pub(crate) async fn close_tcp_stream(
    stream_id: u32,
    reason: u8,
    streams: &mut StreamTable,
    caps: &mut StreamCaps,
    egress: &EgressSender,
) -> Result<(), ServerError> {
    egress
        .send(WispMessage::Binary(encode_close(stream_id, reason)))
        .await
        .map_err(|()| ServerError::ClientClosed)?;
    if let Some(slot) = streams.remove(stream_id) {
        drop_slot(slot);
    }
    caps.release(stream_id);
    Ok(())
}

pub(crate) async fn finish_upstream_read(
    stream_id: u32,
    streams: &mut StreamTable,
    caps: &mut StreamCaps,
    egress: &EgressSender,
) -> Result<(), ServerError> {
    egress
        .send(WispMessage::Binary(encode_fin(stream_id)))
        .await
        .map_err(|()| ServerError::ClientClosed)?;
    release_finished(stream_id, streams, caps, egress).await
}

pub(crate) async fn release_finished(
    stream_id: u32,
    streams: &mut StreamTable,
    caps: &mut StreamCaps,
    egress: &EgressSender,
) -> Result<(), ServerError> {
    if streams
        .get_mut(stream_id)
        .is_some_and(|slot| slot.finished())
    {
        return close_tcp_stream(stream_id, close_reason::VOLUNTARY, streams, caps, egress).await;
    }
    Ok(())
}
