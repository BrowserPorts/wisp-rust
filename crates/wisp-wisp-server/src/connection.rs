//! Per-connection Wisp driver. Each accepted connection becomes one
//! [`serve_connection`] call dispatching Wisp v1 or v2 framing, multiplexed
//! TCP/UDP streams, IP tunnels, and `WISP_PROXY_CONTROL`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use futures::{FutureExt, Sink, Stream, StreamExt};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Instant;
use wisp_dos::is_control_message_allowed;
use wisp_tun::Binding;
use wisp_wisp::{close_reason, encode_close, encode_continue, packet_type, parse_packet};

use crate::context::{
    build_per_minute_limiter, idle_limit, DirectLimiter, ServerContext, ServerError, StreamCaps,
};
use crate::egress::{spawn_egress_writer, WispMessage};
use crate::handshake::{resolve_wisp_version, run_handshake, ResolvedVersion};
use crate::mux::{
    close_tcp_stream, finish_upstream_read, flush_dirty, handle_data, handle_packet,
    release_finished, UdpStreams,
};
use crate::proxy_control::{handle_proxy_control_text, proxy_control_error_frame};
use crate::stream::{
    activate_writer, drop_slot, finish_writer_idle, StreamTable, TcpEvent, TcpStreamState,
    WriteOutcome,
};
use crate::tunnel::{TunnelEvent, Tunnels};

/// How long teardown waits for the egress writer to flush queued frames.
const EGRESS_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// Drive a single Wisp conversation over a duplex message stream.
pub async fn serve_connection<TxErr, RxErr, Tx, Rx>(
    outgoing: Tx,
    mut incoming: Rx,
    ctx: ServerContext,
) -> Result<(), ServerError>
where
    Tx: Sink<WispMessage, Error = TxErr> + Unpin + Send + 'static,
    Rx: Stream<Item = Result<WispMessage, RxErr>> + Unpin + Send,
    TxErr: std::fmt::Display + Send + 'static,
    RxErr: std::fmt::Display + Send,
{
    let proxy_control_active =
        ctx.server_options.proxy_control_enabled && ctx.proxy_controller.is_some();

    let control_handlers = ctx
        .server_options
        .max_concurrent_proxy_control_handlers
        .max(1);
    let (control_egress_tx, control_egress_rx) =
        mpsc::channel::<String>(control_handlers.saturating_add(8).min(4096));
    let control_concurrency = Arc::new(Semaphore::new(control_handlers));

    let write_timeout = idle_limit(&ctx.options);
    let max_queue_bytes =
        usize::try_from(ctx.options.max_egress_queue_bytes).unwrap_or(u32::MAX as usize);
    let mut egress_handle =
        spawn_egress_writer(outgoing, max_queue_bytes, write_timeout, control_egress_rx);
    let egress_tx = egress_handle.sender.clone();

    let resolved_version =
        resolve_wisp_version(ctx.server_options.wisp_version, ctx.client_advertises_v2);
    let tunnel_info = ctx
        .tunnels
        .as_ref()
        .map(|service| service.config().server_info(Binding::WebSocket));

    let Some(negotiated) = run_handshake(
        &mut incoming,
        &ctx,
        &egress_tx,
        proxy_control_active,
        resolved_version,
        tunnel_info.as_ref(),
    )
    .await?
    else {
        return Ok(());
    };

    let mut streams = StreamTable::new();
    let mut udp_streams: UdpStreams = HashMap::new();
    let mut caps = StreamCaps::new(&ctx.server_options);
    let (stream_done_tx, mut stream_done_rx) = mpsc::channel::<(u32, u64)>(256);
    let (tcp_events_tx, mut tcp_events_rx) = mpsc::channel::<TcpEvent>(256);
    let (tunnel_events_tx, mut tunnel_events_rx) = mpsc::channel::<TunnelEvent>(64);
    let mut tunnels = Tunnels::new(ctx.tunnels.clone(), negotiated.ip_tunnel, tunnel_events_tx);

    if let Some(controller) = ctx.proxy_controller.as_ref() {
        controller.bind_ip_budget(ctx.client_ip.clone(), ctx.dos_store.clone());
    }
    let binary_packet_limiter: Option<DirectLimiter> = build_per_minute_limiter(
        ctx.server_options
            .max_binary_packets_per_connection_per_minute,
    );
    let mut serve_err: Option<ServerError> = None;

    let idle = idle_limit(&ctx.options);
    let inspection_limit = Duration::from_millis(
        ctx.options
            .protocol_inspection_timeout_ms
            .unwrap_or(10_000)
            .max(1),
    );
    let mut inspection_deadlines: VecDeque<(Instant, u32, u64)> = VecDeque::new();
    let mut armed_inspection: Option<Instant> = None;
    let inspection_timer = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(inspection_timer);

    let mut heard_from_client = resolved_version == ResolvedVersion::V2;
    let mut last_inbound = Instant::now();
    let first_deadline = if heard_from_client {
        idle
    } else {
        Duration::from_millis(ctx.server_options.handshake_timeout_ms.max(1))
    };
    let idle_timer = tokio::time::sleep(first_deadline);
    tokio::pin!(idle_timer);

    let mut parked: Option<WispMessage> = None;
    let cancelled = ctx.cancel.cancelled();
    tokio::pin!(cancelled);
    let writer_gone = egress_handle.done.cancelled();
    tokio::pin!(writer_gone);
    let mut dirty: Vec<u32> = Vec::new();
    let mut ready: Option<WispMessage> = None;
    let mut burst = 0_u32;

    loop {
        let ingress_open = ctx.ingress.has_room();
        if !ingress_open {
            if let Some(m) = ready.take() {
                parked = Some(m);
            }
        }
        let msg = if let Some(m) = ready.take() {
            m
        } else {
            burst = 0;
            if let Err(e) = flush_dirty(
                &mut dirty,
                &mut streams,
                &mut caps,
                &ctx,
                &egress_tx,
                &tcp_events_tx,
            )
            .await
            {
                serve_err = Some(e);
                break;
            }
            while let Some(&(_, id, gen)) = inspection_deadlines.front() {
                if streams
                    .get_gen_mut(id, gen)
                    .is_some_and(|slot| slot.inspection_pending())
                {
                    break;
                }
                inspection_deadlines.pop_front();
            }
            let has_inspection = if let Some(&(deadline, _, _)) = inspection_deadlines.front() {
                if armed_inspection != Some(deadline) {
                    inspection_timer.as_mut().reset(deadline);
                    armed_inspection = Some(deadline);
                }
                true
            } else {
                armed_inspection = None;
                false
            };

            tokio::select! {
                biased;
                _ = &mut cancelled => break,
                _ = &mut writer_gone => break,
                _ = &mut inspection_timer, if has_inspection => {
                    if let Some((_, stream_id, generation)) = inspection_deadlines.pop_front() {
                        armed_inspection = None;
                        let pending = streams
                            .get_gen_mut(stream_id, generation)
                            .is_some_and(|slot| slot.inspection_pending());
                        if pending {
                            if let Some(rejections) = ctx.reject_log.admit() {
                                tracing::warn!(
                                    stream_id,
                                    rejections,
                                    "wisp tcp protocol inspection timed out"
                                );
                            }
                            if close_tcp_stream(
                                stream_id,
                                close_reason::TRANSFER_TIMEOUT,
                                &mut streams,
                                &mut caps,
                                &egress_tx,
                            )
                            .await
                            .is_err()
                            {
                                serve_err = Some(ServerError::ClientClosed);
                                break;
                            }
                        }
                    }
                    continue;
                }
                _ = &mut idle_timer => {
                    let now = Instant::now();
                    if !heard_from_client {
                        tracing::debug!(client_ip = %ctx.client_ip, "wisp: closing connection: no first frame");
                        break;
                    }
                    let quiet_until = last_inbound + idle;
                    if now >= quiet_until
                        && streams.is_empty()
                        && udp_streams.is_empty()
                        && tunnels.is_empty()
                    {
                        tracing::debug!(client_ip = %ctx.client_ip, "wisp: closing idle connection");
                        break;
                    }
                    let next = if now < quiet_until {
                        quiet_until
                    } else {
                        now + (idle / 4).max(Duration::from_millis(1))
                    };
                    idle_timer.as_mut().reset(next);
                    continue;
                }
                ev = tcp_events_rx.recv() => {
                    match ev {
                        Some(TcpEvent::Ready { stream_id, generation, write, reader, gate }) => {
                            if let Some(slot) = streams.get_gen_mut(stream_id, generation) {
                                let inspecting = slot.inspected(&ctx);
                                slot.set_gate(gate, inspecting);
                                if let WriteOutcome::DropStream(reason) = activate_writer(
                                    slot,
                                    write,
                                    reader,
                                    stream_id,
                                    &ctx,
                                    &egress_tx,
                                    &tcp_events_tx,
                                )
                                .await
                                {
                                    if egress_tx
                                        .send(WispMessage::Binary(encode_close(stream_id, reason)))
                                        .await
                                        .is_err()
                                    {
                                        serve_err = Some(ServerError::ClientClosed);
                                        break;
                                    }
                                    if let Some(slot) = streams.remove(stream_id) {
                                        drop_slot(slot);
                                    }
                                    caps.release(stream_id);
                                } else if negotiated.stream_open_confirmation
                                    && egress_tx
                                        .send(WispMessage::Binary(encode_continue(
                                            stream_id,
                                            ctx.server_options.buffer_size,
                                        )))
                                        .await
                                        .is_err()
                                {
                                    serve_err = Some(ServerError::ClientClosed);
                                    break;
                                } else {
                                    slot.confirm_open();
                                    if slot.inspection_pending() {
                                        inspection_deadlines.push_back((
                                            Instant::now() + inspection_limit,
                                            stream_id,
                                            generation,
                                        ));
                                    }
                                    if slot.upstream_eof
                                        && finish_upstream_read(stream_id, &mut streams, &mut caps, &egress_tx)
                                            .await
                                            .is_err()
                                    {
                                        serve_err = Some(ServerError::ClientClosed);
                                        break;
                                    }
                                }
                            } else {
                                drop(write);
                                reader.abort();
                            }
                        }
                        Some(TcpEvent::WriterIdle { stream_id, generation, write, rx }) => {
                            if let Some(slot) = streams.get_gen_mut(stream_id, generation) {
                                match finish_writer_idle(
                                    slot,
                                    write,
                                    rx,
                                    stream_id,
                                    &ctx,
                                    &egress_tx,
                                    &tcp_events_tx,
                                )
                                .await
                                {
                                    WriteOutcome::DropStream(reason) => {
                                        if close_tcp_stream(
                                            stream_id,
                                            reason,
                                            &mut streams,
                                            &mut caps,
                                            &egress_tx,
                                        )
                                        .await
                                        .is_err()
                                        {
                                            serve_err = Some(ServerError::ClientClosed);
                                            break;
                                        }
                                    }
                                    WriteOutcome::SendContinue(credit) => {
                                        if egress_tx
                                            .send(WispMessage::Binary(encode_continue(
                                                stream_id, credit,
                                            )))
                                            .await
                                            .is_err()
                                        {
                                            serve_err = Some(ServerError::ClientClosed);
                                            break;
                                        }
                                    }
                                    WriteOutcome::Ok | WriteOutcome::Deferred { .. } => {}
                                }
                                if release_finished(stream_id, &mut streams, &mut caps, &egress_tx)
                                    .await
                                    .is_err()
                                {
                                    serve_err = Some(ServerError::ClientClosed);
                                    break;
                                }
                            }
                        }
                        Some(TcpEvent::Failed { stream_id, generation })
                        | Some(TcpEvent::ReaderDone { stream_id, generation })
                        | Some(TcpEvent::WriterDone { stream_id, generation }) => {
                            if let Some(slot) = streams.remove_gen(stream_id, generation) {
                                drop_slot(slot);
                                caps.release_gen(stream_id, generation);
                            }
                        }
                        Some(TcpEvent::ReadEof { stream_id, generation }) => {
                            let Some(slot) = streams.get_gen_mut(stream_id, generation) else {
                                continue;
                            };
                            slot.upstream_eof = true;
                            if matches!(slot.state, TcpStreamState::Live { .. })
                                && finish_upstream_read(stream_id, &mut streams, &mut caps, &egress_tx)
                                    .await
                                    .is_err()
                            {
                                serve_err = Some(ServerError::ClientClosed);
                                break;
                            }
                        }
                        Some(TcpEvent::WriteShut { stream_id, generation }) => {
                            let Some(slot) = streams.get_gen_mut(stream_id, generation) else {
                                continue;
                            };
                            slot.write_shut = true;
                            if release_finished(stream_id, &mut streams, &mut caps, &egress_tx)
                                .await
                                .is_err()
                            {
                                serve_err = Some(ServerError::ClientClosed);
                                break;
                            }
                        }
                        None => {}
                    }
                    continue;
                }
                Some(ev) = tunnel_events_rx.recv() => {
                    if tunnels.on_event(ev, &egress_tx).await.is_err() {
                        serve_err = Some(ServerError::ClientClosed);
                        break;
                    }
                    continue;
                }
                done = stream_done_rx.recv() => {
                    if let Some((stream_id, generation)) = done {
                        if udp_streams
                            .get(&stream_id)
                            .is_some_and(|udp| udp.generation == generation)
                        {
                            udp_streams.remove(&stream_id);
                            caps.release_gen(stream_id, generation);
                        }
                    }
                    continue;
                }
                _ = std::future::ready(()), if ingress_open && parked.is_some() => {
                    match parked.take() {
                        Some(m) => m,
                        None => continue,
                    }
                }
                _ = ctx.ingress.room(), if !ingress_open => continue,
                recv = incoming.next(), if parked.is_none() => match recv {
                    Some(Ok(m)) => {
                        heard_from_client = true;
                        last_inbound = Instant::now();
                        if !ingress_open {
                            parked = Some(m);
                            continue;
                        }
                        m
                    }
                    Some(Err(e)) => {
                        serve_err = Some(ServerError::transport(e));
                        break;
                    }
                    None => break,
                },
            }
        };
        let is_data = matches!(
            &msg,
            WispMessage::Binary(frame) if frame.len() >= 5 && frame[0] == packet_type::DATA
        );
        if !is_data {
            if let Err(e) = flush_dirty(
                &mut dirty,
                &mut streams,
                &mut caps,
                &ctx,
                &egress_tx,
                &tcp_events_tx,
            )
            .await
            {
                serve_err = Some(e);
                break;
            }
        }
        match msg {
            WispMessage::Binary(frame) => {
                if frame.len() as u64 > ctx.server_options.max_binary_frame_bytes as u64 {
                    let _ = egress_tx
                        .send(WispMessage::Binary(encode_close(
                            0,
                            close_reason::CLIENT_ERROR,
                        )))
                        .await;
                    break;
                }
                if let Some(lim) = binary_packet_limiter.as_ref() {
                    if lim.check().is_err() {
                        tracing::warn!(
                            "wisp: closing connection: per-conn binary parse rate exceeded",
                        );
                        let _ = egress_tx
                            .send(WispMessage::Binary(encode_close(
                                0,
                                close_reason::CONN_THROTTLED,
                            )))
                            .await;
                        break;
                    }
                }
                if frame.len() >= 5 && frame[0] == packet_type::DATA {
                    let stream_id = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]);
                    if let Err(e) = handle_data(
                        stream_id,
                        frame.slice(5..),
                        &mut streams,
                        &mut udp_streams,
                        &tunnels,
                        &mut caps,
                        Some(&mut dirty),
                        &ctx,
                        &egress_tx,
                        &tcp_events_tx,
                    )
                    .await
                    {
                        let _ = egress_tx
                            .send(WispMessage::Binary(encode_close(
                                0,
                                close_reason::CLIENT_ERROR,
                            )))
                            .await;
                        serve_err = Some(e);
                        break;
                    }
                    if burst < 64 && parked.is_none() {
                        burst += 1;
                        match incoming.next().now_or_never() {
                            Some(Some(Ok(m))) => {
                                last_inbound = Instant::now();
                                ready = Some(m);
                            }
                            Some(Some(Err(e))) => {
                                let _ = flush_dirty(
                                    &mut dirty,
                                    &mut streams,
                                    &mut caps,
                                    &ctx,
                                    &egress_tx,
                                    &tcp_events_tx,
                                )
                                .await;
                                serve_err = Some(ServerError::transport(e));
                                break;
                            }
                            Some(None) => {
                                let _ = flush_dirty(
                                    &mut dirty,
                                    &mut streams,
                                    &mut caps,
                                    &ctx,
                                    &egress_tx,
                                    &tcp_events_tx,
                                )
                                .await;
                                break;
                            }
                            None => {}
                        }
                    }
                    continue;
                }
                let packet = match parse_packet(frame) {
                    Ok(p) => p,
                    Err(e) => {
                        serve_err = Some(e.into());
                        break;
                    }
                };
                if let Err(e) = handle_packet(
                    packet,
                    &mut streams,
                    &mut udp_streams,
                    &mut tunnels,
                    &mut caps,
                    &ctx,
                    &negotiated,
                    &egress_tx,
                    &stream_done_tx,
                    &tcp_events_tx,
                )
                .await
                {
                    let _ = egress_tx
                        .send(WispMessage::Binary(encode_close(
                            0,
                            close_reason::CLIENT_ERROR,
                        )))
                        .await;
                    serve_err = Some(e);
                    break;
                }
            }
            WispMessage::Text(text) => {
                if text.len() as u64 > ctx.server_options.max_text_frame_bytes as u64 {
                    let _ = egress_tx
                        .send(WispMessage::Binary(encode_close(
                            0,
                            close_reason::CLIENT_ERROR,
                        )))
                        .await;
                    break;
                }
                if !negotiated.proxy_control {
                    continue;
                }
                let Some(controller) = ctx.proxy_controller.as_ref() else {
                    continue;
                };
                if !is_control_message_allowed(
                    &ctx.client_ip,
                    &ctx.conn_dos,
                    &ctx.options,
                    &ctx.dos_store,
                ) {
                    tracing::warn!("wisp: closing connection: proxy_control rate exceeded");
                    let _ = egress_tx
                        .send(WispMessage::Binary(encode_close(
                            0,
                            close_reason::CONN_THROTTLED,
                        )))
                        .await;
                    break;
                }
                let sem_permit = match control_concurrency.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::info!(
                            "wisp: dropping proxy_control text frame: in-flight cap reached",
                        );
                        if let Err(mpsc::error::TrySendError::Full(_)) =
                            control_egress_tx.try_send(proxy_control_error_frame("busy"))
                        {
                            tracing::info!(
                                "wisp: dropping proxy_control busy NACK: control egress saturated",
                            );
                        }
                        continue;
                    }
                };
                let controller = controller.clone();
                let cancel = ctx.cancel.clone();
                let ctl_tx = control_egress_tx.clone();
                tokio::spawn(async move {
                    let _permit = sem_permit;
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {}
                        res = handle_proxy_control_text(&controller, &text) => {
                            if let Some(reply) = res {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {}
                                    _ = ctl_tx.send(reply) => {}
                                }
                            }
                        }
                    }
                });
            }
        }
    }
    drop(stream_done_tx);
    drop(tcp_events_tx);
    tunnels.detach_all();
    for (_, slot) in streams.drain() {
        drop_slot(slot);
    }
    for (_, udp) in udp_streams.drain() {
        udp.abort();
    }
    ctx.cancel.cancel();
    drop(egress_tx);
    drop(control_egress_tx);
    egress_handle.stop.cancel();
    match tokio::time::timeout(EGRESS_FLUSH_TIMEOUT, &mut egress_handle.task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(sink_err))) => {
            if serve_err.is_none() {
                serve_err = Some(sink_err);
            }
        }
        Ok(Err(_join_err)) => {}
        Err(_elapsed) => egress_handle.task.abort(),
    }
    if let Some(e) = serve_err {
        return Err(e);
    }
    Ok(())
}
