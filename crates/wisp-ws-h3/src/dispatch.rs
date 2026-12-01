//! Dispatch a resolved H3 extended-CONNECT `:protocol = websocket` request.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures::Stream;
use h3::error::StreamError;
use h3::quic::BidiStream as H3BidiStream;
use h3::server::RequestStream;
use http::{Response, StatusCode};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use tracing::{debug, warn};
use wisp_iphash::hash_client_ip_keyed;
use wisp_quic_msquic::adapter::MsQuicConnection;
use wisp_reports::{emit_report, ConnectionContext, ReportErrorType, ReportInput, Transport};
pub use wisp_wisp_server::frontend::{
    should_echo_wisp_v2, WsConnectionView as H3WsConnectionView, WsServeContext as H3WsContext,
};
use wisp_wisp_server::{serve_connection, ServerError, WispMessage};

use crate::frame::{
    encode_close, encode_data_into, encode_pong, Decoder, FrameError, InboundFrame, OP_BINARY,
    OP_TEXT,
};

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;
const WRITER_BATCH_CAPACITY: usize = 64;
const WRITER_BATCH_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum H3WsError {
    #[error("send 200 response failed")]
    SendResponse(#[source] StreamError),
    #[error("wisp serve_connection error")]
    Wisp(#[from] ServerError),
}

/// Concrete type alias for the bidi stream we get from h3 over msquic.
pub type MsQuicBidi = <MsQuicConnection as h3::quic::OpenStreams<Bytes>>::BidiStream;

/// Send 200, set up the WS pumps, and drive [`serve_connection`] until
/// either side closes.
pub async fn serve_h3_websocket(
    mut request_stream: RequestStream<MsQuicBidi, Bytes>,
    client_ip: String,
    ctx: H3WsContext,
    view: H3WsConnectionView,
    client_advertises_v2: bool,
) -> Result<(), H3WsError> {
    let client_hash = hash_client_ip_keyed(Some(&client_ip));
    if ctx.ip_bans.is_banned(client_hash.as_deref()) {
        debug!(client_ip = %client_ip, "h3 ws: rejecting: banned IP hash");
        emit_report(
            ReportErrorType::IpHashBanned,
            ReportInput {
                context: Some(ConnectionContext {
                    client_ip: Some(client_ip),
                    client_ip_hash: client_hash,
                    transport: Some(Transport::Ws),
                    origin: None,
                }),
                transport_close_code: Some(403),
                ..Default::default()
            },
        );
        let forbidden = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(())
            .expect("static 403 response");
        request_stream
            .send_response(forbidden)
            .await
            .map_err(H3WsError::SendResponse)?;
        let _ = request_stream.finish().await;
        return Ok(());
    }

    let mut response = Response::builder().status(StatusCode::OK);
    if should_echo_wisp_v2(client_advertises_v2, &view) {
        response = response.header("sec-websocket-protocol", "wisp-v2");
    }
    let resp = response.body(()).expect("static 200 response");
    request_stream
        .send_response(resp)
        .await
        .map_err(H3WsError::SendResponse)?;

    let (send_half, recv_half) = request_stream.split();

    let (incoming_tx, incoming_rx) = mpsc::channel::<Result<WispMessage, RecvErr>>(64);
    let (wisp_tx, wisp_rx) = mpsc::channel::<WispMessage>(64);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<ControlFrame>(8);

    let reader_ctrl = ctrl_tx.clone();
    let max_frame_payload = usize::try_from(
        view.server_options
            .max_binary_frame_bytes
            .max(view.server_options.max_text_frame_bytes),
    )
    .unwrap_or(usize::MAX);
    let reader_handle = tokio::spawn(async move {
        run_reader(recv_half, incoming_tx, reader_ctrl, max_frame_payload).await;
    });

    let writer_handle = tokio::spawn(async move {
        run_writer(send_half, wisp_rx, ctrl_rx).await;
    });

    let server_ctx = ctx.build_server_context(client_ip, client_hash, &view, client_advertises_v2);
    let sink = PollSender::new(wisp_tx);
    let stream = WispMessageStream { rx: incoming_rx };

    let result = serve_connection(sink, stream, server_ctx).await;

    let _ = ctrl_tx
        .send(ControlFrame::Close {
            code: CLOSE_NORMAL,
            reason: Bytes::new(),
        })
        .await;
    drop(ctrl_tx);
    let _ = writer_handle.await;
    reader_handle.abort();

    result.map_err(H3WsError::Wisp)
}

#[derive(Debug)]
pub struct RecvErr(String);

impl std::fmt::Display for RecvErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

async fn run_reader(
    mut recv: RequestStream<<MsQuicBidi as H3BidiStream<Bytes>>::RecvStream, Bytes>,
    incoming_tx: mpsc::Sender<Result<WispMessage, RecvErr>>,
    ctrl_tx: mpsc::Sender<ControlFrame>,
    max_frame_payload: usize,
) {
    let mut decoder = Decoder::with_max_payload(max_frame_payload);
    loop {
        match recv.recv_data().await {
            Ok(Some(mut buf)) => {
                while buf.has_remaining() {
                    let chunk = buf.chunk();
                    let n = chunk.len();
                    decoder.push(chunk);
                    buf.advance(n);
                }
            }
            Ok(None) => {
                debug!("h3 ws: peer half-closed recv stream");
                let _ = incoming_tx.send(Err(RecvErr("client closed".into()))).await;
                return;
            }
            Err(e) => {
                debug!(error = ?e, "h3 ws: recv_data error");
                let _ = incoming_tx.send(Err(RecvErr(format!("recv: {e:?}")))).await;
                return;
            }
        }
        loop {
            match decoder.next_frame() {
                Ok(Some(InboundFrame::Binary(b))) => {
                    if incoming_tx.send(Ok(WispMessage::Binary(b))).await.is_err() {
                        return;
                    }
                }
                Ok(Some(InboundFrame::Text(s))) => {
                    if incoming_tx.send(Ok(WispMessage::Text(s))).await.is_err() {
                        return;
                    }
                }
                Ok(Some(InboundFrame::Ping(p))) => {
                    if ctrl_tx
                        .send(ControlFrame::Pong { payload: p })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(Some(InboundFrame::Pong)) => {}
                Ok(Some(InboundFrame::Close { payload })) => {
                    let (code, reason) = if payload.len() >= 2 {
                        (
                            u16::from_be_bytes([payload[0], payload[1]]),
                            payload.slice(2..),
                        )
                    } else {
                        (CLOSE_NORMAL, Bytes::new())
                    };
                    let _ = ctrl_tx.send(ControlFrame::Close { code, reason }).await;
                    let _ = incoming_tx.send(Err(RecvErr("client close".into()))).await;
                    return;
                }
                Ok(None) => break,
                Err(e) => {
                    warn!(error = %e, "h3 ws: frame decode error");
                    let code = if matches!(e, FrameError::PayloadTooLarge(_)) {
                        CLOSE_MESSAGE_TOO_BIG
                    } else {
                        CLOSE_PROTOCOL_ERROR
                    };
                    let _ = ctrl_tx
                        .send(ControlFrame::Close {
                            code,
                            reason: Bytes::from_static(b"frame error"),
                        })
                        .await;
                    let _ = incoming_tx.send(Err(RecvErr(format!("decode: {e}")))).await;
                    return;
                }
            }
        }
    }
}

#[derive(Debug)]
enum ControlFrame {
    Pong { payload: Bytes },
    Close { code: u16, reason: Bytes },
}

async fn drain_batched_messages(
    send: &mut RequestStream<<MsQuicBidi as H3BidiStream<Bytes>>::SendStream, Bytes>,
    out: &mut BytesMut,
    first: WispMessage,
    wisp_rx: &mut mpsc::Receiver<WispMessage>,
) -> bool {
    out.clear();
    encode_message_into(out, first);
    let mut count = 1;
    while count < WRITER_BATCH_CAPACITY && out.len() < WRITER_BATCH_BYTES {
        match wisp_rx.try_recv() {
            Ok(msg) => {
                encode_message_into(out, msg);
                count += 1;
            }
            Err(_) => break,
        }
    }
    send.send_data(out.split().freeze()).await.is_ok()
}

async fn run_writer(
    mut send: RequestStream<<MsQuicBidi as H3BidiStream<Bytes>>::SendStream, Bytes>,
    mut wisp_rx: mpsc::Receiver<WispMessage>,
    mut ctrl_rx: mpsc::Receiver<ControlFrame>,
) {
    let mut out = BytesMut::with_capacity(64 * 1024);
    loop {
        tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(ControlFrame::Pong { payload }) => {
                        let frame = encode_pong(&payload);
                        if send.send_data(frame).await.is_err() {
                            return;
                        }
                    }
                    Some(ControlFrame::Close { code, reason }) => {
                        let frame = encode_close(code, &reason);
                        let _ = send.send_data(frame).await;
                        let _ = send.finish().await;
                        return;
                    }
                    None => {
                        while let Some(msg) = wisp_rx.recv().await {
                            if !drain_batched_messages(&mut send, &mut out, msg, &mut wisp_rx).await {
                                break;
                            }
                        }
                        let _ = send.finish().await;
                        return;
                    }
                }
            }
            data = wisp_rx.recv() => {
                match data {
                    Some(msg) => {
                        if !drain_batched_messages(&mut send, &mut out, msg, &mut wisp_rx).await {
                            return;
                        }
                    }
                    None => {
                        let _ = send.finish().await;
                        return;
                    }
                }
            }
        }
    }
}

fn encode_message_into(out: &mut BytesMut, msg: WispMessage) {
    match msg {
        WispMessage::Binary(b) => encode_data_into(out, OP_BINARY, &b),
        WispMessage::Text(s) => encode_data_into(out, OP_TEXT, s.as_bytes()),
    }
}

/// `Stream<Item = Result<WispMessage, RecvErr>>` over an mpsc receiver.
struct WispMessageStream {
    rx: mpsc::Receiver<Result<WispMessage, RecvErr>>,
}

impl Stream for WispMessageStream {
    type Item = Result<WispMessage, RecvErr>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}
