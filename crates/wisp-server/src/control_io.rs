//! WebTransport control bidi stream framing adapters.

use std::future::poll_fn;
use std::marker::PhantomData;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use h3::quic::{RecvStream as _, SendStreamUnframed as _};
use wisp_quic_msquic::adapter::MsQuicConnection;

use crate::handshake::{ControlIo, ControlIoError};

pub(crate) const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

pub(crate) type WtBidiRecv = <h3_webtransport::stream::BidiStream<
    <MsQuicConnection as h3::quic::OpenStreams<Bytes>>::BidiStream,
    Bytes,
> as h3::quic::BidiStream<Bytes>>::RecvStream;

pub(crate) type WtBidiSend = <h3_webtransport::stream::BidiStream<
    <MsQuicConnection as h3::quic::OpenStreams<Bytes>>::BidiStream,
    Bytes,
> as h3::quic::BidiStream<Bytes>>::SendStream;

pub(crate) fn drain_buf(dst: &mut BytesMut, mut buf: impl Buf) {
    while buf.has_remaining() {
        let slice = buf.chunk();
        let len = slice.len();
        dst.extend_from_slice(slice);
        buf.advance(len);
    }
}

async fn read_length_prefixed_frame<B, E, F>(
    rx_buf: &mut BytesMut,
    mut poll_chunk: F,
) -> Result<Bytes, ControlIoError>
where
    B: Buf,
    E: std::fmt::Debug,
    F: FnMut(&mut Context<'_>) -> Poll<Result<Option<B>, E>>,
{
    loop {
        if rx_buf.len() >= 4 {
            let len = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]) as usize;
            if len > MAX_CONTROL_FRAME_BYTES {
                return Err(ControlIoError::Io(format!(
                    "control frame length {len} exceeds cap {MAX_CONTROL_FRAME_BYTES}"
                )));
            }
            if rx_buf.len() >= 4 + len {
                let _ = rx_buf.split_to(4);
                return Ok(rx_buf.split_to(len).freeze());
            }
        }
        let chunk = poll_fn(&mut poll_chunk)
            .await
            .map_err(|e| ControlIoError::Io(format!("{e:?}")))?;
        match chunk {
            Some(buf) => drain_buf(rx_buf, buf),
            None => return Err(ControlIoError::Closed),
        }
    }
}

/// Wraps the first bidi stream of a WT session as the wisp-wt control bidi.
pub(crate) struct WtControlIo<C, B>
where
    C: h3::quic::Connection<B>,
    B: Buf,
{
    bidi: h3_webtransport::stream::BidiStream<C::BidiStream, B>,
    rx_buf: BytesMut,
}

impl<C, B> WtControlIo<C, B>
where
    C: h3::quic::Connection<B>,
    B: Buf,
{
    pub(crate) fn new(bidi: h3_webtransport::stream::BidiStream<C::BidiStream, B>) -> Self {
        Self {
            bidi,
            rx_buf: BytesMut::with_capacity(4096),
        }
    }

    pub(crate) fn into_inner(
        self,
    ) -> (
        h3_webtransport::stream::BidiStream<C::BidiStream, B>,
        BytesMut,
    ) {
        (self.bidi, self.rx_buf)
    }
}

#[async_trait::async_trait]
impl<C> ControlIo for WtControlIo<C, Bytes>
where
    C: h3::quic::Connection<Bytes> + Send,
    C::BidiStream: h3::quic::SendStreamUnframed<Bytes> + Send,
{
    async fn read_frame(&mut self) -> Result<Bytes, ControlIoError> {
        let (bidi, rx_buf) = (&mut self.bidi, &mut self.rx_buf);
        read_length_prefixed_frame(rx_buf, |cx| bidi.poll_data(cx)).await
    }

    async fn write_frame(&mut self, frame: Bytes) -> Result<(), ControlIoError> {
        let mut remaining = frame;
        while remaining.has_remaining() {
            let n = poll_fn(|cx| self.bidi.poll_send(cx, &mut remaining))
                .await
                .map_err(|e| ControlIoError::Io(format!("{e:?}")))?;
            if n == 0 {
                return Err(ControlIoError::Io("zero-byte write".into()));
            }
        }
        Ok(())
    }
}

pub(crate) struct WtControlReader<C, B>
where
    C: h3::quic::Connection<B>,
    B: Buf,
{
    recv: WtBidiRecv,
    rx_buf: BytesMut,
    _phantom: PhantomData<(C, B)>,
}

impl WtControlReader<MsQuicConnection, Bytes> {
    pub(crate) fn new(recv: WtBidiRecv, rx_buf: BytesMut) -> Self {
        Self {
            recv,
            rx_buf,
            _phantom: PhantomData,
        }
    }
}

#[async_trait::async_trait]
impl ControlIo for WtControlReader<MsQuicConnection, Bytes> {
    async fn read_frame(&mut self) -> Result<Bytes, ControlIoError> {
        let (recv, rx_buf) = (&mut self.recv, &mut self.rx_buf);
        read_length_prefixed_frame(rx_buf, |cx| recv.poll_data(cx)).await
    }

    async fn write_frame(&mut self, _frame: Bytes) -> Result<(), ControlIoError> {
        Err(ControlIoError::Io(
            "WtControlReader is read-only; writes are routed through BridgeSink".into(),
        ))
    }
}
