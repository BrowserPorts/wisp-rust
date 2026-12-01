use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{Sink, SinkExt};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use wisp_wisp::packet_type;

use crate::budget::{BudgetCharge, Budgets};
use crate::context::ServerError;

/// `future` under a time limit, like [`tokio::time::timeout`], but the timer
/// is only made when the first poll does not finish. A write to a client that
/// is keeping up finishes at once, so the relay path builds no timer per frame.
pub(crate) async fn within<F: std::future::Future>(
    limit: Duration,
    future: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    tokio::pin!(future);
    if let std::task::Poll::Ready(output) = futures::poll!(future.as_mut()) {
        return Ok(output);
    }
    tokio::time::timeout(limit, future).await
}

/// Tagged WS-frame envelope. The transport layer preserves the binary/text
/// distinction so the server can route text frames to WISP_PROXY_CONTROL while
/// keeping binary on the Wisp codec path.
#[derive(Debug, Clone)]
pub enum WispMessage {
    Binary(Bytes),
    Text(String),
}

impl WispMessage {
    pub fn binary(b: Bytes) -> Self {
        WispMessage::Binary(b)
    }

    pub fn text(s: String) -> Self {
        WispMessage::Text(s)
    }
}

pub(crate) struct BudgetedMessage {
    pub(crate) message: WispMessage,
    pub(crate) permit: EgressPermit,
}

/// A queued frame's share of the connection's egress queue and, for DATA,
/// of the process byte budget. Released once the frame is flushed.
pub(crate) struct EgressPermit {
    _queue: OwnedSemaphorePermit,
    _process: Option<BudgetCharge>,
}

/// Runs when the egress writer ends, however it ends.
struct WriterExit {
    budget: Arc<Semaphore>,
    done: CancellationToken,
}

impl Drop for WriterExit {
    fn drop(&mut self) {
        self.budget.close();
        self.done.cancel();
    }
}

#[derive(Clone)]
pub(crate) struct EgressSender {
    tx: mpsc::Sender<BudgetedMessage>,
    flow_tx: mpsc::Sender<BudgetedMessage>,
    budget: Arc<Semaphore>,
    max_bytes: u32,
    process: Budgets,
}

impl EgressSender {
    pub(crate) fn new(
        tx: mpsc::Sender<BudgetedMessage>,
        flow_tx: mpsc::Sender<BudgetedMessage>,
        max_bytes: usize,
    ) -> Self {
        let max_bytes = max_bytes.clamp(1, Semaphore::MAX_PERMITS.min(u32::MAX as usize));
        Self {
            tx,
            flow_tx,
            budget: Arc::new(Semaphore::new(max_bytes)),
            max_bytes: max_bytes as u32,
            process: Budgets::process_only(),
        }
    }

    /// Upstream DATA counts against the process budget too; flow control and
    /// close frames are small and must never wait behind other connections.
    fn process_cost(message: &WispMessage) -> Option<usize> {
        match message {
            WispMessage::Binary(bytes) if bytes.first() == Some(&packet_type::DATA) => {
                Some(bytes.len())
            }
            _ => None,
        }
    }

    /// Whether [`Self::room`] would resolve at once: two atomic loads, so a
    /// reader with room skips building the wait.
    pub(crate) fn has_room(&self) -> bool {
        self.budget.available_permits() > 0 && self.process.has_room()
    }

    /// Resolves once the queue is not full and the process budget has room,
    /// so a reader waits here before it reads more from its upstream. Fails
    /// once the writer is gone.
    pub(crate) async fn room(&self) -> Result<(), ()> {
        if self.budget.available_permits() == 0 {
            drop(self.budget.acquire().await.map_err(|_| ())?);
        }
        self.process.room().await;
        Ok(())
    }

    fn channel(&self, message: &WispMessage) -> &mpsc::Sender<BudgetedMessage> {
        match message {
            WispMessage::Binary(bytes) if bytes.first() == Some(&packet_type::CONTINUE) => {
                &self.flow_tx
            }
            _ => &self.tx,
        }
    }

    fn message_cost(message: &WispMessage) -> Option<u32> {
        let bytes = match message {
            WispMessage::Binary(bytes) => bytes.len(),
            WispMessage::Text(text) => text.len(),
        };
        u32::try_from(bytes.max(1)).ok()
    }

    pub(crate) async fn send(&self, message: WispMessage) -> Result<(), ()> {
        // A frame larger than the whole queue waits for the queue to empty
        // instead of waiting forever.
        let permits = Self::message_cost(&message).ok_or(())?.min(self.max_bytes);
        let queue = self
            .budget
            .clone()
            .acquire_many_owned(permits)
            .await
            .map_err(|_| ())?;
        let process = match Self::process_cost(&message) {
            Some(bytes) => {
                self.process.room().await;
                Some(self.process.charge(bytes))
            }
            None => None,
        };
        let permit = EgressPermit {
            _queue: queue,
            _process: process,
        };
        self.channel(&message)
            .send(BudgetedMessage { message, permit })
            .await
            .map_err(|_| ())
    }

    /// Queues `message` only if the queue and the process budget have room
    /// now. IP tunnel packets go this way: one that does not fit is dropped,
    /// as a congested link drops it, and never holds up the tunnel.
    pub(crate) fn try_send(&self, message: WispMessage) -> Result<(), ()> {
        let permits = Self::message_cost(&message).ok_or(())?.min(self.max_bytes);
        let queue = self
            .budget
            .clone()
            .try_acquire_many_owned(permits)
            .map_err(|_| ())?;
        let process = match Self::process_cost(&message) {
            Some(bytes) if self.process.has_room() => Some(self.process.charge(bytes)),
            Some(_) => return Err(()),
            None => None,
        };
        let permit = EgressPermit {
            _queue: queue,
            _process: process,
        };
        self.channel(&message)
            .try_send(BudgetedMessage { message, permit })
            .map_err(|_| ())
    }
}

pub(crate) struct EgressHandle {
    pub(crate) sender: EgressSender,
    pub(crate) stop: CancellationToken,
    pub(crate) done: CancellationToken,
    pub(crate) task: JoinHandle<Result<(), ServerError>>,
}

pub(crate) fn spawn_egress_writer<TxErr, Tx>(
    mut outgoing: Tx,
    max_queue_bytes: usize,
    write_timeout: Duration,
    mut control_rx: mpsc::Receiver<String>,
) -> EgressHandle
where
    Tx: Sink<WispMessage, Error = TxErr> + Unpin + Send + 'static,
    TxErr: std::fmt::Display + Send + 'static,
{
    let (egress_raw_tx, mut egress_rx) = mpsc::channel::<BudgetedMessage>(4096);
    let (flow_egress_tx, mut flow_egress_rx) = mpsc::channel::<BudgetedMessage>(512);
    let sender = EgressSender::new(egress_raw_tx, flow_egress_tx, max_queue_bytes);

    let stop = CancellationToken::new();
    let writer_stop = stop.clone();
    let done = CancellationToken::new();
    let writer_done = done.clone();
    let budget = sender.budget.clone();

    let task = tokio::spawn(async move {
        let _exit = WriterExit {
            budget,
            done: writer_done,
        };
        let mut main_closed = false;
        let mut flow_closed = false;
        let mut ctl_closed = false;
        let mut stopping = false;
        let mut batch: Vec<(WispMessage, Option<EgressPermit>)> = Vec::with_capacity(64);
        let mut flushed_permits: Vec<EgressPermit> = Vec::with_capacity(64);
        let stop_fut = writer_stop.cancelled();
        tokio::pin!(stop_fut);
        while !(main_closed && flow_closed && ctl_closed) {
            let first = if stopping {
                if let Ok(t) = control_rx.try_recv() {
                    Some((WispMessage::Text(t), None))
                } else if let Ok(m) = flow_egress_rx.try_recv() {
                    Some((m.message, Some(m.permit)))
                } else if let Ok(m) = egress_rx.try_recv() {
                    Some((m.message, Some(m.permit)))
                } else {
                    break;
                }
            } else {
                tokio::select! {
                    biased;
                    _ = &mut stop_fut => { stopping = true; continue; }
                    text = control_rx.recv(), if !ctl_closed => match text {
                        Some(t) => Some((WispMessage::Text(t), None)),
                        None => { ctl_closed = true; continue; }
                    },
                    msg = flow_egress_rx.recv(), if !flow_closed => match msg {
                        Some(m) => Some((m.message, Some(m.permit))),
                        None => { flow_closed = true; continue; }
                    },
                    msg = egress_rx.recv(), if !main_closed => match msg {
                        Some(m) => Some((m.message, Some(m.permit))),
                        None => { main_closed = true; continue; }
                    },
                }
            };
            let Some(m) = first else { continue };
            batch.push(m);
            if !ctl_closed {
                while batch.len() < 64 {
                    match control_rx.try_recv() {
                        Ok(t) => batch.push((WispMessage::Text(t), None)),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            ctl_closed = true;
                            break;
                        }
                    }
                }
            }
            while batch.len() < 64 {
                match flow_egress_rx.try_recv() {
                    Ok(m) => batch.push((m.message, Some(m.permit))),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow_closed = true;
                        break;
                    }
                }
            }
            while batch.len() < 64 {
                match egress_rx.try_recv() {
                    Ok(m) => batch.push((m.message, Some(m.permit))),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        main_closed = true;
                        break;
                    }
                }
            }
            for (m, permit) in batch.drain(..) {
                match within(write_timeout, outgoing.feed(m)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(ServerError::transport(e)),
                    Err(_) => return Err(ServerError::transport("client write timed out")),
                }
                if let Some(permit) = permit {
                    flushed_permits.push(permit);
                }
            }
            match within(write_timeout, outgoing.flush()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(ServerError::transport(e)),
                Err(_) => return Err(ServerError::transport("client write timed out")),
            }
            flushed_permits.clear();
        }
        match tokio::time::timeout(write_timeout, outgoing.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(ServerError::transport(e)),
            Err(_) => return Err(ServerError::transport("client write timed out")),
        }
        Ok(())
    });

    EgressHandle {
        sender,
        stop,
        done,
        task,
    }
}
