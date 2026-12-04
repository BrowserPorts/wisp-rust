//! Thread-per-core shared-nothing epoll Wisp worker (zero `unsafe`).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::fd::{IntoRawFd, RawFd};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tracing::{debug, warn};
use wisp_config::WispVersion;
use wisp_dos::{is_dns_resolution_allowed, is_tcp_stream_open_allowed};
use wisp_proxy::{interleave_families, NormalizedHost};
use wisp_wisp::{
    close_reason, encode_info, extension_id, packet_type, parse_extensions_capped, stream_type,
    ExtensionEntry, DEFAULT_MAX_EXTENSION_ENTRIES, DEFAULT_MAX_HOST_BYTES,
};
use wisp_wisp_server::ServerContext;

use super::sys::{
    close_abort, close_fd, connect_nonblock, drain_pipe, errno, monotonic_ms, recv_into_slice,
    recv_into_vec, send_raw, sendv_slices, set_nodelay, set_nonblock, shutdown_write, so_error,
    splice_raw, tcp_outq, tcp_socket_nonblock, udp_socket_nonblock, would_block, Epoll, EventFd,
    SplicePipe, EV_ERR, EV_ET, EV_HUP, EV_IN, EV_OUT, EV_RDHUP, NO_FD,
};
use super::ws::{
    parse_frame_hdr, push_wisp_close, push_wisp_continue, push_wisp_data_header, push_wisp_fin,
    push_ws_frame, unmask_in_place, write_ws_hdr, FrameErr, OP_BIN, OP_CLOSE, OP_CONT, OP_PING,
    OP_PONG, OP_TEXT,
};

const NONE: u32 = u32::MAX;
const NO_MARK: usize = usize::MAX;

const TOKEN_WAKE: u64 = 0;
const KIND_CLIENT: u64 = 1;
const KIND_TCP: u64 = 2;
const KIND_UDP: u64 = 3;

const RBUF_INIT: usize = 32 * 1024;
const RBUF_MAX: usize = 256 * 1024;
const OBUF_INIT: usize = 32 * 1024;
const OBUF_HIGH_WATER: usize = 512 * 1024;
const OBUF_HARD_LIMIT: usize = 4 * 1024 * 1024;
const COPY_CHUNK: usize = 65_530;
const SPLICE_THRESHOLD: usize = 16 * 1024;
const SPLICE_CHUNK: usize = 256 * 1024;
const PEND_LOW: usize = 256 * 1024;
const HOLD_HIGH: usize = 4 * 1024 * 1024;
const HOLD_LOW: usize = 1024 * 1024;
const STREAM_WIN_SINGLE: u64 = 4 * 1024 * 1024;
const STREAM_WIN_MULTI: u64 = 1024 * 1024;
const CREDIT_PING_GAP_MS: u64 = 1;
const IOV_BATCH: usize = 64;
const UP_TARGETS: usize = 32;
const UP_MAX: usize = 1024;
const UDP_RECV_MAX: usize = 65_507;
const CLIENT_READ_BUDGET: usize = 8;
const TARGET_READ_BUDGET: usize = 8;
const SPLICE_BUDGET: usize = 8;
const SWEEP_INTERVAL_MS: u64 = 100;
const MAX_DIAL_ADDRS: usize = 8;
const EPOLL_EVENTS_CAP: usize = 256;

#[inline(always)]
fn tok(kind: u64, idx: u32, gen: u32) -> u64 {
    ((kind & 0x3) << 62) | (((gen as u64) & 0x3FFF_FFFF) << 32) | (idx as u64)
}

#[inline(always)]
fn untok(t: u64) -> (u64, u32, u32) {
    (t >> 62, t as u32, ((t >> 32) & 0x3FFF_FFFF) as u32)
}

pub struct IncomingConn {
    pub tcp: std::net::TcpStream,
    pub prefix: Bytes,
    pub ctx: ServerContext,
    pub done_tx: oneshot::Sender<()>,
}

struct DnsReply {
    target_idx: u32,
    target_gen: u32,
    is_udp: bool,
    addrs: Result<Vec<SocketAddr>, u8>,
}

pub struct WorkerInbox {
    pub incoming: Mutex<Vec<IncomingConn>>,
    dns: Mutex<Vec<DnsReply>>,
    pub wake: EventFd,
}

impl WorkerInbox {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            incoming: Mutex::new(Vec::new()),
            dns: Mutex::new(Vec::new()),
            wake: EventFd::new()?,
        })
    }

    pub fn push_conn(&self, conn: IncomingConn) {
        self.incoming
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(conn);
        self.wake.signal();
    }

    fn push_dns(&self, reply: DnsReply) {
        self.dns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(reply);
        self.wake.signal();
    }
}

struct Slab<T> {
    slots: Vec<(u32, Option<T>)>,
    free: Vec<u32>,
}

impl<T> Slab<T> {
    fn new(cap: usize) -> Self {
        Self {
            slots: Vec::with_capacity(cap),
            free: Vec::new(),
        }
    }

    #[inline]
    fn insert(&mut self, value: T) -> (u32, u32) {
        if let Some(idx) = self.free.pop() {
            let slot = &mut self.slots[idx as usize];
            slot.1 = Some(value);
            (idx, slot.0)
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push((1, Some(value)));
            (idx, 1)
        }
    }

    #[inline]
    fn get_mut(&mut self, idx: u32, gen: u32) -> Option<&mut T> {
        match self.slots.get_mut(idx as usize) {
            Some((g, Some(v))) if (*g & 0x3FFF_FFFF) == (gen & 0x3FFF_FFFF) => Some(v),
            _ => None,
        }
    }

    #[inline]
    fn at_mut(&mut self, idx: u32) -> &mut T {
        self.slots[idx as usize].1.as_mut().expect("live slab slot")
    }

    #[inline]
    fn is_live(&self, idx: u32) -> bool {
        self.slots.get(idx as usize).is_some_and(|s| s.1.is_some())
    }

    #[inline]
    fn gen(&self, idx: u32) -> u32 {
        self.slots[idx as usize].0
    }

    #[inline]
    fn remove(&mut self, idx: u32) -> Option<T> {
        let slot = self.slots.get_mut(idx as usize)?;
        let val = slot.1.take()?;
        slot.0 = slot.0.wrapping_add(1) & 0x3FFF_FFFF;
        if slot.0 == 0 {
            slot.0 = 1;
        }
        self.free.push(idx);
        Some(val)
    }

    #[inline]
    fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetState {
    Resolving,
    Connecting,
    Live,
}

struct TcpTarget {
    fd: RawFd,
    client_idx: u32,
    client_gen: u32,
    sid: u32,
    state: TargetState,
    addrs: Vec<SocketAddr>,
    addr_pos: usize,
    pend: Vec<u8>,
    phead: usize,
    pend_pkts: VecDeque<u32>,
    pend_front_off: usize,
    written_since_grant: u32,
    allow: u32,
    pace_allow: u32,
    credit: u32,
    since: u32,
    next_need: u32,
    grant_epoch: u64,
    up_pkts: u32,
    up_bytes: u64,
    granted_once: bool,
    over_hold: bool,
    parked: bool,
    bulk: bool,
    small_reply: bool,
    client_fin: bool,
    write_shut: bool,
    upstream_eof: bool,
    replied_since_write: bool,
    last_activity_ms: u64,
    connect_deadline_ms: u64,
    host_key: Option<(String, u16)>,
}

impl TcpTarget {
    #[inline(always)]
    fn pend_len(&self) -> usize {
        self.pend.len() - self.phead
    }

    #[inline(always)]
    fn held_packets(&self) -> u32 {
        self.pend_pkts.len() as u32
    }

    #[inline]
    fn push_pend_pkt(&mut self, bytes: &[u8]) {
        self.pend.extend_from_slice(bytes);
        self.pend_pkts.push_back(bytes.len() as u32);
    }

    #[inline]
    fn consume_pend_bytes(&mut self, mut n: usize) -> u32 {
        self.phead += n;
        let mut drained = 0u32;
        while n > 0 {
            let Some(&front_len) = self.pend_pkts.front() else {
                self.pend_front_off = 0;
                break;
            };
            let rem_in_front = (front_len as usize).saturating_sub(self.pend_front_off);
            if n >= rem_in_front {
                n -= rem_in_front;
                self.pend_pkts.pop_front();
                self.pend_front_off = 0;
                drained += 1;
            } else {
                self.pend_front_off += n;
                break;
            }
        }
        self.compact_pend();
        drained
    }

    #[inline]
    fn compact_pend(&mut self) {
        if self.phead == self.pend.len() {
            if self.pend.capacity() > 2 * 1024 * 1024 {
                self.pend = Vec::new();
            } else {
                self.pend.clear();
            }
            self.phead = 0;
            self.pend_front_off = 0;
            self.pend_pkts.clear();
        } else if self.phead >= 16 * 1024 && self.phead * 2 >= self.pend.len() {
            let rem = self.pend.len() - self.phead;
            self.pend.copy_within(self.phead.., 0);
            self.pend.truncate(rem);
            self.phead = 0;
        }
    }
}

struct UdpTarget {
    fd: RawFd,
    client_idx: u32,
    client_gen: u32,
    sid: u32,
    connected: bool,
    pend: Vec<Vec<u8>>,
    last_activity_ms: u64,
    host_key: Option<(String, u16)>,
}

struct Client {
    fd: RawFd,
    rbuf: Vec<u8>,
    rhead: usize,
    rtail: usize,
    obuf: Vec<u8>,
    ohead: usize,
    pipe: Option<SplicePipe>,
    splice_disabled: bool,
    splice_at: usize,
    splice_pending: usize,
    frag_opcode: u8,
    frag_buf: Vec<u8>,
    wblock: bool,
    dirty: bool,
    in_ready: bool,
    in_read_ready: bool,
    hpaused: bool,
    over_hold_streams: u32,
    ping_seq: u64,
    ping_out: u64,
    ping_sent_ms: u64,
    ping_needed: bool,
    ping_urgent: bool,
    rdhup: bool,
    closing: bool,
    fast_tcp: [u32; 256],
    extra_tcp: HashMap<u32, u32>,
    udp_streams: HashMap<u32, u32>,
    total_streams: u32,
    host_counts: HashMap<(String, u16), u32>,
    blocked_targets: VecDeque<(u32, u32)>,
    handshake_done: bool,
    neg_udp: bool,
    neg_half_close: bool,
    neg_open_confirm: bool,
    meter_tcp: bool,
    buffer_size: u32,
    continue_threshold: u32,
    max_binary_frame: usize,
    max_pending_packets: u32,
    max_pending_bytes: usize,
    max_egress_bytes: usize,
    stream_limit_total: u32,
    stream_limit_per_host: Option<u32>,
    idle_timeout_ms: u64,
    stream_idle_timeout_ms: Option<u64>,
    connect_timeout_ms: u64,
    handshake_deadline_ms: u64,
    last_activity_ms: u64,
    last_rx_ms: u64,
    keepalive_ping_ms: u64,
    ctx: ServerContext,
    _done_tx: oneshot::Sender<()>,
}

impl Client {
    #[inline(always)]
    fn obuf_pending(&self) -> usize {
        (self.obuf.len() - self.ohead) + self.splice_pending
    }

    #[inline(always)]
    fn get_tcp(&self, sid: u32) -> Option<u32> {
        let idx = if (sid as usize) < 256 {
            self.fast_tcp[sid as usize]
        } else {
            self.extra_tcp.get(&sid).copied().unwrap_or(NONE)
        };
        if idx == NONE {
            None
        } else {
            Some(idx)
        }
    }

    #[inline(always)]
    fn insert_tcp(&mut self, sid: u32, ti: u32) {
        if (sid as usize) < 256 {
            self.fast_tcp[sid as usize] = ti;
        } else {
            self.extra_tcp.insert(sid, ti);
        }
    }

    #[inline(always)]
    fn remove_tcp(&mut self, sid: u32) -> Option<u32> {
        if (sid as usize) < 256 {
            let prev = std::mem::replace(&mut self.fast_tcp[sid as usize], NONE);
            if prev == NONE {
                None
            } else {
                Some(prev)
            }
        } else {
            self.extra_tcp.remove(&sid)
        }
    }

    #[inline]
    fn has_stream(&self, sid: u32) -> bool {
        self.get_tcp(sid).is_some() || self.udp_streams.contains_key(&sid)
    }

    #[inline]
    fn compact_obuf(&mut self) {
        if self.ohead == 0 {
            return;
        }
        if self.ohead == self.obuf.len() {
            if self.obuf.capacity() > 2 * 1024 * 1024 {
                self.obuf = Vec::with_capacity(OBUF_INIT);
            } else {
                self.obuf.clear();
            }
            self.ohead = 0;
            if self.splice_at != NO_MARK {
                self.splice_at = 0;
            }
        } else if self.ohead >= 16 * 1024 && self.ohead * 2 >= self.obuf.len() {
            let rem = self.obuf.len() - self.ohead;
            self.obuf.copy_within(self.ohead.., 0);
            self.obuf.truncate(rem);
            if self.splice_at != NO_MARK {
                self.splice_at -= self.ohead;
            }
            self.ohead = 0;
        }
    }

    #[inline]
    fn ensure_pipe(&mut self) -> Option<(RawFd, RawFd, usize)> {
        if self.splice_disabled {
            return None;
        }
        if self.pipe.is_none() {
            match SplicePipe::new() {
                Some(p) => self.pipe = Some(p),
                None => {
                    self.splice_disabled = true;
                    return None;
                }
            }
        }
        self.pipe.as_ref().map(|p| (p.rfd, p.wfd, p.cap))
    }

    fn release_host_key(&mut self, key: Option<(String, u16)>) {
        self.total_streams = self.total_streams.saturating_sub(1);
        if let Some(k) = key {
            if let Some(cnt) = self.host_counts.get_mut(&k) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.host_counts.remove(&k);
                }
            }
        }
    }
}

struct UploadBucket {
    ti: u32,
    spans: Vec<(usize, usize)>,
}

pub struct Worker {
    ep: Epoll,
    inbox: Arc<WorkerInbox>,
    rt: Handle,
    clients: Slab<Client>,
    targets: Slab<TcpTarget>,
    udps: Slab<UdpTarget>,
    dirty: Vec<u32>,
    ready_clients: Vec<u32>,
    read_ready_clients: Vec<u32>,
    up_tis: [u32; UP_TARGETS],
    up_buckets: Vec<UploadBucket>,
    up_n: usize,
    up_total: usize,
    now_ms: u64,
    last_sweep_ms: u64,
}

impl Worker {
    pub fn run(inbox: Arc<WorkerInbox>, rt: Handle) {
        let ep = match Epoll::new() {
            Ok(ep) => ep,
            Err(e) => {
                warn!(error = %e, "ws-epoll: epoll_create1 failed");
                return;
            }
        };
        if let Err(e) = ep.add(inbox.wake.raw(), TOKEN_WAKE, EV_IN) {
            warn!(error = %e, "ws-epoll: register wake eventfd failed");
            return;
        }
        let now = monotonic_ms();
        let mut worker = Self {
            ep,
            inbox,
            rt,
            clients: Slab::new(64),
            targets: Slab::new(256),
            udps: Slab::new(32),
            dirty: Vec::with_capacity(64),
            ready_clients: Vec::with_capacity(32),
            read_ready_clients: Vec::with_capacity(32),
            up_tis: [NONE; UP_TARGETS],
            up_buckets: Vec::with_capacity(UP_TARGETS),
            up_n: 0,
            up_total: 0,
            now_ms: now,
            last_sweep_ms: now,
        };
        worker.event_loop();
    }

    fn event_loop(&mut self) {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EPOLL_EVENTS_CAP];
        let mut incoming_tmp: Vec<IncomingConn> = Vec::with_capacity(16);
        let mut dns_tmp: Vec<DnsReply> = Vec::with_capacity(16);
        let mut ready_tmp: Vec<u32> = Vec::with_capacity(32);
        let mut read_tmp: Vec<u32> = Vec::with_capacity(32);

        loop {
            let has_pending = !self.ready_clients.is_empty()
                || !self.read_ready_clients.is_empty()
                || !self.dirty.is_empty();
            let timeout = if has_pending {
                0
            } else if self.clients.len() == 0 {
                -1
            } else {
                100
            };
            let n = self.ep.wait(&mut events, timeout);
            self.now_ms = monotonic_ms();

            for ev in &events[..n] {
                let token = ev.u64;
                let mask = ev.events;

                if token == TOKEN_WAKE {
                    self.inbox.wake.drain();
                    let had_work = self.drain_inboxes(&mut incoming_tmp, &mut dns_tmp);
                    if !had_work {
                        self.sweep();
                    }
                    continue;
                }

                let (kind, idx, gen) = untok(token);
                match kind {
                    KIND_CLIENT => self.on_client_event(idx, gen, mask),
                    KIND_TCP => self.on_tcp_event(idx, gen, mask),
                    KIND_UDP => self.on_udp_event(idx, gen, mask),
                    _ => {}
                }
            }

            if !self.ready_clients.is_empty() {
                std::mem::swap(&mut self.ready_clients, &mut ready_tmp);
                for ci in ready_tmp.drain(..) {
                    if self.clients.is_live(ci) {
                        self.clients.at_mut(ci).in_ready = false;
                        self.resume_blocked_targets(ci);
                    }
                }
            }

            if !self.read_ready_clients.is_empty() {
                std::mem::swap(&mut self.read_ready_clients, &mut read_tmp);
                for ci in read_tmp.drain(..) {
                    if self.clients.is_live(ci) {
                        self.clients.at_mut(ci).in_read_ready = false;
                        self.read_client(ci);
                    }
                }
            }

            self.flush_dirty_clients();

            if self.now_ms.saturating_sub(self.last_sweep_ms) >= SWEEP_INTERVAL_MS {
                self.last_sweep_ms = self.now_ms;
                self.sweep();
                self.flush_dirty_clients();
            }
        }
    }

    fn drain_inboxes(
        &mut self,
        incoming_tmp: &mut Vec<IncomingConn>,
        dns_tmp: &mut Vec<DnsReply>,
    ) -> bool {
        let mut had_work = false;
        {
            let mut guard = self
                .inbox
                .incoming
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::swap(&mut *guard, incoming_tmp);
        }
        if !incoming_tmp.is_empty() {
            had_work = true;
            for conn in incoming_tmp.drain(..) {
                self.adopt_client(conn);
            }
        }

        {
            let mut guard = self.inbox.dns.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::swap(&mut *guard, dns_tmp);
        }
        if !dns_tmp.is_empty() {
            had_work = true;
            for reply in dns_tmp.drain(..) {
                self.on_dns_reply(reply);
            }
        }
        had_work
    }

    fn adopt_client(&mut self, conn: IncomingConn) {
        let fd = conn.tcp.into_raw_fd();
        if set_nonblock(fd).is_err() {
            close_fd(fd);
            return;
        }
        set_nodelay(fd);

        let opts = &conn.ctx.options;
        let sopts = &conn.ctx.server_options;
        let is_v2 = match sopts.wisp_version {
            WispVersion::V1 => false,
            WispVersion::V2 => true,
            WispVersion::Auto => conn.ctx.client_advertises_v2,
        };

        let mut rbuf = vec![0u8; RBUF_INIT.max(conn.prefix.len() + 4096)];
        let rtail = conn.prefix.len();
        if rtail > 0 {
            rbuf[..rtail].copy_from_slice(&conn.prefix);
        }

        let mut obuf = Vec::with_capacity(OBUF_INIT);
        if is_v2 {
            let mut exts = Vec::with_capacity(3);
            exts.push(ExtensionEntry {
                id: extension_id::STREAM_OPEN_CONFIRMATION,
                payload: Bytes::new(),
            });
            exts.push(ExtensionEntry {
                id: extension_id::TCP_HALF_CLOSE,
                payload: Bytes::new(),
            });
            if sopts.allow_udp_streams {
                exts.push(ExtensionEntry {
                    id: extension_id::UDP,
                    payload: Bytes::new(),
                });
            }
            let info = encode_info(2, 0, &exts);
            push_ws_frame(&mut obuf, OP_BIN, &info);
        } else {
            push_wisp_continue(&mut obuf, 0, sopts.buffer_size);
        }

        let idle_timeout_ms = opts.idle_timeout_ms.unwrap_or(120_000).max(1);
        let stream_idle_timeout_ms = opts.stream_idle_timeout_ms.filter(|&ms| ms > 0);
        let connect_timeout_ms = opts.connect_timeout_ms.unwrap_or(10_000).max(1);
        let handshake_deadline_ms = self.now_ms + sopts.handshake_timeout_ms.max(1);

        let client = Client {
            fd,
            rbuf,
            rhead: 0,
            rtail,
            obuf,
            ohead: 0,
            pipe: None,
            splice_disabled: false,
            splice_at: NO_MARK,
            splice_pending: 0,
            frag_opcode: 0,
            frag_buf: Vec::new(),
            wblock: false,
            dirty: false,
            in_ready: false,
            in_read_ready: false,
            hpaused: false,
            over_hold_streams: 0,
            ping_seq: 1,
            ping_out: 0,
            ping_sent_ms: 0,
            ping_needed: false,
            ping_urgent: false,
            rdhup: false,
            closing: false,
            fast_tcp: [NONE; 256],
            extra_tcp: HashMap::new(),
            udp_streams: HashMap::new(),
            total_streams: 0,
            host_counts: HashMap::new(),
            blocked_targets: VecDeque::new(),
            handshake_done: !is_v2,
            neg_udp: !is_v2 && sopts.allow_udp_streams,
            neg_half_close: false,
            neg_open_confirm: false,
            meter_tcp: conn.ctx.tcp_byte_limiter.is_active(),
            buffer_size: sopts.buffer_size,
            continue_threshold: sopts.continue_threshold.max(1),
            max_binary_frame: sopts.max_binary_frame_bytes as usize,
            max_pending_packets: u32::try_from(opts.max_pending_packets_per_stream)
                .unwrap_or(512)
                .clamp(1, 4096),
            max_pending_bytes: usize::try_from(opts.max_pending_bytes_per_stream)
                .unwrap_or(16 * 1024 * 1024),
            max_egress_bytes: usize::try_from(opts.max_egress_queue_bytes)
                .unwrap_or(OBUF_HARD_LIMIT)
                .max(OBUF_HIGH_WATER),
            stream_limit_total: sopts.stream_limit_total,
            stream_limit_per_host: sopts.stream_limit_per_host,
            idle_timeout_ms,
            stream_idle_timeout_ms,
            connect_timeout_ms,
            handshake_deadline_ms,
            last_activity_ms: self.now_ms,
            last_rx_ms: self.now_ms,
            keepalive_ping_ms: 0,
            ctx: conn.ctx,
            _done_tx: conn.done_tx,
        };

        let (ci, cg) = self.clients.insert(client);
        if self
            .ep
            .add(
                fd,
                tok(KIND_CLIENT, ci, cg),
                EV_IN | EV_OUT | EV_RDHUP | EV_ET,
            )
            .is_err()
        {
            self.close_client(ci);
            return;
        }
        self.mark_dirty(ci);
        if rtail > 0 {
            self.process_client_frames(ci);
        }
    }

    #[inline(always)]
    fn mark_dirty(&mut self, ci: u32) {
        let c = self.clients.at_mut(ci);
        if !c.dirty {
            c.dirty = true;
            self.dirty.push(ci);
        }
    }

    #[inline(always)]
    fn mark_ready(&mut self, ci: u32) {
        let c = self.clients.at_mut(ci);
        if !c.in_ready {
            c.in_ready = true;
            self.ready_clients.push(ci);
        }
    }

    #[inline(always)]
    fn mark_read_ready(&mut self, ci: u32) {
        let c = self.clients.at_mut(ci);
        if !c.in_read_ready {
            c.in_read_ready = true;
            self.read_ready_clients.push(ci);
        }
    }

    fn on_client_event(&mut self, ci: u32, cg: u32, mask: u32) {
        if self.clients.get_mut(ci, cg).is_none() {
            return;
        }
        if mask & EV_ERR != 0 {
            self.close_client(ci);
            return;
        }
        if mask & EV_RDHUP != 0 {
            self.clients.at_mut(ci).rdhup = true;
        }
        if mask & EV_OUT != 0 {
            self.clients.at_mut(ci).wblock = false;
            self.flush_client(ci);
            if !self.clients.is_live(ci) {
                return;
            }
            self.resume_blocked_targets(ci);
            if !self.clients.is_live(ci) {
                return;
            }
        }
        if mask & (EV_IN | EV_RDHUP | EV_HUP) != 0 {
            self.read_client(ci);
        }
    }

    fn read_client(&mut self, ci: u32) {
        for iter in 0..CLIENT_READ_BUDGET {
            if !self.clients.is_live(ci) {
                return;
            }
            let (n, space) = {
                let c = self.clients.at_mut(ci);
                if c.closing || c.hpaused {
                    return;
                }
                if c.obuf_pending() >= c.max_egress_bytes {
                    return;
                }
                if c.rhead == c.rtail {
                    c.rhead = 0;
                    c.rtail = 0;
                } else {
                    let rem = c.rtail - c.rhead;
                    let free_tail = c.rbuf.len() - c.rtail;
                    if (c.rhead > 0 && rem <= 32 * 1024 && free_tail < c.rbuf.len() / 2)
                        || free_tail < 16 * 1024
                    {
                        if c.rhead > 0 {
                            c.rbuf.copy_within(c.rhead..c.rtail, 0);
                            c.rhead = 0;
                            c.rtail = rem;
                        }
                        let free = c.rbuf.len() - c.rtail;
                        if free < 16 * 1024 {
                            let cap_limit = (c.max_binary_frame + 16_384).max(RBUF_MAX);
                            let next_len = (c.rbuf.len() * 2).min(cap_limit);
                            if next_len > c.rbuf.len() {
                                c.rbuf.resize(next_len, 0);
                            } else if free == 0 {
                                self.close_client(ci);
                                return;
                            }
                        }
                    }
                }
                let space = c.rbuf.len() - c.rtail;
                let fd = c.fd;
                let n = recv_into_slice(fd, &mut c.rbuf[c.rtail..]);
                if n > 0 {
                    c.rtail += n as usize;
                    c.last_activity_ms = self.now_ms;
                    c.last_rx_ms = self.now_ms;
                    if c.keepalive_ping_ms != 0 {
                        c.keepalive_ping_ms = 0;
                    }
                }
                (n, space)
            };

            if n > 0 {
                let filled = (n as usize) == space;
                if filled {
                    let c = self.clients.at_mut(ci);
                    if c.rbuf.len() < RBUF_MAX {
                        let next_len = (c.rbuf.len() * 2).min(RBUF_MAX);
                        c.rbuf.resize(next_len, 0);
                    }
                }
                self.process_client_frames(ci);
                if !self.clients.is_live(ci) || self.clients.at_mut(ci).hpaused {
                    return;
                }
                if !filled {
                    if !self.clients.at_mut(ci).rdhup {
                        return;
                    }
                } else if iter + 1 == CLIENT_READ_BUDGET {
                    // Edge-triggered socket still has buffered data; continue next turn!
                    self.mark_read_ready(ci);
                    return;
                }
            } else if n == 0 {
                self.close_client(ci);
                return;
            } else {
                let e = errno();
                if would_block(e) {
                    if self.clients.at_mut(ci).rdhup {
                        self.close_client(ci);
                    }
                    return;
                }
                self.close_client(ci);
                return;
            }
        }
    }

    #[inline]
    fn stage_upload(&mut self, ci: u32, ti: u32, data_off: usize, data_len: usize) {
        let b = match self.up_tis[..self.up_n].iter().position(|&id| id == ti) {
            Some(b) => b,
            None => {
                if self.up_n == UP_TARGETS {
                    self.flush_all_uploads(ci);
                    if !self.clients.is_live(ci) {
                        return;
                    }
                }
                if self.up_n == self.up_buckets.len() {
                    self.up_buckets.push(UploadBucket {
                        ti,
                        spans: Vec::with_capacity(IOV_BATCH),
                    });
                } else {
                    self.up_buckets[self.up_n].ti = ti;
                    self.up_buckets[self.up_n].spans.clear();
                }
                let idx = self.up_n;
                self.up_tis[idx] = ti;
                self.up_n += 1;
                idx
            }
        };
        self.up_buckets[b].spans.push((data_off, data_len));
        self.up_total += 1;
        if self.up_buckets[b].spans.len() >= IOV_BATCH {
            self.flush_upload_bucket(ci, b);
        }
        if self.up_total >= UP_MAX {
            self.flush_all_uploads(ci);
        }
    }

    fn flush_upload_bucket(&mut self, ci: u32, b: usize) {
        let ti = self.up_buckets[b].ti;
        let mut spans = std::mem::take(&mut self.up_buckets[b].spans);
        self.up_total -= spans.len();
        if !spans.is_empty() {
            self.flush_upload_batch(ci, ti, &spans);
            spans.clear();
        }
        self.up_buckets[b].spans = spans;
    }

    fn flush_all_uploads(&mut self, ci: u32) {
        let n = self.up_n;
        for b in 0..n {
            if !self.up_buckets[b].spans.is_empty() {
                self.flush_upload_bucket(ci, b);
            }
        }
        self.up_n = 0;
        self.up_total = 0;
    }

    fn process_client_frames(&mut self, ci: u32) {
        loop {
            if !self.clients.is_live(ci) {
                self.up_n = 0;
                self.up_total = 0;
                return;
            }
            let mut fast_data: Option<(u32, usize, usize, bool)> = None;
            let (hdr, payload_start, payload_end, frag_empty) = {
                let c = self.clients.at_mut(ci);
                if c.closing {
                    break;
                }
                let avail = &c.rbuf[c.rhead..c.rtail];
                let hdr = match parse_frame_hdr(avail, c.max_binary_frame) {
                    Ok(Some(hdr)) => hdr,
                    Ok(None) => break,
                    Err(FrameErr::TooLarge) => {
                        if self.up_n > 0 {
                            self.flush_all_uploads(ci);
                        }
                        if self.clients.is_live(ci) {
                            let c = self.clients.at_mut(ci);
                            push_wisp_close(&mut c.obuf, 0, close_reason::CLIENT_ERROR);
                            self.mark_dirty(ci);
                            self.flush_client(ci);
                            self.close_client(ci);
                        }
                        return;
                    }
                    Err(FrameErr::Protocol) => {
                        if self.up_n > 0 {
                            self.flush_all_uploads(ci);
                        }
                        self.close_client(ci);
                        return;
                    }
                };
                let frame_total = hdr.hdr_len + hdr.payload_len;
                if c.rtail - c.rhead < frame_total {
                    if frame_total > c.rbuf.len() {
                        let max_bin = c.max_binary_frame;
                        if self.up_n > 0 {
                            self.flush_all_uploads(ci);
                        }
                        if !self.clients.is_live(ci) {
                            return;
                        }
                        let c = self.clients.at_mut(ci);
                        if c.rhead > 0 {
                            let rem = c.rtail - c.rhead;
                            c.rbuf.copy_within(c.rhead..c.rtail, 0);
                            c.rhead = 0;
                            c.rtail = rem;
                        }
                        let want = (frame_total + 16 * 1024).min(max_bin + 16 * 1024);
                        if c.rbuf.len() < want {
                            c.rbuf.resize(want, 0);
                        }
                    }
                    break;
                }
                let payload_start = c.rhead + hdr.hdr_len;
                let payload_end = payload_start + hdr.payload_len;
                c.rhead = payload_end;
                unmask_in_place(&mut c.rbuf[payload_start..payload_end], hdr.mask);
                let frag_empty = c.frag_buf.is_empty();
                if hdr.fin
                    && hdr.opcode == OP_BIN
                    && c.handshake_done
                    && frag_empty
                    && hdr.payload_len >= 5
                    && c.rbuf[payload_start] == packet_type::DATA
                {
                    let sid = u32::from_le_bytes([
                        c.rbuf[payload_start + 1],
                        c.rbuf[payload_start + 2],
                        c.rbuf[payload_start + 3],
                        c.rbuf[payload_start + 4],
                    ]);
                    fast_data = Some((sid, payload_start + 5, hdr.payload_len - 5, c.meter_tcp));
                }
                (hdr, payload_start, payload_end, frag_empty)
            };

            // FAST PATH: unfragmented binary Wisp DATA frame after handshake
            if let Some((sid, data_off, data_len, meter_tcp)) = fast_data {
                if sid == 0 {
                    if self.up_n > 0 {
                        self.flush_all_uploads(ci);
                    }
                    self.fail_client_protocol(ci);
                    return;
                }

                if meter_tcp
                    && !self
                        .clients
                        .at_mut(ci)
                        .ctx
                        .tcp_byte_limiter
                        .is_allowed(data_len as u64)
                {
                    if self.up_n > 0 {
                        self.flush_all_uploads(ci);
                    }
                    if let Some(ti) = self.clients.at_mut(ci).get_tcp(sid) {
                        self.close_tcp_target(ti, Some(close_reason::CONN_THROTTLED), false);
                    }
                    continue;
                }

                if let Some(ti) = self.clients.at_mut(ci).get_tcp(sid) {
                    let t = self.targets.at_mut(ti);
                    if t.client_fin {
                        if self.up_n > 0 {
                            self.flush_all_uploads(ci);
                        }
                        self.close_tcp_target(ti, Some(close_reason::UNKNOWN), false);
                        continue;
                    }
                    if t.state == TargetState::Live && t.pend_len() == 0 {
                        self.stage_upload(ci, ti, data_off, data_len);
                        continue;
                    }
                    if let Some(b) = self.up_tis[..self.up_n].iter().position(|&id| id == ti) {
                        if !self.up_buckets[b].spans.is_empty() {
                            self.flush_upload_bucket(ci, b);
                            if !self.targets.is_live(ti) || !self.clients.is_live(ci) {
                                continue;
                            }
                        }
                    }
                    self.queue_target_upload(ci, ti, data_off, data_len);
                    continue;
                }
                if let Some(&ui) = self.clients.at_mut(ci).udp_streams.get(&sid) {
                    if self.up_n > 0 {
                        self.flush_all_uploads(ci);
                    }
                    self.handle_udp_data(ci, ui, data_off, data_len);
                    continue;
                }
                continue;
            }

            if self.up_n > 0 {
                self.flush_all_uploads(ci);
                if !self.clients.is_live(ci) {
                    return;
                }
            }

            match hdr.opcode {
                OP_PING => {
                    let c = self.clients.at_mut(ci);
                    let mut p = [0u8; 125];
                    p[..hdr.payload_len].copy_from_slice(&c.rbuf[payload_start..payload_end]);
                    push_ws_frame(&mut c.obuf, OP_PONG, &p[..hdr.payload_len]);
                    self.mark_dirty(ci);
                    continue;
                }
                OP_PONG => {
                    if hdr.payload_len == 8 {
                        let seq = {
                            let c = self.clients.at_mut(ci);
                            let p = &c.rbuf[payload_start..payload_end];
                            u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
                        };
                        self.on_credit_pong(ci, seq);
                    }
                    continue;
                }
                OP_CLOSE => {
                    let c = self.clients.at_mut(ci);
                    let code_copy = if hdr.payload_len >= 2 {
                        [c.rbuf[payload_start], c.rbuf[payload_start + 1]]
                    } else {
                        [0x03, 0xE8]
                    };
                    push_ws_frame(&mut c.obuf, OP_CLOSE, &code_copy);
                    c.closing = true;
                    self.mark_dirty(ci);
                    self.flush_client(ci);
                    self.close_client(ci);
                    return;
                }
                OP_TEXT => {
                    if !hdr.fin {
                        let c = self.clients.at_mut(ci);
                        c.frag_opcode = OP_TEXT;
                        c.frag_buf.clear();
                    }
                    continue;
                }
                OP_BIN => {
                    if !hdr.fin {
                        let c = self.clients.at_mut(ci);
                        if !c.frag_buf.is_empty() || c.frag_opcode != 0 {
                            self.close_client(ci);
                            return;
                        }
                        c.frag_opcode = OP_BIN;
                        c.frag_buf
                            .extend_from_slice(&c.rbuf[payload_start..payload_end]);
                        continue;
                    }
                    if !frag_empty {
                        self.close_client(ci);
                        return;
                    }
                    self.handle_wisp_non_data(ci, payload_start, payload_end);
                }
                OP_CONT => {
                    let (done_bin, too_big) = {
                        let c = self.clients.at_mut(ci);
                        if c.frag_opcode == 0 {
                            self.close_client(ci);
                            return;
                        }
                        if c.frag_opcode == OP_TEXT {
                            if hdr.fin {
                                c.frag_opcode = 0;
                            }
                            (false, false)
                        } else if c.frag_buf.len() + hdr.payload_len > c.max_binary_frame {
                            (false, true)
                        } else {
                            c.frag_buf
                                .extend_from_slice(&c.rbuf[payload_start..payload_end]);
                            (hdr.fin, false)
                        }
                    };
                    if too_big {
                        self.fail_client_protocol(ci);
                        return;
                    }
                    if done_bin {
                        let msg = std::mem::take(&mut self.clients.at_mut(ci).frag_buf);
                        self.clients.at_mut(ci).frag_opcode = 0;
                        self.handle_assembled_wisp(ci, &msg);
                    }
                }
                _ => {
                    self.close_client(ci);
                    return;
                }
            }
        }

        if self.up_n > 0 {
            self.flush_all_uploads(ci);
        }
    }

    fn on_credit_pong(&mut self, ci: u32, seq: u64) {
        if !self.clients.is_live(ci) {
            return;
        }
        let matched = {
            let c = self.clients.at_mut(ci);
            if c.ping_out != 0 && seq == c.ping_out {
                c.ping_out = 0;
                true
            } else {
                false
            }
        };
        if !matched {
            return;
        }
        // Reconcile credit upper bounds for every TCP target whose latest
        // CONTINUE was queued before this PING, retiring dropped leftovers.
        let mut to_check = [NONE; 32];
        let mut check_n = 0usize;
        let fast = self.clients.at_mut(ci).fast_tcp;
        for ti in fast {
            if ti != NONE && self.targets.is_live(ti) {
                let t = self.targets.at_mut(ti);
                if t.grant_epoch != 0 && t.grant_epoch <= seq {
                    t.allow = t.since.saturating_add(t.credit);
                    t.pace_allow = t.allow;
                    t.grant_epoch = 0;
                    if t.written_since_grant >= t.next_need && check_n < to_check.len() {
                        to_check[check_n] = ti;
                        check_n += 1;
                    }
                }
            }
        }
        if !self.clients.at_mut(ci).extra_tcp.is_empty() {
            let extra: Vec<u32> = self
                .clients
                .at_mut(ci)
                .extra_tcp
                .values()
                .copied()
                .collect();
            for ti in extra {
                if self.targets.is_live(ti) {
                    let t = self.targets.at_mut(ti);
                    if t.grant_epoch != 0 && t.grant_epoch <= seq {
                        t.allow = t.since.saturating_add(t.credit);
                        t.pace_allow = t.allow;
                        t.grant_epoch = 0;
                        if t.written_since_grant >= t.next_need {
                            self.maybe_grant_continue(ci, ti);
                        }
                    }
                }
            }
        }
        for &ti in &to_check[..check_n] {
            self.maybe_grant_continue(ci, ti);
        }
        if self.clients.is_live(ci) && self.clients.at_mut(ci).ping_needed {
            self.mark_dirty(ci);
        }
    }

    fn maybe_grant_continue(&mut self, ci: u32, ti: u32) {
        if !self.clients.is_live(ci) || !self.targets.is_live(ti) {
            return;
        }
        let (buf_size, threshold, total_streams, epoch) = {
            let c = self.clients.at_mut(ci);
            (
                c.buffer_size,
                c.continue_threshold,
                c.total_streams,
                c.ping_seq,
            )
        };
        let (grant, probe_ping) = {
            let t = self.targets.at_mut(ti);
            let pend_len = t.pend_len();
            if t.parked || pend_len > PEND_LOW {
                (None, false)
            } else {
                // Size per-stream credit to a bounded byte window (~1 MiB for
                // multi-stream connections, ~4 MiB for 1-2 streams) so upload
                // bursts stay inside kernel TCP buffers instead of spilling
                // hundreds of MiB into userspace `pend`.
                let want = if t.up_pkts > 0 {
                    let avg = (t.up_bytes / t.up_pkts as u64).max(1);
                    let win = if total_streams <= 2 {
                        STREAM_WIN_SINGLE
                    } else {
                        STREAM_WIN_MULTI
                    };
                    ((win / avg) as u32).clamp(1, buf_size)
                } else {
                    buf_size
                };
                let room = want.saturating_sub(t.held_packets());
                let step = (want * 5 / 8).max(1);
                let mut need = threshold.min(step).min(t.credit.max(1));
                if !t.granted_once && total_streams > 2 && want < t.credit {
                    need = need.min(16);
                }
                t.next_need = need;
                let can_grant = if !t.granted_once {
                    t.written_since_grant >= need
                } else {
                    t.written_since_grant >= need
                        && (t.pace_allow.saturating_sub(t.since) <= room.saturating_add(room / 2)
                            || t.since >= t.credit)
                };
                if room > 0 && can_grant {
                    t.allow = room.saturating_add(t.allow.saturating_sub(t.since));
                    t.pace_allow = if !t.granted_once {
                        room.saturating_add(room / 2)
                    } else {
                        room.saturating_add(t.pace_allow.saturating_sub(t.since))
                    };
                    t.since = 0;
                    t.credit = room;
                    t.written_since_grant = 0;
                    t.granted_once = true;
                    t.grant_epoch = epoch;
                    t.next_need = threshold.min(step).min(room.max(1));
                    (Some((t.sid, room)), false)
                } else {
                    let probe = room > 0 && t.written_since_grant >= need && t.grant_epoch != 0;
                    (None, probe)
                }
            }
        };
        if let Some((sid, room)) = grant {
            let c = self.clients.at_mut(ci);
            push_wisp_continue(&mut c.obuf, sid, room);
            c.ping_needed = true;
            self.mark_dirty(ci);
        } else if probe_ping {
            let c = self.clients.at_mut(ci);
            c.ping_needed = true;
            c.ping_urgent = true;
            if c.ping_out == 0 {
                self.mark_dirty(ci);
            }
        }
    }

    fn update_target_hold(&mut self, ci: u32, ti: u32) {
        if !self.clients.is_live(ci) || !self.targets.is_live(ti) {
            return;
        }
        let (max_pkts, max_bytes) = {
            let c = self.clients.at_mut(ci);
            (c.max_pending_packets, c.max_pending_bytes)
        };
        let hold_high = max_bytes.min(HOLD_HIGH);
        let pkts_high = (max_pkts / 2).max(16);
        let pkts_low = (max_pkts / 4).max(8);
        let (was_over, pend_len, held_pkts) = {
            let t = self.targets.at_mut(ti);
            (t.over_hold, t.pend_len(), t.held_packets())
        };
        if !was_over && (pend_len > hold_high || held_pkts >= pkts_high) {
            self.targets.at_mut(ti).over_hold = true;
            let c = self.clients.at_mut(ci);
            c.over_hold_streams = c.over_hold_streams.saturating_add(1);
            c.hpaused = true;
        } else if was_over && pend_len <= HOLD_LOW && held_pkts <= pkts_low {
            self.targets.at_mut(ti).over_hold = false;
            let resume = {
                let c = self.clients.at_mut(ci);
                c.over_hold_streams = c.over_hold_streams.saturating_sub(1);
                if c.over_hold_streams == 0 && c.hpaused {
                    c.hpaused = false;
                    true
                } else {
                    false
                }
            };
            if resume {
                self.mark_read_ready(ci);
            }
        }
    }

    fn flush_upload_batch(&mut self, ci: u32, ti: u32, spans: &[(usize, usize)]) {
        if !self.targets.is_live(ti) || !self.clients.is_live(ci) {
            return;
        }
        let fd = self.targets.at_mut(ti).fd;
        let total_bytes: usize = spans.iter().map(|&(_, len)| len).sum();

        let mut written = 0usize;
        if total_bytes > 0 {
            let rbuf = &self.clients.at_mut(ci).rbuf;
            let n = sendv_slices(fd, rbuf, spans);
            if n < 0 {
                let e = errno();
                if !would_block(e) {
                    self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                    return;
                }
            } else {
                written = n as usize;
                // On edge-triggered EPOLLOUT, a short writev may return before
                // SOCK_NOSPACE is armed; drain until done or genuine EAGAIN.
                while written < total_bytes {
                    let mut rem = written;
                    let mut idx = 0usize;
                    while idx < spans.len() && rem >= spans[idx].1 {
                        rem -= spans[idx].1;
                        idx += 1;
                    }
                    let (off, len) = spans[idx];
                    let m = send_raw(fd, &rbuf[off + rem..off + len], false);
                    if m > 0 {
                        written += m as usize;
                    } else if m < 0 {
                        let e = errno();
                        if would_block(e) {
                            break;
                        }
                        self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                        return;
                    } else {
                        break;
                    }
                }
            }
        }

        let now = self.now_ms;
        let (max_pkts, max_bytes) = {
            let c = self.clients.at_mut(ci);
            (c.max_pending_packets, c.max_pending_bytes)
        };

        if written == total_bytes {
            let check = {
                let t = self.targets.at_mut(ti);
                t.last_activity_ms = now;
                if total_bytes > 0 {
                    t.replied_since_write = false;
                }
                let cnt = spans.len() as u32;
                let first = t.up_pkts == 0;
                t.since = t.since.saturating_add(cnt);
                t.written_since_grant = t.written_since_grant.saturating_add(cnt);
                t.up_pkts = t.up_pkts.saturating_add(cnt);
                t.up_bytes = t.up_bytes.saturating_add(total_bytes as u64);
                if t.up_pkts >= (1 << 20) {
                    t.up_pkts >>= 1;
                    t.up_bytes >>= 1;
                }
                if first && total_bytes >= 4096 {
                    t.next_need = t.next_need.min(16);
                }
                t.written_since_grant >= t.next_need
            };
            if check {
                self.maybe_grant_continue(ci, ti);
            }
            return;
        }

        let mut rem_written = written;
        let mut completed_pkts = 0u32;
        let mut first_unwritten_idx = spans.len();
        let mut first_unwritten_skip = 0usize;
        for (i, &(_, len)) in spans.iter().enumerate() {
            if rem_written >= len {
                rem_written -= len;
                completed_pkts += 1;
            } else {
                first_unwritten_idx = i;
                first_unwritten_skip = rem_written;
                break;
            }
        }

        let unwritten_pkts = (spans.len() - first_unwritten_idx) as u32;
        let unwritten_bytes = total_bytes - written;

        let exceeded = {
            let t = self.targets.at_mut(ti);
            let cnt = spans.len() as u32;
            t.since = t.since.saturating_add(cnt);
            t.up_pkts = t.up_pkts.saturating_add(cnt);
            t.up_bytes = t.up_bytes.saturating_add(total_bytes as u64);
            if t.up_pkts >= (1 << 20) {
                t.up_pkts >>= 1;
                t.up_bytes >>= 1;
            }
            let over_credit = t.since > t.allow;
            let next_bytes = t.pend_len().saturating_add(unwritten_bytes);
            if over_credit {
                t.held_packets().saturating_add(unwritten_pkts) > max_pkts || next_bytes > max_bytes
            } else {
                next_bytes > max_bytes.saturating_mul(2)
            }
        };
        if exceeded {
            self.close_tcp_target(ti, Some(close_reason::CONN_THROTTLED), false);
            return;
        }

        {
            let rbuf = &self.clients.at_mut(ci).rbuf;
            let t = self.targets.at_mut(ti);
            t.last_activity_ms = now;
            if written > 0 {
                t.replied_since_write = false;
            }
            t.pend.reserve(unwritten_bytes);
            for (i, &(off, len)) in spans[first_unwritten_idx..].iter().enumerate() {
                let skip = if i == 0 { first_unwritten_skip } else { 0 };
                t.push_pend_pkt(&rbuf[off + skip..off + len]);
            }
            t.written_since_grant = t.written_since_grant.saturating_add(completed_pkts);
        }
        self.update_target_hold(ci, ti);
        self.maybe_grant_continue(ci, ti);
    }

    fn queue_target_upload(&mut self, ci: u32, ti: u32, data_off: usize, data_len: usize) {
        let (max_pkts, max_bytes) = {
            let c = self.clients.at_mut(ci);
            (c.max_pending_packets, c.max_pending_bytes)
        };
        let exceeded = {
            let t = self.targets.at_mut(ti);
            t.since = t.since.saturating_add(1);
            t.up_pkts = t.up_pkts.saturating_add(1);
            t.up_bytes = t.up_bytes.saturating_add(data_len as u64);
            if t.up_pkts >= (1 << 20) {
                t.up_pkts >>= 1;
                t.up_bytes >>= 1;
            }
            let over_credit = t.since > t.allow;
            let next_bytes = t.pend_len().saturating_add(data_len);
            if over_credit {
                t.held_packets() >= max_pkts || next_bytes > max_bytes
            } else {
                next_bytes > max_bytes.saturating_mul(2)
            }
        };
        if exceeded {
            self.close_tcp_target(ti, Some(close_reason::CONN_THROTTLED), false);
            return;
        }
        {
            let rbuf = &self.clients.at_mut(ci).rbuf;
            let t = self.targets.at_mut(ti);
            t.last_activity_ms = self.now_ms;
            t.push_pend_pkt(&rbuf[data_off..data_off + data_len]);
        }
        self.update_target_hold(ci, ti);
    }

    fn handle_wisp_non_data(&mut self, ci: u32, start: usize, end: usize) {
        let len = end - start;
        if len < 5 {
            self.fail_client_protocol(ci);
            return;
        }
        if len <= 512 {
            let mut stack = [0u8; 512];
            stack[..len].copy_from_slice(&self.clients.at_mut(ci).rbuf[start..end]);
            self.handle_assembled_wisp(ci, &stack[..len]);
        } else {
            let owned = self.clients.at_mut(ci).rbuf[start..end].to_vec();
            self.handle_assembled_wisp(ci, &owned);
        }
    }

    fn handle_assembled_wisp(&mut self, ci: u32, frame: &[u8]) {
        if frame.len() < 5 {
            self.fail_client_protocol(ci);
            return;
        }
        let ptype = frame[0];
        let sid = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]);
        let body = &frame[5..];

        if !self.clients.at_mut(ci).handshake_done {
            if ptype != packet_type::INFO || sid != 0 || body.len() < 2 {
                self.fail_client_protocol(ci);
                return;
            }
            let major = body[0];
            if major != 2 {
                let c = self.clients.at_mut(ci);
                push_wisp_close(&mut c.obuf, 0, close_reason::INCOMPATIBLE_EXTENSIONS);
                self.mark_dirty(ci);
                self.flush_client(ci);
                self.close_client(ci);
                return;
            }
            let ext_bytes = Bytes::copy_from_slice(&body[2..]);
            let exts = match parse_extensions_capped(ext_bytes, DEFAULT_MAX_EXTENSION_ENTRIES) {
                Ok(exts) => exts,
                Err(_) => {
                    self.fail_client_protocol(ci);
                    return;
                }
            };
            let c = self.clients.at_mut(ci);
            let allow_udp = c.ctx.server_options.allow_udp_streams;
            for ext in exts {
                match ext.id {
                    extension_id::UDP if allow_udp => c.neg_udp = true,
                    extension_id::STREAM_OPEN_CONFIRMATION => c.neg_open_confirm = true,
                    extension_id::TCP_HALF_CLOSE if ext.payload.is_empty() => {
                        c.neg_half_close = true
                    }
                    _ => {}
                }
            }
            c.handshake_done = true;
            let buf_size = c.buffer_size;
            push_wisp_continue(&mut c.obuf, 0, buf_size);
            self.mark_dirty(ci);
            return;
        }

        match ptype {
            packet_type::CONNECT => self.handle_connect(ci, sid, body),
            packet_type::DATA => {
                if sid == 0 {
                    self.fail_client_protocol(ci);
                    return;
                }
                if let Some(ti) = self.clients.at_mut(ci).get_tcp(sid) {
                    if self.clients.at_mut(ci).meter_tcp
                        && !self
                            .clients
                            .at_mut(ci)
                            .ctx
                            .tcp_byte_limiter
                            .is_allowed(body.len() as u64)
                    {
                        self.close_tcp_target(ti, Some(close_reason::CONN_THROTTLED), false);
                        return;
                    }
                    let t = self.targets.at_mut(ti);
                    if t.client_fin {
                        self.close_tcp_target(ti, Some(close_reason::UNKNOWN), false);
                        return;
                    }
                    t.since = t.since.saturating_add(1);
                    t.up_pkts = t.up_pkts.saturating_add(1);
                    t.up_bytes = t.up_bytes.saturating_add(body.len() as u64);
                    if t.state == TargetState::Live && t.pend_len() == 0 {
                        let fd = t.fd;
                        let mut sent = 0usize;
                        let mut err_close = false;
                        while sent < body.len() {
                            let n = send_raw(fd, &body[sent..], false);
                            if n > 0 {
                                sent += n as usize;
                            } else if n < 0 {
                                let e = errno();
                                if would_block(e) {
                                    break;
                                }
                                err_close = true;
                                break;
                            } else {
                                break;
                            }
                        }
                        if err_close {
                            self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                            return;
                        }
                        if sent < body.len() {
                            let t = self.targets.at_mut(ti);
                            if sent > 0 {
                                t.replied_since_write = false;
                            }
                            t.push_pend_pkt(&body[sent..]);
                            self.update_target_hold(ci, ti);
                        } else {
                            {
                                let t = self.targets.at_mut(ti);
                                if !body.is_empty() {
                                    t.replied_since_write = false;
                                }
                                t.last_activity_ms = self.now_ms;
                                t.written_since_grant = t.written_since_grant.saturating_add(1);
                            }
                            self.maybe_grant_continue(ci, ti);
                        }
                    } else {
                        let t = self.targets.at_mut(ti);
                        t.push_pend_pkt(body);
                        self.update_target_hold(ci, ti);
                    }
                } else if let Some(&ui) = self.clients.at_mut(ci).udp_streams.get(&sid) {
                    self.send_udp_slice(ci, ui, body);
                }
            }
            packet_type::CLOSE => {
                if body.is_empty() {
                    self.fail_client_protocol(ci);
                    return;
                }
                if sid == 0 {
                    self.close_client(ci);
                    return;
                }
                if let Some(ti) = self.clients.at_mut(ci).get_tcp(sid) {
                    self.close_tcp_target(ti, None, true);
                } else if let Some(ui) = self.clients.at_mut(ci).udp_streams.remove(&sid) {
                    self.close_udp_target(ui, false);
                }
            }
            packet_type::FIN => {
                if !body.is_empty() || !self.clients.at_mut(ci).neg_half_close || sid == 0 {
                    self.fail_client_protocol(ci);
                    return;
                }
                if let Some(ti) = self.clients.at_mut(ci).get_tcp(sid) {
                    let should_close = {
                        let t = self.targets.at_mut(ti);
                        t.client_fin = true;
                        if t.state == TargetState::Live && t.pend_len() == 0 && !t.write_shut {
                            shutdown_write(t.fd);
                            t.write_shut = true;
                        }
                        t.write_shut && t.upstream_eof
                    };
                    if should_close {
                        self.close_tcp_target(ti, None, false);
                    }
                }
            }
            packet_type::CONTINUE => {}
            _ => {
                self.fail_client_protocol(ci);
            }
        }
    }

    fn handle_connect(&mut self, ci: u32, sid: u32, body: &[u8]) {
        if sid == 0 || body.len() < 3 {
            self.fail_client_protocol(ci);
            return;
        }
        let stype = body[0];
        let port = u16::from_le_bytes([body[1], body[2]]);
        let host_bytes = &body[3..];
        if host_bytes.len() > DEFAULT_MAX_HOST_BYTES {
            self.fail_client_protocol(ci);
            return;
        }
        let Ok(host_str) = std::str::from_utf8(host_bytes) else {
            self.fail_client_protocol(ci);
            return;
        };

        let cg = self.clients.gen(ci);
        let (
            collision,
            allow_tcp,
            allow_udp,
            checked,
            dns_ok,
            open_ok,
            cap_host_key,
            connect_timeout_ms,
        ) = {
            let c = self.clients.at_mut(ci);
            if c.has_stream(sid) {
                (true, false, false, Err(()), false, false, Err(()), 0)
            } else {
                let checked = if stype == stream_type::UDP {
                    c.ctx.policy.check_udp_host(host_str, port)
                } else {
                    c.ctx.policy.check_host(host_str, port)
                };
                let dns_ok = match &checked {
                    Ok(NormalizedHost::Name(name)) => is_dns_resolution_allowed(
                        &c.ctx.client_ip,
                        name,
                        &c.ctx.options,
                        &c.ctx.dos_store,
                    ),
                    _ => true,
                };
                let open_ok = is_tcp_stream_open_allowed(
                    &c.ctx.client_ip,
                    &c.ctx.conn_dos,
                    &c.ctx.options,
                    &c.ctx.dos_store,
                );
                let cap = if c.stream_limit_total > 0 && c.total_streams >= c.stream_limit_total {
                    Err(())
                } else if let Some(per_host) = c.stream_limit_per_host {
                    let key = (host_str.to_ascii_lowercase(), port);
                    let cur = c.host_counts.get(&key).copied().unwrap_or(0);
                    if cur >= per_host {
                        Err(())
                    } else {
                        Ok(Some(key))
                    }
                } else {
                    Ok(None)
                };
                (
                    false,
                    c.ctx.server_options.allow_tcp_streams,
                    c.neg_udp,
                    checked.map_err(|_| ()),
                    dns_ok,
                    open_ok,
                    cap,
                    c.connect_timeout_ms,
                )
            }
        };

        if collision {
            self.fail_client_protocol(ci);
            return;
        }
        if !dns_ok {
            push_wisp_close(
                &mut self.clients.at_mut(ci).obuf,
                sid,
                close_reason::CONN_THROTTLED,
            );
            self.mark_dirty(ci);
            return;
        }

        let is_udp = match stype {
            stream_type::TCP if allow_tcp => false,
            stream_type::UDP if allow_udp => true,
            _ => {
                push_wisp_close(
                    &mut self.clients.at_mut(ci).obuf,
                    sid,
                    close_reason::INVALID_INFO,
                );
                self.mark_dirty(ci);
                return;
            }
        };

        if !open_ok {
            push_wisp_close(
                &mut self.clients.at_mut(ci).obuf,
                sid,
                close_reason::CONN_THROTTLED,
            );
            self.mark_dirty(ci);
            return;
        }
        let Ok(host_key) = cap_host_key else {
            push_wisp_close(
                &mut self.clients.at_mut(ci).obuf,
                sid,
                close_reason::CONN_THROTTLED,
            );
            self.mark_dirty(ci);
            return;
        };
        let Ok(normalized) = checked else {
            push_wisp_close(
                &mut self.clients.at_mut(ci).obuf,
                sid,
                close_reason::HOST_BLOCKED,
            );
            self.mark_dirty(ci);
            return;
        };

        {
            let c = self.clients.at_mut(ci);
            c.total_streams = c.total_streams.saturating_add(1);
            if let Some(ref k) = host_key {
                *c.host_counts.entry(k.clone()).or_insert(0) += 1;
            }
        }

        if is_udp {
            self.open_udp_stream(ci, cg, sid, port, normalized, host_key);
            return;
        }

        match normalized {
            NormalizedHost::Ip(ip) => {
                let addr = SocketAddr::new(ip, port);
                self.open_tcp_direct(ci, cg, sid, addr, Vec::new(), host_key, connect_timeout_ms);
            }
            NormalizedHost::Name(name) => {
                let (buf_size, threshold) = {
                    let c = self.clients.at_mut(ci);
                    (c.buffer_size, c.continue_threshold)
                };
                let target = TcpTarget {
                    fd: NO_FD,
                    client_idx: ci,
                    client_gen: cg,
                    sid,
                    state: TargetState::Resolving,
                    addrs: Vec::new(),
                    addr_pos: 0,
                    pend: Vec::new(),
                    phead: 0,
                    pend_pkts: VecDeque::new(),
                    pend_front_off: 0,
                    written_since_grant: 0,
                    allow: buf_size,
                    pace_allow: buf_size,
                    credit: buf_size,
                    since: 0,
                    next_need: threshold.min(buf_size.max(1)),
                    grant_epoch: 0,
                    up_pkts: 0,
                    up_bytes: 0,
                    granted_once: false,
                    over_hold: false,
                    parked: false,
                    bulk: false,
                    small_reply: true,
                    client_fin: false,
                    write_shut: false,
                    upstream_eof: false,
                    replied_since_write: false,
                    last_activity_ms: self.now_ms,
                    connect_deadline_ms: self.now_ms + connect_timeout_ms,
                    host_key,
                };
                let (ti, tg) = self.targets.insert(target);
                self.clients.at_mut(ci).insert_tcp(sid, ti);
                self.spawn_dns(ti, tg, false, ci, name, port);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_tcp_direct(
        &mut self,
        ci: u32,
        cg: u32,
        sid: u32,
        first_addr: SocketAddr,
        extra_addrs: Vec<SocketAddr>,
        host_key: Option<(String, u16)>,
        connect_timeout_ms: u64,
    ) {
        let fd = match tcp_socket_nonblock(first_addr.is_ipv4()) {
            Ok(fd) => fd,
            Err(_) => {
                self.clients.at_mut(ci).release_host_key(host_key);
                push_wisp_close(
                    &mut self.clients.at_mut(ci).obuf,
                    sid,
                    close_reason::CONN_REFUSED,
                );
                self.mark_dirty(ci);
                return;
            }
        };

        let connected_now = match connect_nonblock(fd, first_addr) {
            Ok(now) => now,
            Err(_) => {
                close_fd(fd);
                self.clients.at_mut(ci).release_host_key(host_key);
                push_wisp_close(
                    &mut self.clients.at_mut(ci).obuf,
                    sid,
                    close_reason::CONN_REFUSED,
                );
                self.mark_dirty(ci);
                return;
            }
        };

        let (buf_size, threshold) = {
            let c = self.clients.at_mut(ci);
            (c.buffer_size, c.continue_threshold)
        };
        let target = TcpTarget {
            fd,
            client_idx: ci,
            client_gen: cg,
            sid,
            state: if connected_now {
                TargetState::Live
            } else {
                TargetState::Connecting
            },
            addrs: extra_addrs,
            addr_pos: 0,
            pend: Vec::new(),
            phead: 0,
            pend_pkts: VecDeque::new(),
            pend_front_off: 0,
            written_since_grant: 0,
            allow: buf_size,
            pace_allow: buf_size,
            credit: buf_size,
            since: 0,
            next_need: threshold.min(buf_size.max(1)),
            grant_epoch: 0,
            up_pkts: 0,
            up_bytes: 0,
            granted_once: false,
            over_hold: false,
            parked: false,
            bulk: false,
            small_reply: true,
            client_fin: false,
            write_shut: false,
            upstream_eof: false,
            replied_since_write: false,
            last_activity_ms: self.now_ms,
            connect_deadline_ms: self.now_ms + connect_timeout_ms,
            host_key,
        };
        let (ti, tg) = self.targets.insert(target);
        if self
            .ep
            .add(fd, tok(KIND_TCP, ti, tg), EV_IN | EV_OUT | EV_RDHUP | EV_ET)
            .is_err()
        {
            let t = self.targets.remove(ti).expect("just inserted");
            close_fd(t.fd);
            self.clients.at_mut(ci).release_host_key(t.host_key);
            push_wisp_close(
                &mut self.clients.at_mut(ci).obuf,
                sid,
                close_reason::CONN_REFUSED,
            );
            self.mark_dirty(ci);
            return;
        }
        self.clients.at_mut(ci).insert_tcp(sid, ti);

        if connected_now {
            let c = self.clients.at_mut(ci);
            if c.neg_open_confirm {
                let buf_size = c.buffer_size;
                push_wisp_continue(&mut c.obuf, sid, buf_size);
                self.mark_dirty(ci);
            }
        }
    }

    fn spawn_dns(
        &self,
        target_idx: u32,
        target_gen: u32,
        is_udp: bool,
        ci: u32,
        name: String,
        port: u16,
    ) {
        let policy = self.clients.slots[ci as usize]
            .1
            .as_ref()
            .expect("client live")
            .ctx
            .policy
            .clone();
        let inbox = self.inbox.clone();
        self.rt.spawn(async move {
            let host = NormalizedHost::Name(name);
            let res = match policy.resolve_checked(&host, port).await {
                Ok(mut addrs) => {
                    interleave_families(
                        &mut addrs,
                        matches!(
                            policy.dns.result_order,
                            wisp_config::DnsResultOrder::Ipv6first
                        ),
                    );
                    addrs.truncate(MAX_DIAL_ADDRS);
                    if addrs.is_empty() {
                        Err(close_reason::UNREACHABLE_HOST)
                    } else {
                        Ok(addrs)
                    }
                }
                Err(wisp_proxy::ProxyError::LoopbackBlocked(_))
                | Err(wisp_proxy::ProxyError::PrivateBlocked(_))
                | Err(wisp_proxy::ProxyError::HostBlocked(_))
                | Err(wisp_proxy::ProxyError::PortBlocked(_))
                | Err(wisp_proxy::ProxyError::DomainNotWhitelisted(_)) => {
                    Err(close_reason::HOST_BLOCKED)
                }
                Err(_) => Err(close_reason::UNREACHABLE_HOST),
            };
            inbox.push_dns(DnsReply {
                target_idx,
                target_gen,
                is_udp,
                addrs: res,
            });
        });
    }

    fn on_dns_reply(&mut self, reply: DnsReply) {
        if reply.is_udp {
            let Some(u) = self.udps.get_mut(reply.target_idx, reply.target_gen) else {
                return;
            };
            let (ci, cg, sid) = (u.client_idx, u.client_gen, u.sid);
            if self.clients.get_mut(ci, cg).is_none() {
                return;
            }
            match reply.addrs {
                Ok(addrs) => {
                    let addr = addrs[0];
                    if let Ok(fd) = udp_socket_nonblock(addr.is_ipv4()) {
                        if connect_nonblock(fd, addr).is_ok()
                            && self
                                .ep
                                .add(
                                    fd,
                                    tok(KIND_UDP, reply.target_idx, reply.target_gen),
                                    EV_IN | EV_ET,
                                )
                                .is_ok()
                        {
                            let u = self.udps.at_mut(reply.target_idx);
                            u.fd = fd;
                            u.connected = true;
                            let pend = std::mem::take(&mut u.pend);
                            for pkt in pend {
                                let _ = send_raw(fd, &pkt, false);
                            }
                            return;
                        }
                        close_fd(fd);
                    }
                    self.clients.at_mut(ci).udp_streams.remove(&sid);
                    self.close_udp_target(reply.target_idx, true);
                }
                Err(reason) => {
                    self.clients.at_mut(ci).udp_streams.remove(&sid);
                    push_wisp_close(&mut self.clients.at_mut(ci).obuf, sid, reason);
                    self.mark_dirty(ci);
                    self.close_udp_target(reply.target_idx, false);
                }
            }
            return;
        }

        let Some(t) = self.targets.get_mut(reply.target_idx, reply.target_gen) else {
            return;
        };
        if t.state != TargetState::Resolving {
            return;
        }
        let (ci, cg) = (t.client_idx, t.client_gen);
        if self.clients.get_mut(ci, cg).is_none() {
            return;
        }
        match reply.addrs {
            Ok(addrs) => {
                t.addrs = addrs;
                t.addr_pos = 0;
                self.start_next_tcp_attempt(reply.target_idx);
            }
            Err(reason) => {
                self.close_tcp_target(reply.target_idx, Some(reason), false);
            }
        }
    }

    fn start_next_tcp_attempt(&mut self, ti: u32) {
        let tg = self.targets.gen(ti);
        loop {
            let (addr, old_fd) = {
                let t = self.targets.at_mut(ti);
                let old = std::mem::replace(&mut t.fd, NO_FD);
                if t.addr_pos >= t.addrs.len() {
                    if old != NO_FD {
                        close_fd(old);
                    }
                    self.close_tcp_target(ti, Some(close_reason::CONN_REFUSED), false);
                    return;
                }
                let a = t.addrs[t.addr_pos];
                t.addr_pos += 1;
                (a, old)
            };
            if old_fd != NO_FD {
                close_fd(old_fd);
            }
            let Ok(fd) = tcp_socket_nonblock(addr.is_ipv4()) else {
                continue;
            };
            match connect_nonblock(fd, addr) {
                Ok(connected_now) => {
                    if self
                        .ep
                        .add(fd, tok(KIND_TCP, ti, tg), EV_IN | EV_OUT | EV_RDHUP | EV_ET)
                        .is_err()
                    {
                        close_fd(fd);
                        continue;
                    }
                    let t = self.targets.at_mut(ti);
                    t.fd = fd;
                    if connected_now {
                        self.finish_tcp_connect(ti);
                    } else {
                        t.state = TargetState::Connecting;
                    }
                    return;
                }
                Err(_) => {
                    close_fd(fd);
                    continue;
                }
            }
        }
    }

    fn finish_tcp_connect(&mut self, ti: u32) {
        let (ci, sid, has_pend, client_fin) = {
            let t = self.targets.at_mut(ti);
            t.state = TargetState::Live;
            t.last_activity_ms = self.now_ms;
            (t.client_idx, t.sid, t.pend_len() > 0, t.client_fin)
        };
        if !self.clients.is_live(ci) {
            self.close_tcp_target(ti, None, false);
            return;
        }
        {
            let c = self.clients.at_mut(ci);
            if c.neg_open_confirm {
                let buf_size = c.buffer_size;
                push_wisp_continue(&mut c.obuf, sid, buf_size);
                self.mark_dirty(ci);
            }
        }
        if has_pend {
            self.flush_target_pend(ti);
        } else if client_fin && self.targets.is_live(ti) {
            let t = self.targets.at_mut(ti);
            if !t.write_shut {
                shutdown_write(t.fd);
                t.write_shut = true;
            }
        }
    }

    fn on_tcp_event(&mut self, ti: u32, tg: u32, mask: u32) {
        let state = match self.targets.get_mut(ti, tg) {
            Some(t) => t.state,
            None => return,
        };

        if state == TargetState::Connecting {
            if mask & (EV_OUT | EV_ERR | EV_HUP) != 0 {
                let err = so_error(self.targets.at_mut(ti).fd);
                if err != 0 {
                    self.start_next_tcp_attempt(ti);
                    return;
                }
                self.finish_tcp_connect(ti);
                if self.targets.get_mut(ti, tg).is_none() {
                    return;
                }
            } else {
                return;
            }
        }

        if mask & EV_ERR != 0 {
            self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
            return;
        }

        if mask & EV_OUT != 0 {
            let has_pend = self.targets.at_mut(ti).pend_len() > 0;
            if has_pend {
                self.flush_target_pend(ti);
                if self.targets.get_mut(ti, tg).is_none() {
                    return;
                }
            }
        }

        if mask & (EV_IN | EV_RDHUP | EV_HUP) != 0 {
            self.read_tcp_target(ti, tg);
        }
    }

    fn flush_target_pend(&mut self, ti: u32) {
        let (ci, fd) = {
            let t = self.targets.at_mut(ti);
            (t.client_idx, t.fd)
        };
        if !self.clients.is_live(ci) {
            self.close_tcp_target(ti, None, false);
            return;
        }

        let mut total_drained = 0u32;
        let mut blocked = false;
        loop {
            let (phead, plen) = {
                let t = self.targets.at_mut(ti);
                (t.phead, t.pend.len())
            };
            if phead >= plen {
                break;
            }
            let n = {
                let t = self.targets.at_mut(ti);
                send_raw(fd, &t.pend[t.phead..], false)
            };
            if n > 0 {
                let n = n as usize;
                let t = self.targets.at_mut(ti);
                t.last_activity_ms = self.now_ms;
                t.replied_since_write = false;
                total_drained = total_drained.saturating_add(t.consume_pend_bytes(n));
            } else if n < 0 {
                let e = errno();
                if would_block(e) {
                    blocked = true;
                    break;
                }
                self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                return;
            } else {
                self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                return;
            }
        }

        let should_close = {
            let t = self.targets.at_mut(ti);
            t.written_since_grant = t.written_since_grant.saturating_add(total_drained);
            if !blocked {
                if t.client_fin && !t.write_shut {
                    shutdown_write(t.fd);
                    t.write_shut = true;
                }
                t.write_shut && t.upstream_eof
            } else {
                false
            }
        };

        self.update_target_hold(ci, ti);
        self.maybe_grant_continue(ci, ti);
        if should_close {
            self.close_tcp_target(ti, None, false);
        }
    }

    fn read_tcp_target(&mut self, ti: u32, tg: u32) {
        let (ci, cg, sid, fd, bulk, mut small_reply) = match self.targets.get_mut(ti, tg) {
            Some(t) if t.state == TargetState::Live && !t.upstream_eof => (
                t.client_idx,
                t.client_gen,
                t.sid,
                t.fd,
                t.bulk,
                t.small_reply,
            ),
            _ => return,
        };
        if self.clients.get_mut(ci, cg).is_none() {
            return;
        }

        {
            let c = self.clients.at_mut(ci);
            if c.wblock || c.obuf_pending() >= OBUF_HIGH_WATER {
                let t = self.targets.at_mut(ti);
                if !t.parked {
                    t.parked = true;
                    c.blocked_targets.push_back((ti, tg));
                }
                return;
            }
        }

        let meter_tcp = self.clients.at_mut(ci).meter_tcp;

        if bulk && !meter_tcp {
            if let Some((_, pipe_wfd, pipe_cap)) = self.clients.at_mut(ci).ensure_pipe() {
                self.splice_tcp_target(ti, tg, ci, sid, fd, pipe_wfd, pipe_cap);
                return;
            }
        }

        let mut did_read = false;
        let mut hit_budget = false;
        for iter in 0..TARGET_READ_BUDGET {
            {
                let c = self.clients.at_mut(ci);
                if c.wblock || c.obuf_pending() >= OBUF_HIGH_WATER {
                    let t = self.targets.at_mut(ti);
                    if !t.parked {
                        t.parked = true;
                        c.blocked_targets.push_back((ti, tg));
                    }
                    break;
                }
                if c.splice_pending == 0 && c.ohead == c.obuf.len() {
                    c.obuf.clear();
                    c.ohead = 0;
                }
            }

            let base_len = self.clients.at_mut(ci).obuf.len();
            let head = if small_reply { 7 } else { 9 };
            let n = recv_into_vec(fd, &mut self.clients.at_mut(ci).obuf, head, COPY_CHUNK);
            if n > 0 {
                let n = n as usize;
                did_read = true;
                if meter_tcp
                    && !self
                        .clients
                        .at_mut(ci)
                        .ctx
                        .tcp_byte_limiter
                        .is_allowed(n as u64)
                {
                    self.clients.at_mut(ci).obuf.truncate(base_len);
                    self.close_tcp_target(ti, Some(close_reason::CONN_THROTTLED), false);
                    return;
                }
                let mut flipped_large = false;
                {
                    let c = self.clients.at_mut(ci);
                    c.last_activity_ms = self.now_ms;
                    let wisp_len = n + 5;
                    let s = sid.to_le_bytes();
                    if wisp_len <= 125 {
                        if head == 7 {
                            let h = &mut c.obuf[base_len..base_len + 7];
                            h[0] = 0x80 | OP_BIN;
                            h[1] = wisp_len as u8;
                            h[2] = packet_type::DATA;
                            h[3] = s[0];
                            h[4] = s[1];
                            h[5] = s[2];
                            h[6] = s[3];
                        } else if base_len == 0 && c.ohead == 0 && c.splice_at == NO_MARK {
                            c.ohead = 2;
                            let h = &mut c.obuf[2..9];
                            h[0] = 0x80 | OP_BIN;
                            h[1] = wisp_len as u8;
                            h[2] = packet_type::DATA;
                            h[3] = s[0];
                            h[4] = s[1];
                            h[5] = s[2];
                            h[6] = s[3];
                        } else {
                            c.obuf
                                .copy_within(base_len + 9..base_len + 9 + n, base_len + 7);
                            c.obuf.truncate(base_len + 7 + n);
                            let h = &mut c.obuf[base_len..base_len + 7];
                            h[0] = 0x80 | OP_BIN;
                            h[1] = wisp_len as u8;
                            h[2] = packet_type::DATA;
                            h[3] = s[0];
                            h[4] = s[1];
                            h[5] = s[2];
                            h[6] = s[3];
                        }
                    } else {
                        if head == 7 {
                            c.obuf.extend_from_slice(&[0u8; 2]);
                            c.obuf
                                .copy_within(base_len + 7..base_len + 7 + n, base_len + 9);
                            small_reply = false;
                            flipped_large = true;
                        }
                        let mut hdr = [0u8; 10];
                        let ws_len = write_ws_hdr(&mut hdr, OP_BIN, wisp_len);
                        debug_assert_eq!(ws_len, 4);
                        let h = &mut c.obuf[base_len..base_len + 9];
                        h[..4].copy_from_slice(&hdr[..4]);
                        h[4] = packet_type::DATA;
                        h[5] = s[0];
                        h[6] = s[1];
                        h[7] = s[2];
                        h[8] = s[3];
                    }
                }
                let t = self.targets.at_mut(ti);
                if flipped_large {
                    t.small_reply = false;
                }
                t.last_activity_ms = self.now_ms;
                t.replied_since_write = true;

                if n >= COPY_CHUNK && !meter_tcp {
                    t.bulk = true;
                    self.mark_dirty(ci);
                    if let Some((_, pipe_wfd, pipe_cap)) = self.clients.at_mut(ci).ensure_pipe() {
                        self.flush_client(ci);
                        if self.clients.is_live(ci)
                            && !self.clients.at_mut(ci).wblock
                            && self.targets.get_mut(ti, tg).is_some()
                        {
                            self.splice_tcp_target(ti, tg, ci, sid, fd, pipe_wfd, pipe_cap);
                        }
                        return;
                    }
                }
                if n < COPY_CHUNK {
                    break;
                }
                if iter + 1 == TARGET_READ_BUDGET {
                    hit_budget = true;
                }
            } else if n == 0 {
                if did_read {
                    self.mark_dirty(ci);
                }
                self.on_tcp_upstream_eof(ti);
                return;
            } else {
                let e = errno();
                if would_block(e) {
                    break;
                }
                if did_read {
                    self.mark_dirty(ci);
                }
                self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                return;
            }
        }
        if hit_budget && self.clients.is_live(ci) {
            if let Some(t) = self.targets.get_mut(ti, tg) {
                if !t.parked {
                    t.parked = true;
                    self.clients.at_mut(ci).blocked_targets.push_back((ti, tg));
                }
            }
            if !self.clients.at_mut(ci).wblock {
                self.mark_ready(ci);
            }
        }
        if did_read {
            self.mark_dirty(ci);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn splice_tcp_target(
        &mut self,
        ti: u32,
        tg: u32,
        ci: u32,
        sid: u32,
        fd: RawFd,
        pipe_wfd: RawFd,
        pipe_cap: usize,
    ) {
        let ask = SPLICE_CHUNK.min(pipe_cap);
        for _ in 0..SPLICE_BUDGET {
            if !self.clients.is_live(ci) || self.targets.get_mut(ti, tg).is_none() {
                return;
            }
            if self.clients.at_mut(ci).splice_pending > 0 {
                self.flush_client(ci);
                if !self.clients.is_live(ci) {
                    return;
                }
                if self.clients.at_mut(ci).splice_pending > 0 {
                    let t = self.targets.at_mut(ti);
                    if !t.parked {
                        t.parked = true;
                        self.clients.at_mut(ci).blocked_targets.push_back((ti, tg));
                    }
                    return;
                }
            }

            let n = splice_raw(fd, pipe_wfd, ask, false);
            if n > 0 {
                let n = n as usize;
                {
                    let c = self.clients.at_mut(ci);
                    c.last_activity_ms = self.now_ms;
                    if c.ohead == c.obuf.len() {
                        c.obuf.clear();
                        c.ohead = 0;
                    }
                    push_wisp_data_header(&mut c.obuf, sid, n);
                    c.splice_at = c.obuf.len();
                    c.splice_pending = n;
                }
                {
                    let t = self.targets.at_mut(ti);
                    t.last_activity_ms = self.now_ms;
                    t.replied_since_write = true;
                }
                self.flush_client(ci);
                if !self.clients.is_live(ci) {
                    return;
                }
                if self.clients.at_mut(ci).wblock {
                    if let Some(t) = self.targets.get_mut(ti, tg) {
                        if !t.parked {
                            t.parked = true;
                            self.clients.at_mut(ci).blocked_targets.push_back((ti, tg));
                        }
                    }
                    return;
                }
                if n < SPLICE_THRESHOLD {
                    if let Some(t) = self.targets.get_mut(ti, tg) {
                        t.bulk = false;
                    }
                    return;
                }
            } else if n == 0 {
                self.on_tcp_upstream_eof(ti);
                return;
            } else {
                let e = errno();
                if would_block(e) {
                    return;
                }
                if e == libc::EINVAL {
                    self.clients.at_mut(ci).splice_disabled = true;
                    if let Some(t) = self.targets.get_mut(ti, tg) {
                        t.bulk = false;
                    }
                    self.read_tcp_target(ti, tg);
                    return;
                }
                self.close_tcp_target(ti, Some(close_reason::NETWORK_ERROR), false);
                return;
            }
        }
        // Still readable & unblocked after hitting budget: schedule immediate resume!
        if self.clients.is_live(ci) {
            if let Some(t) = self.targets.get_mut(ti, tg) {
                if !t.parked {
                    t.parked = true;
                    self.clients.at_mut(ci).blocked_targets.push_back((ti, tg));
                }
            }
            if !self.clients.at_mut(ci).wblock {
                self.mark_ready(ci);
            }
        }
    }

    fn on_tcp_upstream_eof(&mut self, ti: u32) {
        let (ci, sid) = {
            let t = self.targets.at_mut(ti);
            t.upstream_eof = true;
            (t.client_idx, t.sid)
        };
        if !self.clients.is_live(ci) {
            self.close_tcp_target(ti, None, false);
            return;
        }
        let half_close = self.clients.at_mut(ci).neg_half_close;
        if half_close {
            push_wisp_fin(&mut self.clients.at_mut(ci).obuf, sid);
            self.mark_dirty(ci);
            if self.targets.at_mut(ti).write_shut {
                self.close_tcp_target(ti, None, false);
            }
        } else {
            self.close_tcp_target(ti, Some(close_reason::VOLUNTARY), false);
        }
    }

    fn flush_dirty_clients(&mut self) {
        while let Some(ci) = self.dirty.pop() {
            if !self.clients.is_live(ci) {
                continue;
            }
            {
                let c = self.clients.at_mut(ci);
                c.dirty = false;
                if c.ping_needed
                    && c.ping_out == 0
                    && !c.closing
                    && (c.ping_urgent
                        || self.now_ms.saturating_sub(c.ping_sent_ms) >= CREDIT_PING_GAP_MS)
                {
                    let seq = c.ping_seq;
                    c.ping_seq = c.ping_seq.wrapping_add(1).max(1);
                    c.ping_out = seq;
                    c.ping_sent_ms = self.now_ms;
                    c.ping_needed = false;
                    c.ping_urgent = false;
                    push_ws_frame(&mut c.obuf, OP_PING, &seq.to_le_bytes());
                }
            }
            self.flush_client(ci);
            if self.clients.is_live(ci)
                && !self.clients.at_mut(ci).wblock
                && !self.clients.at_mut(ci).blocked_targets.is_empty()
            {
                self.resume_blocked_targets(ci);
            }
        }
    }

    fn flush_client(&mut self, ci: u32) {
        if !self.clients.is_live(ci) {
            return;
        }
        loop {
            let (fd, ohead, obuf_len, splice_at, splice_pending, pipe_rfd) = {
                let c = self.clients.at_mut(ci);
                if c.wblock {
                    return;
                }
                (
                    c.fd,
                    c.ohead,
                    c.obuf.len(),
                    c.splice_at,
                    c.splice_pending,
                    c.pipe.as_ref().map_or(NO_FD, |p| p.rfd),
                )
            };

            if splice_at != NO_MARK {
                if ohead < splice_at {
                    let n = {
                        let c = self.clients.at_mut(ci);
                        send_raw(fd, &c.obuf[ohead..splice_at], true)
                    };
                    if n > 0 {
                        let c = self.clients.at_mut(ci);
                        c.ohead += n as usize;
                        c.last_activity_ms = self.now_ms;
                        continue;
                    } else if n < 0 {
                        let e = errno();
                        if would_block(e) {
                            self.clients.at_mut(ci).wblock = true;
                            return;
                        }
                        self.close_client(ci);
                        return;
                    } else {
                        self.close_client(ci);
                        return;
                    }
                }
                if splice_pending > 0 {
                    let more = ohead < obuf_len;
                    let n = splice_raw(pipe_rfd, fd, splice_pending, more);
                    if n > 0 {
                        let c = self.clients.at_mut(ci);
                        c.splice_pending -= n as usize;
                        c.last_activity_ms = self.now_ms;
                        if c.splice_pending == 0 {
                            c.splice_at = NO_MARK;
                            c.compact_obuf();
                        }
                        continue;
                    } else if n < 0 {
                        let e = errno();
                        if would_block(e) {
                            self.clients.at_mut(ci).wblock = true;
                            return;
                        }
                        self.close_client(ci);
                        return;
                    } else {
                        self.close_client(ci);
                        return;
                    }
                }
                self.clients.at_mut(ci).splice_at = NO_MARK;
            }

            if ohead >= obuf_len {
                let c = self.clients.at_mut(ci);
                c.obuf.clear();
                c.ohead = 0;
                return;
            }

            let n = {
                let c = self.clients.at_mut(ci);
                send_raw(fd, &c.obuf[ohead..], false)
            };
            if n > 0 {
                let c = self.clients.at_mut(ci);
                c.ohead += n as usize;
                c.last_activity_ms = self.now_ms;
                let done = c.ohead == c.obuf.len();
                c.compact_obuf();
                if done {
                    return;
                }
            } else if n < 0 {
                let e = errno();
                if would_block(e) {
                    self.clients.at_mut(ci).wblock = true;
                    return;
                }
                self.close_client(ci);
                return;
            } else {
                self.close_client(ci);
                return;
            }
        }
    }

    fn resume_blocked_targets(&mut self, ci: u32) {
        let mut count = self.clients.at_mut(ci).blocked_targets.len();
        while count > 0 {
            count -= 1;
            if !self.clients.is_live(ci) {
                return;
            }
            {
                let c = self.clients.at_mut(ci);
                if c.wblock || c.obuf_pending() >= OBUF_HIGH_WATER {
                    return;
                }
            }
            let Some((ti, tg)) = self.clients.at_mut(ci).blocked_targets.pop_front() else {
                return;
            };
            if let Some(t) = self.targets.get_mut(ti, tg) {
                t.parked = false;
                self.maybe_grant_continue(ci, ti);
                self.read_tcp_target(ti, tg);
            }
        }
    }

    // ---- UDP streams ----

    fn open_udp_stream(
        &mut self,
        ci: u32,
        cg: u32,
        sid: u32,
        port: u16,
        normalized: NormalizedHost,
        host_key: Option<(String, u16)>,
    ) {
        match normalized {
            NormalizedHost::Ip(ip) => {
                let addr = SocketAddr::new(ip, port);
                let Ok(fd) = udp_socket_nonblock(ip.is_ipv4()) else {
                    self.clients.at_mut(ci).release_host_key(host_key);
                    push_wisp_close(
                        &mut self.clients.at_mut(ci).obuf,
                        sid,
                        close_reason::CONN_REFUSED,
                    );
                    self.mark_dirty(ci);
                    return;
                };
                if connect_nonblock(fd, addr).is_err() {
                    close_fd(fd);
                    self.clients.at_mut(ci).release_host_key(host_key);
                    push_wisp_close(
                        &mut self.clients.at_mut(ci).obuf,
                        sid,
                        close_reason::CONN_REFUSED,
                    );
                    self.mark_dirty(ci);
                    return;
                }
                let u = UdpTarget {
                    fd,
                    client_idx: ci,
                    client_gen: cg,
                    sid,
                    connected: true,
                    pend: Vec::new(),
                    last_activity_ms: self.now_ms,
                    host_key,
                };
                let (ui, ug) = self.udps.insert(u);
                if self
                    .ep
                    .add(fd, tok(KIND_UDP, ui, ug), EV_IN | EV_ET)
                    .is_err()
                {
                    self.close_udp_target(ui, true);
                    return;
                }
                self.clients.at_mut(ci).udp_streams.insert(sid, ui);
            }
            NormalizedHost::Name(name) => {
                let u = UdpTarget {
                    fd: NO_FD,
                    client_idx: ci,
                    client_gen: cg,
                    sid,
                    connected: false,
                    pend: Vec::new(),
                    last_activity_ms: self.now_ms,
                    host_key,
                };
                let (ui, ug) = self.udps.insert(u);
                self.clients.at_mut(ci).udp_streams.insert(sid, ui);
                self.spawn_dns(ui, ug, true, ci, name, port);
            }
        }
    }

    fn handle_udp_data(&mut self, ci: u32, ui: u32, off: usize, len: usize) {
        if !self.udps.is_live(ui) {
            return;
        }
        let connected = self.udps.at_mut(ui).connected;
        if connected {
            let fd = self.udps.at_mut(ui).fd;
            let data = &self.clients.at_mut(ci).rbuf[off..off + len];
            let _ = send_raw(fd, data, false);
            self.udps.at_mut(ui).last_activity_ms = self.now_ms;
        } else {
            let data = self.clients.at_mut(ci).rbuf[off..off + len].to_vec();
            let u = self.udps.at_mut(ui);
            if u.pend.len() < 64 {
                u.pend.push(data);
            }
        }
    }

    fn send_udp_slice(&mut self, _ci: u32, ui: u32, data: &[u8]) {
        if !self.udps.is_live(ui) {
            return;
        }
        let u = self.udps.at_mut(ui);
        if u.connected {
            let _ = send_raw(u.fd, data, false);
            u.last_activity_ms = self.now_ms;
        } else if u.pend.len() < 64 {
            u.pend.push(data.to_vec());
        }
    }

    fn on_udp_event(&mut self, ui: u32, ug: u32, mask: u32) {
        if mask & EV_IN == 0 {
            return;
        }
        let (ci, cg, sid, fd) = match self.udps.get_mut(ui, ug) {
            Some(u) if u.connected => (u.client_idx, u.client_gen, u.sid, u.fd),
            _ => return,
        };
        if self.clients.get_mut(ci, cg).is_none() {
            return;
        }
        let mut did = false;
        for _ in 0..TARGET_READ_BUDGET {
            if self.clients.at_mut(ci).obuf_pending() >= OBUF_HIGH_WATER {
                break;
            }
            let base_len = self.clients.at_mut(ci).obuf.len();
            let n = recv_into_vec(fd, &mut self.clients.at_mut(ci).obuf, 7, UDP_RECV_MAX);
            if n > 0 {
                let n = n as usize;
                did = true;
                let c = self.clients.at_mut(ci);
                c.last_activity_ms = self.now_ms;
                let wisp_len = n + 5;
                if wisp_len <= 125 {
                    let s = sid.to_le_bytes();
                    let h = &mut c.obuf[base_len..base_len + 7];
                    h[0] = 0x80 | OP_BIN;
                    h[1] = wisp_len as u8;
                    h[2] = packet_type::DATA;
                    h[3] = s[0];
                    h[4] = s[1];
                    h[5] = s[2];
                    h[6] = s[3];
                } else {
                    c.obuf.extend_from_slice(&[0, 0]);
                    c.obuf
                        .copy_within(base_len + 7..base_len + 7 + n, base_len + 9);
                    let mut hdr = [0u8; 10];
                    let ws_len = write_ws_hdr(&mut hdr, OP_BIN, wisp_len);
                    let s = sid.to_le_bytes();
                    let h = &mut c.obuf[base_len..base_len + 9];
                    h[..ws_len].copy_from_slice(&hdr[..ws_len]);
                    h[4] = packet_type::DATA;
                    h[5] = s[0];
                    h[6] = s[1];
                    h[7] = s[2];
                    h[8] = s[3];
                }
                self.udps.at_mut(ui).last_activity_ms = self.now_ms;
            } else {
                break;
            }
        }
        if did {
            self.mark_dirty(ci);
        }
    }

    // ---- Teardown & Sweeping ----

    fn close_tcp_target(&mut self, ti: u32, send_reason: Option<u8>, client_initiated: bool) {
        let Some(t) = self.targets.remove(ti) else {
            return;
        };
        if t.fd != NO_FD {
            // Note: on Linux, close() automatically removes an un-dup'd fd
            // from the epoll interest list, saving an epoll_ctl(DEL) syscall.
            let safe_abort = client_initiated
                && t.state == TargetState::Live
                && !t.upstream_eof
                && t.replied_since_write
                && t.pend_len() == 0
                && tcp_outq(t.fd) == 0;
            if safe_abort {
                close_abort(t.fd);
            } else {
                close_fd(t.fd);
            }
        }
        if let Some(c) = self.clients.get_mut(t.client_idx, t.client_gen) {
            c.remove_tcp(t.sid);
            c.release_host_key(t.host_key);
            let mut resume_read = false;
            if t.over_hold {
                c.over_hold_streams = c.over_hold_streams.saturating_sub(1);
                if c.over_hold_streams == 0 && c.hpaused {
                    c.hpaused = false;
                    resume_read = true;
                }
            }
            if let Some(reason) = send_reason {
                push_wisp_close(&mut c.obuf, t.sid, reason);
                self.mark_dirty(t.client_idx);
            }
            if resume_read {
                self.mark_read_ready(t.client_idx);
            }
        }
    }

    fn close_udp_target(&mut self, ui: u32, send_close: bool) {
        let Some(u) = self.udps.remove(ui) else {
            return;
        };
        if u.fd != NO_FD {
            close_fd(u.fd);
        }
        if let Some(c) = self.clients.get_mut(u.client_idx, u.client_gen) {
            c.release_host_key(u.host_key);
            if send_close {
                push_wisp_close(&mut c.obuf, u.sid, close_reason::NETWORK_ERROR);
                self.mark_dirty(u.client_idx);
            }
        }
    }

    fn fail_client_protocol(&mut self, ci: u32) {
        if self.clients.is_live(ci) {
            let c = self.clients.at_mut(ci);
            push_wisp_close(&mut c.obuf, 0, close_reason::CLIENT_ERROR);
            self.mark_dirty(ci);
            self.flush_client(ci);
            self.close_client(ci);
        }
    }

    fn close_client(&mut self, ci: u32) {
        let Some(mut c) = self.clients.remove(ci) else {
            return;
        };
        if c.fd != NO_FD {
            close_fd(c.fd);
        }
        if c.splice_pending > 0 {
            if let Some(ref pipe) = c.pipe {
                drain_pipe(pipe.rfd, c.splice_pending);
            }
        }
        for ti in c.fast_tcp {
            if ti != NONE {
                if let Some(t) = self.targets.remove(ti) {
                    close_fd(t.fd);
                }
            }
        }
        for (_, ti) in c.extra_tcp.drain() {
            if let Some(t) = self.targets.remove(ti) {
                close_fd(t.fd);
            }
        }
        for (_, ui) in c.udp_streams.drain() {
            if let Some(u) = self.udps.remove(ui) {
                close_fd(u.fd);
            }
        }
        let _ = c;
    }

    fn sweep(&mut self) {
        let now = self.now_ms;
        let mut drop_clients = Vec::new();
        let mut ping_clients = Vec::new();
        let mut credit_ping_clients = Vec::new();
        for (idx, (_, slot)) in self.clients.slots.iter().enumerate() {
            let Some(c) = slot.as_ref() else { continue };
            if c.ctx.cancel.is_cancelled() {
                drop_clients.push(idx as u32);
                continue;
            }
            if !c.handshake_done && now >= c.handshake_deadline_ms {
                debug!(client_ip = %c.ctx.client_ip, "ws-epoll: handshake timed out");
                drop_clients.push(idx as u32);
                continue;
            }
            if c.ping_needed && c.ping_out == 0 && !c.closing {
                credit_ping_clients.push(idx as u32);
            }
            if c.total_streams == 0 {
                if now.saturating_sub(c.last_activity_ms) >= c.idle_timeout_ms {
                    debug!(client_ip = %c.ctx.client_ip, "ws-epoll: closing idle connection");
                    drop_clients.push(idx as u32);
                }
            } else {
                let quiet_ms = now.saturating_sub(c.last_rx_ms);
                let ping_after = (c.idle_timeout_ms / 2).max(1);
                if c.keepalive_ping_ms != 0 && quiet_ms >= c.idle_timeout_ms {
                    debug!(client_ip = %c.ctx.client_ip, "ws-epoll: dropping silent peer");
                    drop_clients.push(idx as u32);
                } else if c.keepalive_ping_ms == 0 && quiet_ms >= ping_after {
                    ping_clients.push(idx as u32);
                }
            }
        }
        for ci in credit_ping_clients {
            if self.clients.is_live(ci) {
                self.mark_dirty(ci);
            }
        }
        for ci in ping_clients {
            if self.clients.is_live(ci) {
                let c = self.clients.at_mut(ci);
                c.keepalive_ping_ms = now.max(1);
                push_ws_frame(&mut c.obuf, OP_PING, &[]);
                self.mark_dirty(ci);
            }
        }
        for ci in drop_clients {
            self.close_client(ci);
        }

        let mut timeout_targets = Vec::new();
        for (idx, (_, slot)) in self.targets.slots.iter().enumerate() {
            let Some(t) = slot.as_ref() else { continue };
            if t.state != TargetState::Live && now >= t.connect_deadline_ms {
                timeout_targets.push((idx as u32, close_reason::NO_RESPONSE));
                continue;
            }
            if t.state == TargetState::Live {
                if let Some(c) = self
                    .clients
                    .slots
                    .get(t.client_idx as usize)
                    .and_then(|s| s.1.as_ref())
                {
                    if let Some(limit) = c.stream_idle_timeout_ms {
                        if now.saturating_sub(t.last_activity_ms) >= limit {
                            timeout_targets.push((idx as u32, close_reason::TRANSFER_TIMEOUT));
                        }
                    }
                }
            }
        }
        for (ti, reason) in timeout_targets {
            self.close_tcp_target(ti, Some(reason), false);
        }
    }
}
