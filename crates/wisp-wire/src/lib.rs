//! wisp-wt frame and stream encoders.
//!
//! Four negotiable extensions ([`extension::UDP`],
//! [`extension::WEBTRANSPORT_PROXY`], [`extension::WISP_PROXY_CONTROL`],
//! [`extension::IP_TUNNEL`]) gate wisp-specific routing features. Everything else (stream priority,
//! datagram priority class, server→client uni responses, per-flow UDP uni
//! streams) is baked into the base protocol unconditionally — every
//! spec-compliant WebTransport server can do them, so there is nothing to
//! negotiate.
//!
//! All multi-byte integers are little-endian.
//!
//! ### Frame layout
//!
//! ```text
//! [bodyLen:u32 LE][type:u8][payload:bodyLen-1 bytes]
//! ```
//!
//! ### INFO payload
//!
//! ```text
//! [extensions: ([id:u8][len:u32 LE][payload])* ]
//! ```
//!
//! ### Datagrams (always class- and kind-prefixed)
//!
//! ```text
//! [class:u8][kind:u8][flowId:u32 LE][payload]
//! ```
//!
//! `class` is one of [`datagram_class`] (`BULK = 0`, `NORMAL = 1`,
//! `INTERACTIVE = 2`); class 2 maps to `QUIC_SEND_FLAG_DGRAM_PRIORITY`.
//! `kind` is one of [`datagram_kind`] (`UDP = 0x00`, `WT_PROXY = 0x01`,
//! `IP = 0x02`). For `IP` the flow id is a tunnel id and the payload starts
//! with the tunnel fragment header (`wisp-ip`'s `frag` module).
//!
//! ### IP tunnels
//!
//! With [`extension::IP_TUNNEL`] negotiated, tunnels are controlled with
//! [`frame_type::TUNNEL_OPEN`], [`frame_type::TUNNEL_OPENED`],
//! [`frame_type::TUNNEL_CLOSE`] and [`frame_type::TUNNEL_CAPSULES`], each
//! `[tunnelId:u32 LE]` followed by capsules (or, for `TUNNEL_CLOSE`, a reason
//! byte). Packets ride `IP` datagrams, or, when datagrams are not negotiated,
//! one uni stream per tunnel and direction with the same prelude and chunk
//! layout as a per-flow UDP uni stream.
//!
//! ### Bidi stream header (always priority-prefixed)
//!
//! ```text
//! [priority:i32 LE][kind:u8] kind-specific tail
//! ```
//!
//! Priority drives `QUIC_PARAM_STREAM_PRIORITY` directly. Kind is one of
//! [`stream_kind`]:
//!
//! - `TCP = 0x01`: `[port:u16 LE][hostLen:u16 LE][hostname]`.
//! - `WT_PROXY_SUB = 0x02`: `[sessionId:u32 LE]`. Bidirectional substream
//!   bridged to an upstream WebTransport bidi stream (either direction).
//! - `WT_PROXY_UNI = 0x03`: `[sessionId:u32 LE]`. Unidirectional substream
//!   carried over a WebTransport bidi stream (either direction) so both peers
//!   can route by `sessionId` and priority:
//!   - Client→server (`WT_PROXY_UNI`): client writes data on the send half and
//!     the server relays it onto an upstream uni stream; the unused server→client
//!     half finishes cleanly on EOF (or resets on error).
//!   - Server→client (`WT_PROXY_UNI`, only when [`wt_proxy_cap::UNI_STREAMS`] is
//!     negotiated): server relays an upstream uni stream on the send half with
//!     priority `0` (WebTransport uni streams carry no priority header) and stops
//!     the unused receive half with WebTransport error code `0`.
//!
//! ### WebTransport proxy control frames (`extension::WEBTRANSPORT_PROXY = 0x02`)
//!
//! The `WEBTRANSPORT_PROXY` INFO extension payload carries a little-endian
//! capability bitmask `[caps:u32 LE]` (see [`wt_proxy_cap`]); an empty payload
//! represents `0` (legacy peer).
//!
//! - `WT_PROXY_OPEN = 0x08` (C→S):
//!   `[urlLen:u16 LE][url:urlLen bytes]` optionally followed by
//!   `[hashCount:u8]([hashLen:u8][hash:hashLen bytes])*`. Up to
//!   [`MAX_WT_PROXY_CERT_HASHES`] entries are permitted. Entries with
//!   `hashLen != 32` are ignored as unknown hash algorithms; if `hashCount > 0`
//!   but no 32-byte SHA-256 digests remain, the server fails closed.
//! - `WT_PROXY_OPENED = 0x09` (S→C, on a server→client uni stream):
//!   - Legacy (`OPENED_MAX_DATAGRAM` not negotiated): `[sessionId:u32 LE]`.
//!   - Negotiated (`OPENED_MAX_DATAGRAM` set): `[sessionId:u32 LE][maxDatagramSize:u32 LE]`.
//! - `WT_PROXY_CLOSE = 0x0a` (either direction):
//!   `[sessionId:u32 LE][code:u32 LE][reasonLen:u16 LE][reason]`. `sessionId == 0`
//!   signals a failed `WT_PROXY_OPEN`.
//!
//! ### Per-flow UDP uni stream (server↔client, always available)
//!
//! ```text
//! prelude:        [flowId:u32 LE]
//! repeating chunk: [len:u16 LE][payload:len bytes]
//! ```
//!
//! One uni stream per UDP flow, in each direction. Chunks ride the same
//! QUIC stream's flow-control window — a chatty UDP flow gets bounded
//! independently of the connection-wide datagram queue.

#![forbid(unsafe_code)]

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

/// Stream priority used for the control bidi. Driven into msquic's
/// `QUIC_PARAM_STREAM_PRIORITY` so control frames preempt bulk data.
pub const WISP_WT_CONTROL_SEND_ORDER: i32 = i32::MAX;

pub const WISP_WT_PROXY_UPSTREAM_DATAGRAM_MAX_AGE_MS: u32 = 1_000;
pub const WISP_WT_PROXY_UPSTREAM_DATAGRAM_HIGH_WATER_MARK: u32 = 256;
pub const MAX_WT_PROXY_CERT_HASHES: usize = 16;

/// Frame type bytes carried in the first byte of the frame body.
pub mod frame_type {
    pub const INFO: u8 = 0x01;
    pub const READY: u8 = 0x02;
    pub const CLOSE: u8 = 0x03;
    pub const CONTROL: u8 = 0x04;
    pub const UDP_OPEN: u8 = 0x05;
    pub const UDP_OPENED: u8 = 0x06;
    pub const UDP_CLOSE: u8 = 0x07;
    pub const WT_PROXY_OPEN: u8 = 0x08;
    pub const WT_PROXY_OPENED: u8 = 0x09;
    pub const WT_PROXY_CLOSE: u8 = 0x0a;
    /// C→S `[tunnelId:u32][capsules]`, the client picks an id not in use.
    pub const TUNNEL_OPEN: u8 = 0x0b;
    /// S→C `[tunnelId:u32][capsules]`, the open confirmation.
    pub const TUNNEL_OPENED: u8 = 0x0c;
    /// Either way `[tunnelId:u32][reason:u8]`, reasons as Wisp CLOSE.
    pub const TUNNEL_CLOSE: u8 = 0x0d;
    /// Either way `[tunnelId:u32][capsules]`, later control.
    pub const TUNNEL_CAPSULES: u8 = 0x0e;
}

/// Bidi stream kind discriminator, immediately following the priority prefix.
pub mod stream_kind {
    pub const TCP: u8 = 0x01;
    pub const WT_PROXY_SUB: u8 = 0x02;
    pub const WT_PROXY_UNI: u8 = 0x03;
}

/// Datagram kind discriminator, the byte after the priority class.
pub mod datagram_kind {
    pub const UDP: u8 = 0x00;
    pub const WT_PROXY: u8 = 0x01;
    /// An IP packet, or a piece of one, of the tunnel named by the flow id.
    pub const IP: u8 = 0x02;
}

/// Three-class datagram priority. `INTERACTIVE` maps to
/// `QUIC_SEND_FLAG_DGRAM_PRIORITY` so latency-sensitive flows preempt bulk in
/// msquic's egress queue.
pub mod datagram_class {
    pub const BULK: u8 = 0;
    pub const NORMAL: u8 = 1;
    pub const INTERACTIVE: u8 = 2;
}

/// Raw numeric ids for the negotiable extensions. Prefer the typed
/// [`Extension`] impls (e.g. [`Udp`], [`WebTransportProxy`],
/// [`ProxyControl`]) for new code — these constants exist so that
/// frame-dispatch code that matches on a raw byte stays readable.
pub mod extension {
    pub const UDP: u8 = 0x01;
    pub const WEBTRANSPORT_PROXY: u8 = 0x02;
    pub const WISP_PROXY_CONTROL: u8 = 0x03;
    pub const IP_TUNNEL: u8 = 0xf3;
}

/// Capability bits carried in the `[caps:u32 LE]` payload of the
/// [`extension::WEBTRANSPORT_PROXY`] (`0x02`) INFO extension. An empty payload
/// denotes `0` (legacy peer).
pub mod wt_proxy_cap {
    /// Peer supports `serverCertificateHashes` pinning in `WT_PROXY_OPEN`.
    pub const CERT_HASHES: u32 = 1 << 0;
    /// Peer supports unidirectional proxied streams via `WT_PROXY_UNI` (`0x03`).
    pub const UNI_STREAMS: u32 = 1 << 1;
    /// Peer supports 8-byte `WT_PROXY_OPENED` carrying `[sessionId:u32 LE][maxDatagramSize:u32 LE]`.
    pub const OPENED_MAX_DATAGRAM: u32 = 1 << 2;
}

/// Encode a `WEBTRANSPORT_PROXY` extension capability bitmask (`[caps:u32 LE]`).
pub fn encode_wt_proxy_caps(caps: u32) -> Bytes {
    Bytes::copy_from_slice(&caps.to_le_bytes())
}

/// Parse a `WEBTRANSPORT_PROXY` extension payload into a capability bitmask.
/// An empty (or `< 4` byte) payload returns `0` for legacy peers.
pub fn parse_wt_proxy_caps(payload: &[u8]) -> u32 {
    if payload.len() >= 4 {
        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
    } else {
        0
    }
}

/// A negotiable wisp-wt extension.
///
/// Each extension is a zero-sized type with two associated constants. The
/// server registers them in an [`ExtensionRegistry`] which produces the
/// `Vec<ExtensionEntry>` advertised in its INFO frame. Code that needs to
/// gate behavior on whether an extension is live calls
/// `SessionContext::has::<E>()` instead of comparing raw u8s.
///
/// To add a new extension:
///
/// ```ignore
/// pub struct MyFeature;
/// impl Extension for MyFeature {
///     const ID: u8 = 0x04;
///     const NAME: &'static str = "MY_FEATURE";
///     // optional: override server_payload() if the extension carries data
/// }
/// // then in the server setup: registry.register::<MyFeature>();
/// ```
pub trait Extension {
    /// Numeric extension id carried in INFO.
    const ID: u8;
    /// Human-readable name, used in logs and diagnostics.
    const NAME: &'static str;
    /// Payload the server advertises in its INFO frame for this extension.
    /// Defaults to empty — most negotiable extensions are presence-only.
    fn server_payload() -> Bytes {
        Bytes::new()
    }
}

/// 0x01 — UDP packet relay. When negotiated, the client may send `UDP_OPEN` /
/// `UDP_CLOSE` control frames and route UDP packets over WT datagrams (or, in
/// per-flow uni mode, dedicated uni streams).
pub struct Udp;
impl Extension for Udp {
    const ID: u8 = extension::UDP;
    const NAME: &'static str = "UDP";
}

/// 0x02 — Upstream WebTransport proxy. When negotiated, the server bridges
/// `WT_PROXY_OPEN` to an upstream WT session and forwards bidirectional
/// substreams (`WT_PROXY_SUB`), datagrams (`datagram_kind::WT_PROXY`), and
/// (when negotiated via [`wt_proxy_cap`]) unidirectional streams
/// (`WT_PROXY_UNI`), pinned certificate hashes (`CERT_HASHES`), and upstream
/// `maxDatagramSize` in `WT_PROXY_OPENED` (`OPENED_MAX_DATAGRAM`).
pub struct WebTransportProxy;
impl Extension for WebTransportProxy {
    const ID: u8 = extension::WEBTRANSPORT_PROXY;
    const NAME: &'static str = "WEBTRANSPORT_PROXY";
}

/// 0x03 — Wisp control channel for proxy-side coordination
/// outside of the wisp-wt frame catalog.
pub struct ProxyControl;
impl Extension for ProxyControl {
    const ID: u8 = extension::WISP_PROXY_CONTROL;
    const NAME: &'static str = "WISP_PROXY_CONTROL";
}

/// 0xF3 — IP packets in tunnels. The INFO payload is not empty: it carries
/// the magic `WIPT`, the version range, flags and limits, built from the
/// server's tunnel configuration, so the server registers it with
/// [`ExtensionRegistry::register_raw`]. The client's entry must carry the
/// magic and a version in range, or the extension stays off.
pub struct IpTunnel;
impl Extension for IpTunnel {
    const ID: u8 = extension::IP_TUNNEL;
    const NAME: &'static str = "IP_TUNNEL";
}

/// Server-side builder for the extension set advertised in INFO. Add typed
/// extensions with [`register`](Self::register); read back the advertised
/// `ExtensionEntry`s with [`entries`](Self::entries) and the raw id set with
/// [`ids`](Self::ids).
#[derive(Debug, Default, Clone)]
pub struct ExtensionRegistry {
    entries: Vec<ExtensionEntry>,
    ids: std::collections::HashSet<u8>,
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an extension by its type. Idempotent — re-registering the
    /// same `E::ID` replaces the previous entry rather than duplicating it.
    pub fn register<E: Extension>(&mut self) -> &mut Self {
        self.register_raw(E::ID, E::server_payload())
    }

    /// Lower-level escape hatch for extensions whose id/payload is computed
    /// at runtime (e.g. forwarded from a parent server).
    pub fn register_raw(&mut self, id: u8, payload: Bytes) -> &mut Self {
        self.entries.retain(|e| e.id != id);
        self.entries.push(ExtensionEntry { id, payload });
        self.ids.insert(id);
        self
    }

    pub fn entries(&self) -> &[ExtensionEntry] {
        &self.entries
    }

    pub fn ids(&self) -> &std::collections::HashSet<u8> {
        &self.ids
    }

    pub fn contains<E: Extension>(&self) -> bool {
        self.ids.contains(&E::ID)
    }

    /// Intersection of this registry's ids with a peer-supplied id set.
    /// Used by the handshake to compute the negotiated set.
    pub fn intersect_ids(
        &self,
        other: &std::collections::HashSet<u8>,
    ) -> std::collections::HashSet<u8> {
        self.ids.intersection(other).copied().collect()
    }
}

/// Errors surfaced by the codec.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("wisp-wt frame too short")]
    FrameTooShort,
    #[error("wisp-wt CLOSE too short")]
    CloseTooShort,
    #[error("wisp-wt UDP_OPEN too short")]
    UdpOpenTooShort,
    #[error("wisp-wt UDP_OPEN host too short")]
    UdpOpenHostTooShort,
    #[error("wisp-wt UDP_OPENED too short")]
    UdpOpenedTooShort,
    #[error("wisp-wt UDP_CLOSE too short")]
    UdpCloseTooShort,
    #[error("wisp-wt WT_PROXY_OPEN too short")]
    WtProxyOpenTooShort,
    #[error("wisp-wt WT_PROXY_OPEN url too short")]
    WtProxyOpenUrlTooShort,
    #[error("wisp-wt WT_PROXY_OPEN url not utf-8")]
    WtProxyOpenUrlNotUtf8,
    #[error("wisp-wt WT_PROXY_OPEN url exceeds 65535 bytes")]
    WtProxyOpenUrlTooLong,
    #[error("wisp-wt WT_PROXY_OPEN too many cert hashes: {0}")]
    WtProxyOpenTooManyCertHashes(usize),
    #[error("wisp-wt WT_PROXY_OPEN cert hash truncated")]
    WtProxyOpenCertHashTooShort,
    #[error("wisp-wt WT_PROXY_OPEN trailing bytes after cert hashes")]
    WtProxyOpenTrailingBytes,
    #[error("wisp-wt WT_PROXY_OPENED too short")]
    WtProxyOpenedTooShort,
    #[error("wisp-wt WT_PROXY_CLOSE too short")]
    WtProxyCloseTooShort,
    #[error("wisp-wt WT_PROXY_CLOSE reason too short")]
    WtProxyCloseReasonTooShort,
    #[error("wisp-wt WT_PROXY_CLOSE reason not utf-8")]
    WtProxyCloseReasonNotUtf8,
    #[error("wisp-wt unknown stream kind: {0:#04x}")]
    UnknownStreamKind(u8),
    #[error("wisp-wt datagram too short")]
    DatagramTooShort,
    #[error("wisp-wt host name not utf-8")]
    HostnameNotUtf8,
    #[error("wisp-wt control payload not utf-8")]
    ControlNotUtf8,
    #[error("wisp-wt extension entry too short")]
    ExtensionTooShort,
    #[error("wisp-wt extension payload too short")]
    ExtensionPayloadTooShort,
    #[error("wisp-wt tunnel frame too short")]
    TunnelFrameTooShort,
    #[error("wisp-wt TUNNEL_CLOSE too short")]
    TunnelCloseTooShort,
}

pub type Result<T> = std::result::Result<T, WireError>;

/// Generic frame body (after stripping the 4-byte length prefix).
#[derive(Debug, Clone)]
pub struct Frame {
    pub frame_type: u8,
    pub payload: Bytes,
}

#[derive(Debug, Clone)]
pub struct InfoFrame {
    /// Raw extension bytes; pass to [`parse_extensions`] when needed.
    pub extensions: Bytes,
}

#[derive(Debug, Clone)]
pub struct ExtensionEntry {
    pub id: u8,
    pub payload: Bytes,
}

#[derive(Debug, Clone)]
pub struct UdpOpenFrame {
    pub port: u16,
    pub hostname: String,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpClose {
    pub flow_id: u32,
    pub reason: u8,
}

/// A `TUNNEL_OPEN`, `TUNNEL_OPENED` or `TUNNEL_CAPSULES` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelFrame {
    pub tunnel_id: u32,
    /// Encoded capsules, parsed by `wisp-ip`.
    pub capsules: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelClose {
    pub tunnel_id: u32,
    pub reason: u8,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WtProxyOpenFrame {
    pub url: String,
    pub cert_hashes: Vec<[u8; 32]>,
    /// `true` when the wire frame included at least one certificate hash entry
    /// (`hashCount > 0`), even if none were recognized 32-byte SHA-256 digests.
    /// Consumers must fail closed when `had_cert_hashes && cert_hashes.is_empty()`
    /// rather than falling back to platform CA roots.
    pub had_cert_hashes: bool,
}

impl std::fmt::Debug for WtProxyOpenFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_url = match self.url.split_once('?') {
            Some((prefix, _)) => format!("{prefix}?<redacted>"),
            None => self.url.clone(),
        };
        f.debug_struct("WtProxyOpenFrame")
            .field("url", &redacted_url)
            .field("cert_hashes_len", &self.cert_hashes.len())
            .field("had_cert_hashes", &self.had_cert_hashes)
            .finish()
    }
}

/// Parsed `WT_PROXY_OPENED` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WtProxyOpened {
    pub session_id: u32,
    /// Upstream session's `max_datagram_size` when [`wt_proxy_cap::OPENED_MAX_DATAGRAM`]
    /// was negotiated (8-byte payload); `None` for legacy 4-byte payloads.
    pub max_datagram_size: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct WtProxyClose {
    pub session_id: u32,
    pub code: u32,
    pub reason: String,
}

/// Parsed bidi stream header. Includes the priority that should be set on the
/// underlying QUIC stream via `QUIC_PARAM_STREAM_PRIORITY`.
#[derive(Debug, Clone)]
pub struct BidiStreamHeader {
    pub priority: i32,
    pub kind: BidiStreamKind,
}

#[derive(Debug, Clone)]
pub enum BidiStreamKind {
    Tcp { port: u16, hostname: String },
    WtProxySub { session_id: u32 },
    WtProxyUni { session_id: u32 },
}

/// Class- and kind-prefixed datagram.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub class: u8,
    pub kind: u8,
    pub flow_id: u32,
    pub payload: Bytes,
}

#[inline]
fn put_frame_header(out: &mut BytesMut, frame_type: u8, payload_len: usize) {
    out.put_u32_le((1 + payload_len) as u32);
    out.put_u8(frame_type);
}

pub fn encode_frame(frame_type: u8, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    put_frame_header(&mut out, frame_type, payload.len());
    out.extend_from_slice(payload);
    out.freeze()
}

pub fn decode_frame_body(body: &[u8]) -> Result<Frame> {
    if body.is_empty() {
        return Err(WireError::FrameTooShort);
    }
    Ok(Frame {
        frame_type: body[0],
        payload: Bytes::copy_from_slice(&body[1..]),
    })
}

/// Zero-copy [`decode_frame_body`] for callers that already hold [`Bytes`].
pub fn decode_frame_body_bytes(body: Bytes) -> Result<Frame> {
    if body.is_empty() {
        return Err(WireError::FrameTooShort);
    }
    Ok(Frame {
        frame_type: body[0],
        payload: body.slice(1..),
    })
}

pub fn encode_extensions(entries: &[ExtensionEntry]) -> Bytes {
    let total: usize = entries.iter().map(|e| 5 + e.payload.len()).sum();
    let mut out = BytesMut::with_capacity(total);
    for e in entries {
        out.put_u8(e.id);
        out.put_u32_le(e.payload.len() as u32);
        out.extend_from_slice(&e.payload);
    }
    out.freeze()
}

pub fn parse_extensions(buf: &[u8]) -> Result<Vec<ExtensionEntry>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        if offset + 5 > buf.len() {
            return Err(WireError::ExtensionTooShort);
        }
        let id = buf[offset];
        let length = u32::from_le_bytes([
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
        ]) as usize;
        let start = offset + 5;
        let end = start
            .checked_add(length)
            .ok_or(WireError::ExtensionPayloadTooShort)?;
        if end > buf.len() {
            return Err(WireError::ExtensionPayloadTooShort);
        }
        out.push(ExtensionEntry {
            id,
            payload: Bytes::copy_from_slice(&buf[start..end]),
        });
        offset = end;
    }
    Ok(out)
}

pub fn extension_set(entries: &[ExtensionEntry]) -> std::collections::HashSet<u8> {
    entries.iter().map(|e| e.id).collect()
}

pub fn encode_info_frame(extensions: &[ExtensionEntry]) -> Bytes {
    let ext_total: usize = extensions.iter().map(|e| 5 + e.payload.len()).sum();
    let mut out = BytesMut::with_capacity(5 + ext_total);
    put_frame_header(&mut out, frame_type::INFO, ext_total);
    for e in extensions {
        out.put_u8(e.id);
        out.put_u32_le(e.payload.len() as u32);
        out.extend_from_slice(&e.payload);
    }
    out.freeze()
}

pub fn parse_info_payload(payload: &[u8]) -> Result<InfoFrame> {
    Ok(InfoFrame {
        extensions: Bytes::copy_from_slice(payload),
    })
}

pub fn encode_ready_frame() -> Bytes {
    encode_frame(frame_type::READY, &[])
}

pub fn encode_close_frame(reason: u8) -> Bytes {
    encode_frame(frame_type::CLOSE, &[reason])
}

pub fn parse_close_payload(payload: &[u8]) -> Result<u8> {
    if payload.is_empty() {
        return Err(WireError::CloseTooShort);
    }
    Ok(payload[0])
}

pub fn encode_control_frame(text: &str) -> Bytes {
    encode_frame(frame_type::CONTROL, text.as_bytes())
}

pub fn parse_control_payload(payload: &[u8]) -> Result<String> {
    std::str::from_utf8(payload)
        .map(|s| s.to_owned())
        .map_err(|_| WireError::ControlNotUtf8)
}

pub fn encode_udp_open_frame(hostname: &str, port: u16) -> Bytes {
    let host = hostname.as_bytes();
    let mut out = BytesMut::with_capacity(9 + host.len());
    put_frame_header(&mut out, frame_type::UDP_OPEN, 4 + host.len());
    out.put_u16_le(port);
    out.put_u16_le(host.len() as u16);
    out.extend_from_slice(host);
    out.freeze()
}

pub fn parse_udp_open_payload(payload: &[u8]) -> Result<UdpOpenFrame> {
    if payload.len() < 4 {
        return Err(WireError::UdpOpenTooShort);
    }
    let port = u16::from_le_bytes([payload[0], payload[1]]);
    let host_len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    let start: usize = 4;
    let end = start
        .checked_add(host_len)
        .ok_or(WireError::UdpOpenHostTooShort)?;
    if end > payload.len() {
        return Err(WireError::UdpOpenHostTooShort);
    }
    let hostname = std::str::from_utf8(&payload[start..end])
        .map_err(|_| WireError::HostnameNotUtf8)?
        .to_owned();
    Ok(UdpOpenFrame { port, hostname })
}

pub fn encode_udp_opened_frame(flow_id: u32) -> Bytes {
    let mut out = BytesMut::with_capacity(9);
    put_frame_header(&mut out, frame_type::UDP_OPENED, 4);
    out.put_u32_le(flow_id);
    out.freeze()
}

pub fn parse_udp_opened_payload(payload: &[u8]) -> Result<u32> {
    if payload.len() < 4 {
        return Err(WireError::UdpOpenedTooShort);
    }
    Ok(u32::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3],
    ]))
}

pub fn encode_udp_close_frame(flow_id: u32, reason: u8) -> Bytes {
    let mut out = BytesMut::with_capacity(10);
    put_frame_header(&mut out, frame_type::UDP_CLOSE, 5);
    out.put_u32_le(flow_id);
    out.put_u8(reason);
    out.freeze()
}

pub fn parse_udp_close_payload(payload: &[u8]) -> Result<UdpClose> {
    if payload.len() < 5 {
        return Err(WireError::UdpCloseTooShort);
    }
    Ok(UdpClose {
        flow_id: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
        reason: payload[4],
    })
}

pub fn encode_wt_proxy_open_frame(url: &str) -> Bytes {
    try_encode_wt_proxy_open_frame(url).expect("WT_PROXY_OPEN url length fits u16")
}

pub fn try_encode_wt_proxy_open_frame(url: &str) -> Result<Bytes> {
    encode_wt_proxy_open_with_hashes_frame(url, &[])
}

pub fn encode_wt_proxy_open_with_hashes_frame(
    url: &str,
    cert_hashes: &[[u8; 32]],
) -> Result<Bytes> {
    let bytes = url.as_bytes();
    let url_len = u16::try_from(bytes.len()).map_err(|_| WireError::WtProxyOpenUrlTooLong)?;
    if cert_hashes.len() > MAX_WT_PROXY_CERT_HASHES {
        return Err(WireError::WtProxyOpenTooManyCertHashes(cert_hashes.len()));
    }
    let hash_tail = if cert_hashes.is_empty() {
        0
    } else {
        1 + cert_hashes.len() * (1 + 32)
    };
    let mut out = BytesMut::with_capacity(5 + 2 + bytes.len() + hash_tail);
    put_frame_header(
        &mut out,
        frame_type::WT_PROXY_OPEN,
        2 + bytes.len() + hash_tail,
    );
    out.put_u16_le(url_len);
    out.extend_from_slice(bytes);
    if !cert_hashes.is_empty() {
        out.put_u8(cert_hashes.len() as u8);
        for hash in cert_hashes {
            out.put_u8(32);
            out.extend_from_slice(hash);
        }
    }
    Ok(out.freeze())
}

pub fn parse_wt_proxy_open_payload(payload: &[u8]) -> Result<WtProxyOpenFrame> {
    if payload.len() < 2 {
        return Err(WireError::WtProxyOpenTooShort);
    }
    let len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let end = 2usize
        .checked_add(len)
        .ok_or(WireError::WtProxyOpenUrlTooShort)?;
    if end > payload.len() {
        return Err(WireError::WtProxyOpenUrlTooShort);
    }
    let url = std::str::from_utf8(&payload[2..end])
        .map(|s| s.to_owned())
        .map_err(|_| WireError::WtProxyOpenUrlNotUtf8)?;

    let mut cert_hashes = Vec::new();
    let mut had_cert_hashes = false;
    if payload.len() > end {
        let hash_count = payload[end] as usize;
        if hash_count > MAX_WT_PROXY_CERT_HASHES {
            return Err(WireError::WtProxyOpenTooManyCertHashes(hash_count));
        }
        had_cert_hashes = hash_count > 0;
        let mut offset = end + 1;
        cert_hashes.reserve(hash_count);
        for _ in 0..hash_count {
            if offset >= payload.len() {
                return Err(WireError::WtProxyOpenCertHashTooShort);
            }
            let hash_len = payload[offset] as usize;
            offset += 1;
            let hash_end = offset
                .checked_add(hash_len)
                .ok_or(WireError::WtProxyOpenCertHashTooShort)?;
            if hash_end > payload.len() {
                return Err(WireError::WtProxyOpenCertHashTooShort);
            }
            if hash_len == 32 {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&payload[offset..hash_end]);
                cert_hashes.push(hash);
            }
            offset = hash_end;
        }
        if offset != payload.len() {
            return Err(WireError::WtProxyOpenTrailingBytes);
        }
    }

    Ok(WtProxyOpenFrame {
        url,
        cert_hashes,
        had_cert_hashes,
    })
}

pub fn encode_wt_proxy_opened_frame(session_id: u32) -> Bytes {
    let mut out = BytesMut::with_capacity(9);
    put_frame_header(&mut out, frame_type::WT_PROXY_OPENED, 4);
    out.put_u32_le(session_id);
    out.freeze()
}

pub fn encode_wt_proxy_opened_with_max_datagram_frame(
    session_id: u32,
    max_datagram_size: u32,
) -> Bytes {
    let mut out = BytesMut::with_capacity(13);
    put_frame_header(&mut out, frame_type::WT_PROXY_OPENED, 8);
    out.put_u32_le(session_id);
    out.put_u32_le(max_datagram_size);
    out.freeze()
}

pub fn parse_wt_proxy_opened_payload(payload: &[u8]) -> Result<u32> {
    parse_wt_proxy_opened_ext_payload(payload).map(|opened| opened.session_id)
}

pub fn parse_wt_proxy_opened_ext_payload(payload: &[u8]) -> Result<WtProxyOpened> {
    if payload.len() < 4 {
        return Err(WireError::WtProxyOpenedTooShort);
    }
    let session_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let max_datagram_size = if payload.len() >= 8 {
        Some(u32::from_le_bytes([
            payload[4], payload[5], payload[6], payload[7],
        ]))
    } else {
        None
    };
    Ok(WtProxyOpened {
        session_id,
        max_datagram_size,
    })
}

pub fn encode_wt_proxy_close_frame(session_id: u32, code: u32, reason: &str) -> Bytes {
    let r = reason.as_bytes();
    let mut out = BytesMut::with_capacity(15 + r.len());
    put_frame_header(&mut out, frame_type::WT_PROXY_CLOSE, 10 + r.len());
    out.put_u32_le(session_id);
    out.put_u32_le(code);
    out.put_u16_le(r.len() as u16);
    out.extend_from_slice(r);
    out.freeze()
}

pub fn parse_wt_proxy_close_payload(payload: &[u8]) -> Result<WtProxyClose> {
    if payload.len() < 10 {
        return Err(WireError::WtProxyCloseTooShort);
    }
    let session_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let code = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let len = u16::from_le_bytes([payload[8], payload[9]]) as usize;
    let end = 10usize
        .checked_add(len)
        .ok_or(WireError::WtProxyCloseReasonTooShort)?;
    if end > payload.len() {
        return Err(WireError::WtProxyCloseReasonTooShort);
    }
    let reason = std::str::from_utf8(&payload[10..end])
        .map_err(|_| WireError::WtProxyCloseReasonNotUtf8)?
        .to_owned();
    Ok(WtProxyClose {
        session_id,
        code,
        reason,
    })
}

/// Encode `TUNNEL_OPEN`, `TUNNEL_OPENED` or `TUNNEL_CAPSULES`.
pub fn encode_tunnel_frame(frame_type: u8, tunnel_id: u32, capsules: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(9 + capsules.len());
    put_frame_header(&mut out, frame_type, 4 + capsules.len());
    out.put_u32_le(tunnel_id);
    out.extend_from_slice(capsules);
    out.freeze()
}

pub fn parse_tunnel_payload(payload: &[u8]) -> Result<TunnelFrame> {
    if payload.len() < 4 {
        return Err(WireError::TunnelFrameTooShort);
    }
    Ok(TunnelFrame {
        tunnel_id: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
        capsules: Bytes::copy_from_slice(&payload[4..]),
    })
}

/// Zero-copy [`parse_tunnel_payload`] for callers holding [`Bytes`].
pub fn parse_tunnel_payload_bytes(payload: Bytes) -> Result<TunnelFrame> {
    if payload.len() < 4 {
        return Err(WireError::TunnelFrameTooShort);
    }
    Ok(TunnelFrame {
        tunnel_id: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
        capsules: payload.slice(4..),
    })
}

pub fn encode_tunnel_close_frame(tunnel_id: u32, reason: u8) -> Bytes {
    let mut out = BytesMut::with_capacity(10);
    put_frame_header(&mut out, frame_type::TUNNEL_CLOSE, 5);
    out.put_u32_le(tunnel_id);
    out.put_u8(reason);
    out.freeze()
}

pub fn parse_tunnel_close_payload(payload: &[u8]) -> Result<TunnelClose> {
    if payload.len() < 5 {
        return Err(WireError::TunnelCloseTooShort);
    }
    Ok(TunnelClose {
        tunnel_id: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
        reason: payload[4],
    })
}

/// Encode the priority-prefixed TCP bidi header.
pub fn encode_tcp_stream_header(hostname: &str, port: u16, priority: i32) -> Bytes {
    let host = hostname.as_bytes();
    let mut buf = BytesMut::with_capacity(9 + host.len());
    buf.put_i32_le(priority);
    buf.put_u8(stream_kind::TCP);
    buf.put_u16_le(port);
    buf.put_u16_le(host.len() as u16);
    buf.extend_from_slice(host);
    buf.freeze()
}

/// Encode the priority-prefixed WT_PROXY_SUB bidi header.
pub fn encode_wt_proxy_sub_stream_header(session_id: u32, priority: i32) -> Bytes {
    let mut buf = BytesMut::with_capacity(9);
    buf.put_i32_le(priority);
    buf.put_u8(stream_kind::WT_PROXY_SUB);
    buf.put_u32_le(session_id);
    buf.freeze()
}

/// Encode the priority-prefixed WT_PROXY_UNI bidi header.
pub fn encode_wt_proxy_uni_stream_header(session_id: u32, priority: i32) -> Bytes {
    let mut buf = BytesMut::with_capacity(9);
    buf.put_i32_le(priority);
    buf.put_u8(stream_kind::WT_PROXY_UNI);
    buf.put_u32_le(session_id);
    buf.freeze()
}

/// Try to parse a bidi stream header (priority + kind + kind-specific tail).
/// Returns `Ok(None)` on a short read; the caller should buffer more bytes.
pub fn try_parse_bidi_stream_header(buf: &[u8]) -> Result<Option<(BidiStreamHeader, usize)>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let priority = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let kind = buf[4];
    match kind {
        stream_kind::TCP => {
            if buf.len() < 9 {
                return Ok(None);
            }
            let port = u16::from_le_bytes([buf[5], buf[6]]);
            let host_len = u16::from_le_bytes([buf[7], buf[8]]) as usize;
            let header_end = 9usize.saturating_add(host_len);
            if buf.len() < header_end {
                return Ok(None);
            }
            let hostname = std::str::from_utf8(&buf[9..header_end])
                .map_err(|_| WireError::HostnameNotUtf8)?
                .to_owned();
            Ok(Some((
                BidiStreamHeader {
                    priority,
                    kind: BidiStreamKind::Tcp { port, hostname },
                },
                header_end,
            )))
        }
        stream_kind::WT_PROXY_SUB => {
            if buf.len() < 9 {
                return Ok(None);
            }
            let session_id = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
            Ok(Some((
                BidiStreamHeader {
                    priority,
                    kind: BidiStreamKind::WtProxySub { session_id },
                },
                9,
            )))
        }
        stream_kind::WT_PROXY_UNI => {
            if buf.len() < 9 {
                return Ok(None);
            }
            let session_id = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
            Ok(Some((
                BidiStreamHeader {
                    priority,
                    kind: BidiStreamKind::WtProxyUni { session_id },
                },
                9,
            )))
        }
        other => Err(WireError::UnknownStreamKind(other)),
    }
}

/// Encode a class- and kind-prefixed datagram.
pub fn encode_datagram(class: u8, kind: u8, flow_id: u32, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(6 + payload.len());
    out.put_u8(class);
    out.put_u8(kind);
    out.put_u32_le(flow_id);
    out.extend_from_slice(payload);
    out.freeze()
}

pub fn parse_datagram(raw: &[u8]) -> Result<Datagram> {
    if raw.len() < 6 {
        return Err(WireError::DatagramTooShort);
    }
    Ok(Datagram {
        class: raw[0],
        kind: raw[1],
        flow_id: u32::from_le_bytes([raw[2], raw[3], raw[4], raw[5]]),
        payload: Bytes::copy_from_slice(&raw[6..]),
    })
}

/// Zero-copy [`parse_datagram`] for callers that already hold [`Bytes`].
pub fn parse_datagram_bytes(raw: Bytes) -> Result<Datagram> {
    if raw.len() < 6 {
        return Err(WireError::DatagramTooShort);
    }
    Ok(Datagram {
        class: raw[0],
        kind: raw[1],
        flow_id: u32::from_le_bytes([raw[2], raw[3], raw[4], raw[5]]),
        payload: raw.slice(6..),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    }

    #[test]
    fn frame_roundtrip() {
        let f = encode_frame(frame_type::READY, &[]);
        assert_eq!(hex(&f), "0100000002");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        assert_eq!(parsed.frame_type, frame_type::READY);
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn close_roundtrip() {
        let f = encode_close_frame(0x42);
        assert_eq!(hex(&f), "020000000342");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        assert_eq!(parsed.frame_type, frame_type::CLOSE);
        assert_eq!(parse_close_payload(&parsed.payload).unwrap(), 0x42);
    }

    #[test]
    fn info_roundtrip_no_extensions() {
        let frame = encode_info_frame(&[]);
        let parsed = decode_frame_body(&frame[4..]).unwrap();
        let info = parse_info_payload(&parsed.payload).unwrap();
        assert!(info.extensions.is_empty());
    }

    #[test]
    fn info_roundtrip_with_extensions() {
        let entries = vec![
            ExtensionEntry {
                id: extension::UDP,
                payload: Bytes::new(),
            },
            ExtensionEntry {
                id: extension::WEBTRANSPORT_PROXY,
                payload: Bytes::from_static(&[0xde, 0xad]),
            },
            ExtensionEntry {
                id: extension::WISP_PROXY_CONTROL,
                payload: Bytes::new(),
            },
        ];
        let frame = encode_info_frame(&entries);
        let parsed = decode_frame_body(&frame[4..]).unwrap();
        let info = parse_info_payload(&parsed.payload).unwrap();
        let parsed_ext = parse_extensions(&info.extensions).unwrap();
        assert_eq!(parsed_ext.len(), 3);
        assert_eq!(parsed_ext[0].id, extension::UDP);
        assert!(parsed_ext[0].payload.is_empty());
        assert_eq!(parsed_ext[1].id, extension::WEBTRANSPORT_PROXY);
        assert_eq!(parsed_ext[1].payload.as_ref(), &[0xde, 0xad]);
        assert_eq!(parsed_ext[2].id, extension::WISP_PROXY_CONTROL);
        let set = extension_set(&parsed_ext);
        assert!(set.contains(&extension::UDP));
        assert!(set.contains(&extension::WEBTRANSPORT_PROXY));
        assert!(set.contains(&extension::WISP_PROXY_CONTROL));
    }

    #[test]
    fn udp_open_roundtrip() {
        let f = encode_udp_open_frame("example.com", 53);
        let parsed = decode_frame_body(&f[4..]).unwrap();
        let open = parse_udp_open_payload(&parsed.payload).unwrap();
        assert_eq!(open.port, 53);
        assert_eq!(open.hostname, "example.com");
    }

    #[test]
    fn udp_close_roundtrip() {
        let f = encode_udp_close_frame(0x1234_5678, 0x07);
        let parsed = decode_frame_body(&f[4..]).unwrap();
        let close = parse_udp_close_payload(&parsed.payload).unwrap();
        assert_eq!(close.flow_id, 0x1234_5678);
        assert_eq!(close.reason, 0x07);
    }

    #[test]
    fn wt_proxy_open_roundtrip() {
        let f = encode_wt_proxy_open_frame("https://upstream.example/wisp-wt");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        let open = parse_wt_proxy_open_payload(&parsed.payload).unwrap();
        assert_eq!(open.url, "https://upstream.example/wisp-wt");
        assert!(open.cert_hashes.is_empty());
        assert!(!open.had_cert_hashes);
        // Legacy compact encoding carries no trailing hash count byte.
        assert_eq!(
            parsed.payload.len(),
            2 + "https://upstream.example/wisp-wt".len()
        );
    }

    #[test]
    fn wt_proxy_open_with_hashes_roundtrip() {
        let hashes = [[0x11u8; 32], [0x22u8; 32]];
        let url = "https://pod-1.upstream.example/connect?ticket=abc";
        let f = encode_wt_proxy_open_with_hashes_frame(url, &hashes).unwrap();
        let parsed = decode_frame_body(&f[4..]).unwrap();
        assert_eq!(parsed.frame_type, frame_type::WT_PROXY_OPEN);
        let open = parse_wt_proxy_open_payload(&parsed.payload).unwrap();
        assert_eq!(open.url, url);
        assert_eq!(open.cert_hashes, hashes);
        assert!(open.had_cert_hashes);

        // Debug redacts query string.
        let debug = format!("{open:?}");
        assert!(debug.contains("https://pod-1.upstream.example/connect?<redacted>"));
        assert!(!debug.contains("ticket=abc"));

        // Explicit zero trailing hash count parses as empty hashes.
        let mut zero_hashes = BytesMut::new();
        zero_hashes.put_u16_le(url.len() as u16);
        zero_hashes.extend_from_slice(url.as_bytes());
        zero_hashes.put_u8(0);
        let open_zero = parse_wt_proxy_open_payload(&zero_hashes).unwrap();
        assert_eq!(open_zero.url, url);
        assert!(open_zero.cert_hashes.is_empty());
        assert!(!open_zero.had_cert_hashes);

        // Maximum allowed hash count (16) succeeds.
        let max_hashes: Vec<[u8; 32]> = (0..MAX_WT_PROXY_CERT_HASHES as u8)
            .map(|i| [i; 32])
            .collect();
        let f_max = encode_wt_proxy_open_with_hashes_frame(url, &max_hashes).unwrap();
        let parsed_max = decode_frame_body(&f_max[4..]).unwrap();
        let open_max = parse_wt_proxy_open_payload(&parsed_max.payload).unwrap();
        assert_eq!(open_max.cert_hashes, max_hashes);
        assert!(open_max.had_cert_hashes);
    }

    #[test]
    fn wt_proxy_open_skips_unknown_hash_lengths_and_tracks_presence() {
        let url = b"https://upstream.example/connect";
        let mut mixed = BytesMut::new();
        mixed.put_u16_le(url.len() as u16);
        mixed.extend_from_slice(url);
        mixed.put_u8(2);
        mixed.put_u8(48); // SHA-384 (unknown)
        mixed.extend_from_slice(&[0xaa; 48]);
        mixed.put_u8(32); // SHA-256
        mixed.extend_from_slice(&[0xbb; 32]);
        let parsed = parse_wt_proxy_open_payload(&mixed).unwrap();
        assert!(parsed.had_cert_hashes);
        assert_eq!(parsed.cert_hashes, vec![[0xbb; 32]]);

        // Only unknown hash algorithms -> had_cert_hashes = true, cert_hashes empty (fail-closed).
        let mut only_unknown = BytesMut::new();
        only_unknown.put_u16_le(url.len() as u16);
        only_unknown.extend_from_slice(url);
        only_unknown.put_u8(1);
        only_unknown.put_u8(48);
        only_unknown.extend_from_slice(&[0xaa; 48]);
        let parsed_unknown = parse_wt_proxy_open_payload(&only_unknown).unwrap();
        assert!(parsed_unknown.had_cert_hashes);
        assert!(parsed_unknown.cert_hashes.is_empty());
    }

    #[test]
    fn wt_proxy_open_rejects_malformed_hashes_and_trailing_bytes() {
        let url = b"https://upstream.example";
        let mut base = BytesMut::new();
        base.put_u16_le(url.len() as u16);
        base.extend_from_slice(url);

        // > 16 hashes rejected
        let mut too_many = base.clone();
        too_many.put_u8((MAX_WT_PROXY_CERT_HASHES + 1) as u8);
        assert!(matches!(
            parse_wt_proxy_open_payload(&too_many),
            Err(WireError::WtProxyOpenTooManyCertHashes(17))
        ));

        // Missing hash entry after count
        let mut missing_entry = base.clone();
        missing_entry.put_u8(1);
        assert!(matches!(
            parse_wt_proxy_open_payload(&missing_entry),
            Err(WireError::WtProxyOpenCertHashTooShort)
        ));

        // Truncated 32-byte hash rejected
        let mut truncated = base.clone();
        truncated.put_u8(1);
        truncated.put_u8(32);
        truncated.extend_from_slice(&[0xaa; 31]);
        assert!(matches!(
            parse_wt_proxy_open_payload(&truncated),
            Err(WireError::WtProxyOpenCertHashTooShort)
        ));

        // Truncated unknown-length hash rejected
        let mut truncated_unknown = base.clone();
        truncated_unknown.put_u8(1);
        truncated_unknown.put_u8(48);
        truncated_unknown.extend_from_slice(&[0xaa; 20]);
        assert!(matches!(
            parse_wt_proxy_open_payload(&truncated_unknown),
            Err(WireError::WtProxyOpenCertHashTooShort)
        ));

        // Extra trailing bytes after hash list rejected
        let mut trailing = base.clone();
        trailing.put_u8(1);
        trailing.put_u8(32);
        trailing.extend_from_slice(&[0xaa; 32]);
        trailing.put_u8(0x99);
        assert!(matches!(
            parse_wt_proxy_open_payload(&trailing),
            Err(WireError::WtProxyOpenTrailingBytes)
        ));

        // Extra trailing bytes after explicit zero hash count rejected
        let mut trailing_zero = base.clone();
        trailing_zero.put_u8(0);
        trailing_zero.put_u8(0x01);
        assert!(matches!(
            parse_wt_proxy_open_payload(&trailing_zero),
            Err(WireError::WtProxyOpenTrailingBytes)
        ));
    }

    #[test]
    fn wt_proxy_open_encoder_validates_limits_without_panicking() {
        let oversized_url = format!("https://upstream.example/{}", "a".repeat(u16::MAX as usize));
        assert!(matches!(
            encode_wt_proxy_open_with_hashes_frame(&oversized_url, &[]),
            Err(WireError::WtProxyOpenUrlTooLong)
        ));
        assert!(matches!(
            try_encode_wt_proxy_open_frame(&oversized_url),
            Err(WireError::WtProxyOpenUrlTooLong)
        ));

        let too_many_hashes = vec![[0u8; 32]; MAX_WT_PROXY_CERT_HASHES + 1];
        assert!(matches!(
            encode_wt_proxy_open_with_hashes_frame("https://upstream.example/", &too_many_hashes),
            Err(WireError::WtProxyOpenTooManyCertHashes(17))
        ));

        let way_too_many = vec![[0u8; 32]; 300];
        assert!(matches!(
            encode_wt_proxy_open_with_hashes_frame("https://upstream.example/", &way_too_many),
            Err(WireError::WtProxyOpenTooManyCertHashes(300))
        ));
    }

    #[test]
    fn wt_proxy_open_rejects_truncated_and_non_utf8_urls() {
        assert!(matches!(
            parse_wt_proxy_open_payload(&[4, 0, b'h']),
            Err(WireError::WtProxyOpenUrlTooShort)
        ));
        assert!(matches!(
            parse_wt_proxy_open_payload(&[1, 0, 0xff]),
            Err(WireError::WtProxyOpenUrlNotUtf8)
        ));
    }

    #[test]
    fn wt_proxy_caps_roundtrip() {
        let caps = wt_proxy_cap::CERT_HASHES
            | wt_proxy_cap::UNI_STREAMS
            | wt_proxy_cap::OPENED_MAX_DATAGRAM;
        let encoded = encode_wt_proxy_caps(caps);
        assert_eq!(encoded.len(), 4);
        assert_eq!(parse_wt_proxy_caps(&encoded), caps);
        assert_eq!(parse_wt_proxy_caps(&[]), 0);
        assert_eq!(parse_wt_proxy_caps(&[1, 2, 3]), 0);
    }

    #[test]
    fn wt_proxy_opened_roundtrip() {
        let f = encode_wt_proxy_opened_frame(0xcafe_d00d);
        let parsed = decode_frame_body(&f[4..]).unwrap();
        let id = parse_wt_proxy_opened_payload(&parsed.payload).unwrap();
        assert_eq!(id, 0xcafe_d00d);
        let ext = parse_wt_proxy_opened_ext_payload(&parsed.payload).unwrap();
        assert_eq!(
            ext,
            WtProxyOpened {
                session_id: 0xcafe_d00d,
                max_datagram_size: None,
            }
        );

        let f_ext = encode_wt_proxy_opened_with_max_datagram_frame(0xcafe_d00d, 1184);
        let parsed_ext = decode_frame_body(&f_ext[4..]).unwrap();
        assert_eq!(parsed_ext.payload.len(), 8);
        assert_eq!(
            parse_wt_proxy_opened_payload(&parsed_ext.payload).unwrap(),
            0xcafe_d00d
        );
        assert_eq!(
            parse_wt_proxy_opened_ext_payload(&parsed_ext.payload).unwrap(),
            WtProxyOpened {
                session_id: 0xcafe_d00d,
                max_datagram_size: Some(1184),
            }
        );
    }

    #[test]
    fn wt_proxy_close_roundtrip() {
        let f = encode_wt_proxy_close_frame(0xfeed_face, 0x4242, "bye");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        let close = parse_wt_proxy_close_payload(&parsed.payload).unwrap();
        assert_eq!(close.session_id, 0xfeed_face);
        assert_eq!(close.code, 0x4242);
        assert_eq!(close.reason, "bye");
    }

    #[test]
    fn datagram_roundtrip_udp() {
        let d = encode_datagram(
            datagram_class::INTERACTIVE,
            datagram_kind::UDP,
            0xdead_beef,
            b"abc",
        );
        assert_eq!(hex(&d), "0200efbeadde616263");
        let parsed = parse_datagram(&d).unwrap();
        assert_eq!(parsed.class, datagram_class::INTERACTIVE);
        assert_eq!(parsed.kind, datagram_kind::UDP);
        assert_eq!(parsed.flow_id, 0xdead_beef);
        assert_eq!(parsed.payload.as_ref(), b"abc");
    }

    #[test]
    fn datagram_roundtrip_wt_proxy() {
        let d = encode_datagram(
            datagram_class::NORMAL,
            datagram_kind::WT_PROXY,
            0x0000_0001,
            b"x",
        );
        let parsed = parse_datagram(&d).unwrap();
        assert_eq!(parsed.class, datagram_class::NORMAL);
        assert_eq!(parsed.kind, datagram_kind::WT_PROXY);
        assert_eq!(parsed.flow_id, 1);
    }

    #[test]
    fn datagram_rejects_every_truncated_header() {
        for len in 0..6 {
            assert!(matches!(
                parse_datagram(&[0; 6][..len]),
                Err(WireError::DatagramTooShort)
            ));
        }
    }

    #[test]
    fn tcp_header_roundtrip() {
        let h = encode_tcp_stream_header("example.com", 443, 0x1000);
        let (parsed, consumed) = try_parse_bidi_stream_header(&h).unwrap().unwrap();
        assert_eq!(parsed.priority, 0x1000);
        match parsed.kind {
            BidiStreamKind::Tcp { port, hostname } => {
                assert_eq!(port, 443);
                assert_eq!(hostname, "example.com");
            }
            _ => panic!("expected TCP"),
        }
        assert_eq!(consumed, h.len());
    }

    #[test]
    fn wt_proxy_sub_header_roundtrip() {
        let h = encode_wt_proxy_sub_stream_header(0xaabbccdd, 0x7fff);
        let (parsed, consumed) = try_parse_bidi_stream_header(&h).unwrap().unwrap();
        assert_eq!(parsed.priority, 0x7fff);
        match parsed.kind {
            BidiStreamKind::WtProxySub { session_id } => {
                assert_eq!(session_id, 0xaabbccdd);
            }
            _ => panic!("expected WT_PROXY_SUB"),
        }
        assert_eq!(consumed, h.len());
    }

    #[test]
    fn wt_proxy_uni_header_roundtrip() {
        let h = encode_wt_proxy_uni_stream_header(0x11223344, -12);
        assert_eq!(h[4], stream_kind::WT_PROXY_UNI);
        for len in 5..h.len() {
            assert!(try_parse_bidi_stream_header(&h[..len]).unwrap().is_none());
        }
        let (parsed, consumed) = try_parse_bidi_stream_header(&h).unwrap().unwrap();
        assert_eq!(parsed.priority, -12);
        match parsed.kind {
            BidiStreamKind::WtProxyUni { session_id } => {
                assert_eq!(session_id, 0x11223344);
            }
            _ => panic!("expected WT_PROXY_UNI"),
        }
        assert_eq!(consumed, h.len());
    }

    #[test]
    fn bidi_header_short_returns_none() {
        let buf = [0u8; 4];
        assert!(try_parse_bidi_stream_header(&buf).unwrap().is_none());
    }

    #[test]
    fn wt_proxy_sub_header_waits_for_complete_session_id() {
        let header = encode_wt_proxy_sub_stream_header(7, 0);
        for len in 5..header.len() {
            assert!(try_parse_bidi_stream_header(&header[..len])
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn bidi_header_unknown_kind_errors() {
        let mut buf = BytesMut::new();
        buf.put_i32_le(0);
        buf.put_u8(0xff);
        let err = try_parse_bidi_stream_header(&buf).unwrap_err();
        assert!(matches!(err, WireError::UnknownStreamKind(0xff)));
    }

    #[test]
    fn extensions_short_errors() {
        let buf = [0x01u8, 0x05, 0x00, 0x00, 0x00];
        let err = parse_extensions(&buf).unwrap_err();
        assert!(matches!(err, WireError::ExtensionPayloadTooShort));
    }

    #[test]
    fn tunnel_frames_roundtrip() {
        let capsules = [0x01, 0x00, 0x02, 0x00, 0x01, 0x00];
        let f = encode_tunnel_frame(frame_type::TUNNEL_OPEN, 0x0102_0304, &capsules);
        assert_eq!(hex(&f), "0b0000000b04030201010002000100");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        assert_eq!(parsed.frame_type, frame_type::TUNNEL_OPEN);
        let open = parse_tunnel_payload(&parsed.payload).unwrap();
        assert_eq!(open.tunnel_id, 0x0102_0304);
        assert_eq!(open.capsules.as_ref(), &capsules);

        for ty in [frame_type::TUNNEL_OPENED, frame_type::TUNNEL_CAPSULES] {
            let f = encode_tunnel_frame(ty, 9, &[]);
            let parsed = decode_frame_body(&f[4..]).unwrap();
            assert_eq!(parsed.frame_type, ty);
            let body = parse_tunnel_payload(&parsed.payload).unwrap();
            assert_eq!(body.tunnel_id, 9);
            assert!(body.capsules.is_empty());
        }

        let f = encode_tunnel_close_frame(9, 0x41);
        assert_eq!(hex(&f), "060000000d0900000041");
        let parsed = decode_frame_body(&f[4..]).unwrap();
        assert_eq!(
            parse_tunnel_close_payload(&parsed.payload).unwrap(),
            TunnelClose {
                tunnel_id: 9,
                reason: 0x41
            }
        );
    }

    #[test]
    fn tunnel_frames_reject_short_payloads() {
        assert!(matches!(
            parse_tunnel_payload(&[1, 2, 3]),
            Err(WireError::TunnelFrameTooShort)
        ));
        assert!(matches!(
            parse_tunnel_close_payload(&[1, 2, 3, 4]),
            Err(WireError::TunnelCloseTooShort)
        ));
    }

    #[test]
    fn ip_datagram_roundtrip() {
        let d = encode_datagram(
            datagram_class::INTERACTIVE,
            datagram_kind::IP,
            7,
            &[0x00, 0x45],
        );
        assert_eq!(hex(&d), "0202070000000045");
        let parsed = parse_datagram(&d).unwrap();
        assert_eq!(parsed.kind, datagram_kind::IP);
        assert_eq!(parsed.flow_id, 7);
        assert_eq!(parsed.payload.as_ref(), &[0x00, 0x45]);
    }

    #[test]
    fn ip_tunnel_registers_with_its_payload() {
        let mut reg = ExtensionRegistry::new();
        reg.register::<Udp>()
            .register_raw(IpTunnel::ID, Bytes::from_static(b"WIPT"));
        assert!(reg.contains::<IpTunnel>());
        assert_eq!(IpTunnel::ID, 0xf3);
        let entry = reg.entries().iter().find(|e| e.id == IpTunnel::ID).unwrap();
        assert_eq!(entry.payload.as_ref(), b"WIPT");
    }

    #[test]
    fn extension_registry_register_and_intersect() {
        let mut reg = ExtensionRegistry::new();
        reg.register::<Udp>()
            .register::<WebTransportProxy>()
            .register::<ProxyControl>();
        assert!(reg.contains::<Udp>());
        assert!(reg.contains::<WebTransportProxy>());
        assert!(reg.contains::<ProxyControl>());
        assert_eq!(reg.entries().len(), 3);

        let mut client_ids = std::collections::HashSet::new();
        client_ids.insert(Udp::ID);
        client_ids.insert(ProxyControl::ID);
        let negotiated = reg.intersect_ids(&client_ids);
        assert!(negotiated.contains(&Udp::ID));
        assert!(!negotiated.contains(&WebTransportProxy::ID));
        assert!(negotiated.contains(&ProxyControl::ID));
    }

    #[test]
    fn extension_registry_register_is_idempotent() {
        let mut reg = ExtensionRegistry::new();
        reg.register::<Udp>().register::<Udp>();
        assert_eq!(reg.entries().len(), 1);
        assert_eq!(reg.entries()[0].id, Udp::ID);
    }
}
