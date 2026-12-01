//! HTTP/HTTPS/H2c/WS/H3 packet inspection.
//!
//! Ships a focused subset that detects the common shapes (HTTP/1.x request
//! line, HTTP/2 connection preface, TLS ClientHello marker, WebSocket Upgrade)
//! so the server can gate against `protocol_inspection_allowed_protocols`
//! without a full HPACK decoder. Returns `NeedMore` until enough bytes are
//! buffered or the configured `protocol_inspection_max_bytes` cap is hit.
//! [`Inspector`] keeps its scan offsets between calls, so a client that drips
//! one byte at a time costs linear work, and it rejects a stream as soon as
//! the first bytes match no accepted protocol.

#![forbid(unsafe_code)]

mod http;
mod tls;

#[cfg(test)]
mod tests;

use wisp_config::{AllowedProtocol, WispServerOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtocol {
    Http,
    Https,
    Http2,
    Ws,
    H3,
    Unknown,
}

impl DetectedProtocol {
    fn as_allowed(self) -> Option<AllowedProtocol> {
        match self {
            Self::Http => Some(AllowedProtocol::Http),
            Self::Https => Some(AllowedProtocol::Https),
            Self::Http2 => Some(AllowedProtocol::Http2),
            Self::Ws => Some(AllowedProtocol::Ws),
            Self::H3 => Some(AllowedProtocol::H3),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionDecision {
    Allow(DetectedProtocol),
    NeedMore,
    Block { reason: BlockReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// Protocol not in `protocol_inspection_allowed_protocols`.
    ProtocolNotAllowed,
    /// H2c (HTTP/2 cleartext preface) and the policy disallows it.
    H2cDisallowed,
    /// TLS ClientHello with no ALPN and the policy disallows it.
    TlsWithoutAlpnDisallowed,
    /// Inspection buffer exceeded `max_bytes` without a decision.
    BufferExhausted,
    /// The TLS SNI or HTTP Host does not name the host the client asked to dial.
    HostMismatch,
}

/// One-shot detector: feed the first chunk of client bytes; returns a decision
/// or `NeedMore`. Rescans `buf` from the start on every call, so callers that
/// buffer a drip-fed stream should hold an [`Inspector`] instead.
pub fn inspect(buf: &[u8], options: &WispServerOptions) -> InspectionDecision {
    Inspector::new(None).feed(buf, options)
}

/// Like [`inspect`], and additionally requires the TLS SNI or HTTP Host to
/// match `connect_host` (see [`Inspector::new`]).
pub fn inspect_for_host(
    buf: &[u8],
    options: &WispServerOptions,
    connect_host: &str,
) -> InspectionDecision {
    Inspector::new(Some(connect_host)).feed(buf, options)
}

/// Incremental detector for one stream. `feed` takes the whole buffer
/// accumulated so far (it only ever grows) and resumes scanning from the
/// offsets saved by the previous call, so total work is linear in the bytes
/// received no matter how finely the client splits them.
#[derive(Debug, Default)]
pub struct Inspector {
    /// Normalized CONNECT hostname the SNI or Host must match. `None` when no
    /// check applies: no hostname given, or the CONNECT target was an IP literal.
    pub(crate) expected_host: Option<String>,
    /// Bytes already searched for the end of the request line.
    pub(crate) line_scan: usize,
    pub(crate) line_end: Option<usize>,
    pub(crate) request_line_checked: bool,
    /// Bytes already searched for the blank line that ends the headers.
    pub(crate) head_scan: usize,
    /// Bytes examined by the incremental searches, for the linear-time test.
    #[cfg(test)]
    pub(crate) scanned: u64,
}

impl Inspector {
    /// `connect_host` is the hostname the client asked the proxy to dial. An
    /// IP literal (bare or bracketed) disables the SNI and Host check, since
    /// no name can be fronted behind it.
    pub fn new(connect_host: Option<&str>) -> Self {
        let expected_host = connect_host.and_then(|host| {
            let normalized = normalize_host(host);
            if normalized.parse::<std::net::IpAddr>().is_ok() {
                None
            } else {
                Some(normalized)
            }
        });
        Self {
            expected_host,
            ..Self::default()
        }
    }

    pub fn feed(&mut self, buf: &[u8], options: &WispServerOptions) -> InspectionDecision {
        if !options.protocol_inspection {
            return InspectionDecision::Allow(DetectedProtocol::Unknown);
        }
        if buf.is_empty() {
            return InspectionDecision::NeedMore;
        }
        let max_bytes = options.protocol_inspection_max_bytes;
        if (buf.len() as u64) > max_bytes {
            return InspectionDecision::Block {
                reason: BlockReason::BufferExhausted,
            };
        }

        if buf.starts_with(http::HTTP2_PREFACE) {
            return gate(
                DetectedProtocol::Http2,
                options,
                !options.protocol_inspection_allow_h2c,
                BlockReason::H2cDisallowed,
            );
        }
        if buf[0] == 0x16 {
            return tls::feed_tls(self.expected_host.as_deref(), buf, options);
        }

        // Reject as soon as the first bytes cannot begin any accepted protocol,
        // instead of buffering up to the cap waiting for a request line.
        let preface_partial = http::HTTP2_PREFACE.starts_with(buf);
        match http::http_method_prefix(buf) {
            http::MethodPrefix::Partial => return InspectionDecision::NeedMore,
            http::MethodPrefix::Complete => {}
            http::MethodPrefix::None if preface_partial => return InspectionDecision::NeedMore,
            http::MethodPrefix::None => {
                return InspectionDecision::Block {
                    reason: BlockReason::ProtocolNotAllowed,
                };
            }
        }
        http::feed_http1(self, buf, options)
    }
}

pub(crate) fn gate(
    detected: DetectedProtocol,
    options: &WispServerOptions,
    forced_block: bool,
    forced_reason: BlockReason,
) -> InspectionDecision {
    if forced_block {
        return InspectionDecision::Block {
            reason: forced_reason,
        };
    }
    if let Some(allowed) = detected.as_allowed() {
        if !options
            .protocol_inspection_allowed_protocols
            .contains(&allowed)
        {
            return InspectionDecision::Block {
                reason: BlockReason::ProtocolNotAllowed,
            };
        }
    }
    InspectionDecision::Allow(detected)
}

fn strip_host_syntax(raw: &str) -> &str {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.strip_suffix('.').unwrap_or(unbracketed)
}

/// Lowercases and drops brackets and one trailing dot, so `Example.COM.`,
/// `example.com` and `[::1]` compare the way DNS and URLs treat them.
fn normalize_host(raw: &str) -> String {
    strip_host_syntax(raw).to_ascii_lowercase()
}

/// Compares `raw` against an already-normalized `expected` hostname without
/// allocating a temporary `String`.
pub(crate) fn host_matches(raw: &str, expected: &str) -> bool {
    strip_host_syntax(raw).eq_ignore_ascii_case(expected)
}
