use crate::{BlockReason, DetectedProtocol, InspectionDecision};
use wisp_config::WispServerOptions;

pub(crate) const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Methods a proxied HTTP/1.x request may start with, each with the space that
/// ends it. CONNECT and TRACE are deliberately absent: CONNECT opens a second
/// tunnel to a host of the client's choosing and TRACE reflects headers.
const HTTP_METHODS: [&[u8]; 7] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
];

/// Longest request line accepted before the stream is rejected.
const MAX_REQUEST_LINE: usize = 8 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MethodPrefix {
    /// `buf` starts with an accepted method and its trailing space.
    Complete,
    /// `buf` is a proper prefix of an accepted method.
    Partial,
    None,
}

pub(crate) fn http_method_prefix(buf: &[u8]) -> MethodPrefix {
    let mut partial = false;
    for method in HTTP_METHODS {
        if buf.starts_with(method) {
            return MethodPrefix::Complete;
        }
        partial |= method.starts_with(buf);
    }
    if partial {
        MethodPrefix::Partial
    } else {
        MethodPrefix::None
    }
}

pub(crate) fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub(crate) fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Accepts only origin-form targets. Absolute-form (`GET http://host/`) and
/// authority-form targets name a destination other than the one dialed.
pub(crate) fn check_request_line(line: &[u8]) -> Option<()> {
    if !line.iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return None;
    }
    let mut parts = line.split(|&byte| byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if !HTTP_METHODS
        .iter()
        .any(|allowed| &allowed[..allowed.len() - 1] == method)
    {
        return None;
    }
    if version != b"HTTP/1.1" && version != b"HTTP/1.0" {
        return None;
    }
    if target.first() == Some(&b'/') || (method == b"OPTIONS" && target == b"*") {
        Some(())
    } else {
        None
    }
}

pub(crate) struct HeadInfo<'a> {
    pub(crate) websocket: bool,
    pub(crate) host: Option<&'a str>,
}

/// Scans the header block (the bytes after the request line up to and
/// including the blank line). An `Upgrade` naming anything but websocket is
/// refused, and so is a request with more than one `Host`.
pub(crate) fn scan_headers(head: &[u8]) -> Option<HeadInfo<'_>> {
    let mut upgrade = false;
    let mut connection = false;
    let mut host: Option<&str> = None;
    for line in head.split(|&byte| byte == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r")?;
        if line.is_empty() {
            break;
        }
        let colon = line.iter().position(|&byte| byte == b':')?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty()
            || !name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            || value.iter().any(|&byte| byte < b' ' && byte != b'\t')
        {
            return None;
        }
        let is = |wanted: &str| name.eq_ignore_ascii_case(wanted.as_bytes());
        if is("upgrade") {
            let value = std::str::from_utf8(value).ok()?;
            for token in value.split(',').map(str::trim) {
                if !token.eq_ignore_ascii_case("websocket") {
                    return None;
                }
            }
            upgrade = true;
        } else if is("connection") {
            let value = std::str::from_utf8(value).ok()?;
            connection |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if is("host") {
            if host.is_some() {
                return None;
            }
            let value = std::str::from_utf8(value).ok()?;
            host = Some(value.trim());
        }
    }
    Some(HeadInfo {
        websocket: upgrade && connection,
        host,
    })
}

/// Strips a `:port` from a Host header value, keeping an IPv6 literal whole.
fn host_without_port(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => &value[..close + 2],
            None => value,
        };
    }
    match value.split_once(':') {
        Some((host, _port)) => host,
        None => value,
    }
}

pub(crate) fn feed_http1(
    inspector: &mut crate::Inspector,
    buf: &[u8],
    options: &WispServerOptions,
) -> InspectionDecision {
    let blocked = |reason| InspectionDecision::Block { reason };
    let max_bytes = options.protocol_inspection_max_bytes;

    if inspector.line_end.is_none() {
        // A CRLF split across two feeds starts one byte before the resume point.
        let from = inspector.line_scan.saturating_sub(1);
        #[cfg(test)]
        {
            inspector.scanned += (buf.len() - from) as u64;
        }
        inspector.line_end = find_crlf(&buf[from..]).map(|at| from + at);
        inspector.line_scan = buf.len();
    }
    let Some(line_end) = inspector.line_end else {
        if buf.len() > MAX_REQUEST_LINE || (buf.len() as u64) >= max_bytes {
            return blocked(BlockReason::BufferExhausted);
        }
        return InspectionDecision::NeedMore;
    };
    if !inspector.request_line_checked {
        if line_end > MAX_REQUEST_LINE {
            return blocked(BlockReason::BufferExhausted);
        }
        if check_request_line(&buf[..line_end]).is_none() {
            return blocked(BlockReason::ProtocolNotAllowed);
        }
        inspector.request_line_checked = true;
    }

    let from = inspector.head_scan.saturating_sub(3).max(line_end);
    #[cfg(test)]
    {
        inspector.scanned += (buf.len() - from) as u64;
    }
    let Some(at) = find_head_end(&buf[from..]) else {
        inspector.head_scan = buf.len();
        if (buf.len() as u64) >= max_bytes {
            return blocked(BlockReason::BufferExhausted);
        }
        return InspectionDecision::NeedMore;
    };
    let head_end = from + at + 4;

    let Some(head) = scan_headers(&buf[line_end..head_end]) else {
        return blocked(BlockReason::ProtocolNotAllowed);
    };
    if let Some(expected) = &inspector.expected_host {
        let matches = head
            .host
            .is_some_and(|host| crate::host_matches(host_without_port(host), expected));
        if !matches {
            return blocked(BlockReason::HostMismatch);
        }
    }
    let protocol = if head.websocket {
        DetectedProtocol::Ws
    } else {
        DetectedProtocol::Http
    };
    crate::gate(protocol, options, false, BlockReason::ProtocolNotAllowed)
}
