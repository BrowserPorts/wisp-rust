use crate::{BlockReason, DetectedProtocol, InspectionDecision};
use wisp_config::WispServerOptions;

pub(crate) struct ClientHello<'a> {
    pub(crate) alpn: Option<DetectedProtocol>,
    pub(crate) sni: Option<&'a str>,
}

pub(crate) fn feed_tls(
    expected_host: Option<&str>,
    buf: &[u8],
    options: &WispServerOptions,
) -> InspectionDecision {
    let blocked = |reason| InspectionDecision::Block { reason };
    if buf.len() >= 2 && buf[1] != 0x03 {
        return blocked(BlockReason::ProtocolNotAllowed);
    }
    // Handshake type 1 is ClientHello; anything else is not a client's first flight.
    if buf.len() >= 6 && buf[5] != 0x01 {
        return blocked(BlockReason::ProtocolNotAllowed);
    }
    if buf.len() < 5 {
        return InspectionDecision::NeedMore;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total = 5_usize.saturating_add(record_len);
    if total as u64 > options.protocol_inspection_max_bytes {
        return blocked(BlockReason::BufferExhausted);
    }
    if buf.len() < total {
        return InspectionDecision::NeedMore;
    }
    let Some(hello) = parse_client_hello(&buf[..total]) else {
        return blocked(BlockReason::ProtocolNotAllowed);
    };
    if let Some(expected) = expected_host {
        let matches = hello
            .sni
            .is_some_and(|sni| crate::host_matches(sni, expected));
        if !matches {
            return blocked(BlockReason::HostMismatch);
        }
    }
    let detected = hello.alpn.unwrap_or(DetectedProtocol::Https);
    if hello.alpn.is_none() && !options.protocol_inspection_allow_tls_without_alpn {
        return blocked(BlockReason::TlsWithoutAlpnDisallowed);
    }
    crate::gate(detected, options, false, BlockReason::ProtocolNotAllowed)
}

fn read_u16(buf: &[u8], i: usize) -> Option<u16> {
    let bytes = buf.get(i..i + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(crate) fn parse_client_hello(buf: &[u8]) -> Option<ClientHello<'_>> {
    if buf.len() < 9 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let handshake_len =
        (usize::from(buf[6]) << 16) | (usize::from(buf[7]) << 8) | usize::from(buf[8]);
    if handshake_len.saturating_add(9) > buf.len() {
        return None;
    }
    let mut i = 43;
    if buf.len() <= i {
        return None;
    }
    let sid_len = usize::from(*buf.get(i)?);
    i += 1 + sid_len;
    let cs_len = usize::from(read_u16(buf, i)?);
    i += 2 + cs_len;
    let cm_len = usize::from(*buf.get(i)?);
    i += 1 + cm_len;
    let ext_total = usize::from(read_u16(buf, i)?);
    i += 2;
    let end = i.checked_add(ext_total)?;
    if end > buf.len() {
        return None;
    }
    let mut hello = ClientHello {
        alpn: None,
        sni: None,
    };
    while i < end {
        if i + 4 > end {
            return None;
        }
        let ext_type = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([buf[i + 2], buf[i + 3]]));
        let body_start = i + 4;
        let body_end = body_start.checked_add(ext_len)?;
        if body_end > end {
            return None;
        }
        match ext_type {
            0x0000 if hello.sni.is_none() => {
                hello.sni = parse_sni(&buf[body_start..body_end])?;
            }
            0x0010 => {
                if ext_len < 2 {
                    return None;
                }
                let list_len =
                    usize::from(u16::from_be_bytes([buf[body_start], buf[body_start + 1]]));
                let mut j = body_start + 2;
                if j.checked_add(list_len)? != body_end {
                    return None;
                }
                while j < body_end {
                    let plen = usize::from(*buf.get(j)?);
                    j += 1;
                    let protocol_end = j.checked_add(plen)?;
                    if plen == 0 || protocol_end > body_end {
                        return None;
                    }
                    let detected = match &buf[j..protocol_end] {
                        b"http/1.1" => Some(DetectedProtocol::Https),
                        b"h2" => Some(DetectedProtocol::Http2),
                        b"h3" => Some(DetectedProtocol::H3),
                        _ => None,
                    };
                    if hello.alpn.is_none() {
                        hello.alpn = detected;
                    }
                    j = protocol_end;
                }
            }
            _ => {}
        }
        i = body_end;
    }
    Some(hello)
}

/// First `host_name` entry of a server_name extension body.
fn parse_sni(body: &[u8]) -> Option<Option<&str>> {
    if body.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let list = body.get(2..2 + list_len)?;
    let mut j = 0;
    while j < list.len() {
        if j + 3 > list.len() {
            return None;
        }
        let name_type = list[j];
        let name_len = usize::from(u16::from_be_bytes([list[j + 1], list[j + 2]]));
        let name = list.get(j + 3..j + 3 + name_len)?;
        if name_type == 0 {
            return std::str::from_utf8(name).ok().map(Some);
        }
        j += 3 + name_len;
    }
    Some(None)
}
