use crate::http::HTTP2_PREFACE;
use crate::{
    inspect, inspect_for_host, BlockReason, DetectedProtocol, InspectionDecision, Inspector,
};
use wisp_config::{AllowedProtocol, WispServerOptions};

fn opts() -> WispServerOptions {
    WispServerOptions::default()
}

#[test]
fn detects_http1() {
    let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert_eq!(
        inspect(buf, &opts()),
        InspectionDecision::Allow(DetectedProtocol::Http)
    );
}

#[test]
fn detects_websocket() {
    let buf =
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n";
    assert_eq!(
        inspect(buf, &opts()),
        InspectionDecision::Allow(DetectedProtocol::Ws)
    );
}

#[test]
fn waits_for_complete_http_headers_before_classifying() {
    let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
    assert_eq!(inspect(buf, &opts()), InspectionDecision::NeedMore);
}

#[test]
fn websocket_cannot_pass_as_http_from_a_partial_header() {
    let mut options = opts();
    options.protocol_inspection_allowed_protocols = vec![AllowedProtocol::Http];
    let partial = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
    assert_eq!(inspect(partial, &options), InspectionDecision::NeedMore);
    let complete =
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n";
    assert!(matches!(
        inspect(complete, &options),
        InspectionDecision::Block {
            reason: BlockReason::ProtocolNotAllowed
        }
    ));
}

#[test]
fn waits_for_the_full_tls_record() {
    let buf = [0x16, 0x03, 0x03, 0x00, 0x20, 0x01];
    assert_eq!(inspect(&buf, &opts()), InspectionDecision::NeedMore);
}

#[test]
fn detects_h2c_preface() {
    let mut o = opts();
    o.protocol_inspection_allow_h2c = true;
    let r = inspect(HTTP2_PREFACE, &o);
    assert_eq!(r, InspectionDecision::Allow(DetectedProtocol::Http2));
}

#[test]
fn blocks_h2c_when_disallowed() {
    let mut o = opts();
    o.protocol_inspection_allow_h2c = false;
    let r = inspect(HTTP2_PREFACE, &o);
    assert!(matches!(
        r,
        InspectionDecision::Block {
            reason: BlockReason::H2cDisallowed
        }
    ));
}

#[test]
fn quic_shape_on_tcp_is_rejected_on_the_first_byte() {
    let buf = [0xC0u8; 64];
    let r = inspect(&buf, &opts());
    assert!(matches!(
        r,
        InspectionDecision::Block {
            reason: BlockReason::ProtocolNotAllowed
        }
    ));
    assert!(matches!(
        inspect(&buf[..1], &opts()),
        InspectionDecision::Block { .. }
    ));
}

#[test]
fn need_more_on_short_buffer() {
    let r = inspect(b"GE", &opts());
    assert_eq!(r, InspectionDecision::NeedMore);
}

#[test]
fn inspection_disabled_short_circuits() {
    let mut o = opts();
    o.protocol_inspection = false;
    let r = inspect(b"\x00\x00\x00", &o);
    assert_eq!(r, InspectionDecision::Allow(DetectedProtocol::Unknown));
}

fn blocked(decision: InspectionDecision, expected: BlockReason) {
    assert_eq!(decision, InspectionDecision::Block { reason: expected });
}

/// A minimal ClientHello record carrying the given SNI and ALPN entries.
fn client_hello(sni: Option<&str>, alpn: &[&str]) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let mut list = vec![0u8];
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn drip_fed_request_scans_in_linear_time() {
    let mut options = opts();
    options.protocol_inspection_max_bytes = 1 << 20;
    let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    request.resize(request.len() + 200_000, b'a');
    let mut inspector = Inspector::new(Some("example.com"));
    for end in 1..=request.len() {
        assert_eq!(
            inspector.feed(&request[..end], &options),
            InspectionDecision::NeedMore,
            "at {end}"
        );
    }
    assert!(
        inspector.scanned <= 4 * request.len() as u64,
        "scanned {} bytes for a {} byte request",
        inspector.scanned,
        request.len()
    );
}

#[test]
fn drip_fed_request_completes_and_classifies() {
    let request = b"GET /chat HTTP/1.1\r\nHost: Example.COM.:8080\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";
    let mut inspector = Inspector::new(Some("example.com"));
    let mut last = InspectionDecision::NeedMore;
    for end in 1..=request.len() {
        last = inspector.feed(&request[..end], &opts());
        if end < request.len() {
            assert_eq!(last, InspectionDecision::NeedMore, "at {end}");
        }
    }
    assert_eq!(last, InspectionDecision::Allow(DetectedProtocol::Ws));
}

#[test]
fn crlf_split_across_feeds_is_found() {
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let mut inspector = Inspector::new(None);
    assert_eq!(
        inspector.feed(&request[..15], &opts()),
        InspectionDecision::NeedMore
    );
    assert_eq!(
        inspector.feed(&request[..16], &opts()),
        InspectionDecision::NeedMore
    );
    assert_eq!(
        inspector.feed(request, &opts()),
        InspectionDecision::Allow(DetectedProtocol::Http)
    );
}

#[test]
fn connect_and_trace_are_rejected() {
    for line in [
        &b"CONNECT evil.example:22 HTTP/1.1\r\nHost: evil.example:22\r\n\r\n"[..],
        b"TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ] {
        blocked(inspect(line, &opts()), BlockReason::ProtocolNotAllowed);
    }
    blocked(inspect(b"CONN", &opts()), BlockReason::ProtocolNotAllowed);
    blocked(inspect(b"TR", &opts()), BlockReason::ProtocolNotAllowed);
}

#[test]
fn absolute_form_and_authority_form_targets_are_rejected() {
    for target in [
        "http://evil.example/",
        "HTTPS://evil.example/",
        "evil.example:80",
        "",
    ] {
        let request = format!("GET {target} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        blocked(
            inspect(request.as_bytes(), &opts()),
            BlockReason::ProtocolNotAllowed,
        );
    }
    let asterisk = b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert_eq!(
        inspect(asterisk, &opts()),
        InspectionDecision::Allow(DetectedProtocol::Http)
    );
}

#[test]
fn bad_request_line_is_rejected_before_the_headers_arrive() {
    blocked(
        inspect(b"GET http://evil.example/ HTTP/1.1\r\n", &opts()),
        BlockReason::ProtocolNotAllowed,
    );
    blocked(
        inspect(b"GET / HTTP/2\r\n", &opts()),
        BlockReason::ProtocolNotAllowed,
    );
}

#[test]
fn non_websocket_upgrade_is_rejected() {
    for value in ["h2c", "tcp", "websocket, h2c"] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: {value}\r\nConnection: upgrade\r\n\r\n"
        );
        blocked(
            inspect(request.as_bytes(), &opts()),
            BlockReason::ProtocolNotAllowed,
        );
    }
}

#[test]
fn a_bare_line_feed_in_the_headers_is_rejected() {
    blocked(
        inspect(
            b"GET / HTTP/1.1\r\nHost: example.com\nX: y\r\n\r\n",
            &opts(),
        ),
        BlockReason::ProtocolNotAllowed,
    );
}

#[test]
fn body_bytes_after_the_headers_are_not_parsed() {
    let mut request = b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    request.extend_from_slice(&[0xff, 0xfe, 0x00]);
    assert_eq!(
        inspect(&request, &opts()),
        InspectionDecision::Allow(DetectedProtocol::Http)
    );
}

#[test]
fn host_header_must_match_the_connect_host() {
    let request = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let check =
        |host: &str, connect: &str| inspect_for_host(request(host).as_bytes(), &opts(), connect);
    let allow = InspectionDecision::Allow(DetectedProtocol::Http);
    assert_eq!(check("example.com", "example.com"), allow);
    assert_eq!(check("EXAMPLE.com.", "example.COM"), allow);
    assert_eq!(check("example.com:8080", "example.com"), allow);
    blocked(
        check("evil.example", "example.com"),
        BlockReason::HostMismatch,
    );
    blocked(
        check("example.com.evil.example", "example.com"),
        BlockReason::HostMismatch,
    );
    assert_eq!(check("anything.example", "203.0.113.9"), allow);
    assert_eq!(check("anything.example", "[2001:db8::1]"), allow);
    blocked(
        inspect_for_host(b"GET / HTTP/1.0\r\n\r\n", &opts(), "example.com"),
        BlockReason::HostMismatch,
    );
    blocked(
        inspect_for_host(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: evil.example\r\n\r\n",
            &opts(),
            "example.com",
        ),
        BlockReason::ProtocolNotAllowed,
    );
}

#[test]
fn tls_sni_must_match_the_connect_host() {
    let mut options = opts();
    options.protocol_inspection_allowed_protocols =
        vec![AllowedProtocol::Https, AllowedProtocol::Http2];
    let hello = client_hello(Some("Example.COM"), &["h2"]);
    assert_eq!(
        inspect_for_host(&hello, &options, "example.com."),
        InspectionDecision::Allow(DetectedProtocol::Http2)
    );
    blocked(
        inspect_for_host(&hello, &options, "other.example"),
        BlockReason::HostMismatch,
    );
    let no_sni = client_hello(None, &["h2"]);
    blocked(
        inspect_for_host(&no_sni, &options, "example.com"),
        BlockReason::HostMismatch,
    );
    assert_eq!(
        inspect_for_host(&no_sni, &options, "203.0.113.9"),
        InspectionDecision::Allow(DetectedProtocol::Http2)
    );
    assert_eq!(
        inspect(&hello, &options),
        InspectionDecision::Allow(DetectedProtocol::Http2)
    );
}

#[test]
fn tls_hello_split_across_feeds_waits_then_checks_sni() {
    let hello = client_hello(Some("example.com"), &["http/1.1"]);
    let mut inspector = Inspector::new(Some("evil.example"));
    for end in 1..hello.len() {
        assert_eq!(
            inspector.feed(&hello[..end], &opts()),
            InspectionDecision::NeedMore,
            "at {end}"
        );
    }
    blocked(inspector.feed(&hello, &opts()), BlockReason::HostMismatch);
}
