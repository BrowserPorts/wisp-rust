use crate::throttle::{ThrottleShard, REPORT_BURST, REPORT_TRACKED_KEYS_PER_SHARD, REPORT_WINDOW};
use crate::types::{gate_hostname, ConnectionContext, MAX_REPORT_ORIGIN_BYTES};
use crate::{
    create_report, emit_report, set_report_hook, Report, ReportCategory, ReportErrorType,
    ReportInput, StreamType, Transport,
};
use std::sync::Arc;
use std::time::Instant;
use wisp_iphash::hash_client_ip_keyed;

#[test]
fn report_codes_are_stable() {
    assert_eq!(
        ReportErrorType::OriginBlocked.definition().report_code,
        "WISP_ORIGIN_BLOCKED"
    );
    assert_eq!(
        ReportErrorType::IpHashBanned.definition().report_code,
        "WISP_IP_HASH_BANNED"
    );
}

#[test]
fn categories_are_stable() {
    assert!(matches!(
        ReportErrorType::ConnectionRateLimited.definition().category,
        ReportCategory::RateLimit
    ));
    assert!(matches!(
        ReportErrorType::ProxyControlSwitch.definition().category,
        ReportCategory::ProxyControl
    ));
}

#[test]
fn report_origin_is_truncated_on_a_char_boundary() {
    let long = format!("https://{}", "\u{e9}".repeat(10_000));
    let r = create_report(
        ReportErrorType::OriginBlocked,
        ReportInput {
            origin: Some(long.clone()),
            ..Default::default()
        },
    );
    let origin = r.origin.expect("origin kept");
    assert!(origin.len() <= MAX_REPORT_ORIGIN_BYTES);
    assert!(long.starts_with(&origin));
    let short = create_report(
        ReportErrorType::OriginBlocked,
        ReportInput {
            origin: Some("https://example.com".to_owned()),
            ..Default::default()
        },
    );
    assert_eq!(short.origin.as_deref(), Some("https://example.com"));
}

#[test]
fn create_report_inherits_context() {
    let r = create_report(
        ReportErrorType::OriginBlocked,
        ReportInput {
            context: Some(ConnectionContext {
                client_ip_hash: Some("hashy".to_owned()),
                transport: Some(Transport::Wt),
                origin: Some("https://example.com".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert_eq!(r.ip_hash.as_deref(), Some("hashy"));
    assert_eq!(r.origin.as_deref(), Some("https://example.com"));
    assert!(matches!(r.transport, Some(Transport::Wt)));
}

#[test]
fn serializes_with_snake_case_category() {
    let r = create_report(ReportErrorType::HostPolicyBlocked, ReportInput::default());
    let s = serde_json::to_string(&r).unwrap();
    assert!(s.contains("\"category\":\"security\""), "{s}");
    assert!(s.contains("\"error_type\":\"host_policy_blocked\""), "{s}");
}

#[test]
fn emit_report_does_not_panic() {
    emit_report(
        ReportErrorType::OriginBlocked,
        ReportInput {
            origin: Some("https://example.test".to_owned()),
            transport: Some(Transport::Ws),
            ..Default::default()
        },
    );
}

#[test]
fn kind_matches_the_serialized_name() {
    use ReportErrorType::*;
    for error_type in [
        IpHashBanned,
        OriginBlocked,
        ClientBlocked,
        ConnectionRateLimited,
        ConnectionLimit,
        HostPolicyBlocked,
        ProxyHopLimitExceeded,
        ProxyControlSwitch,
    ] {
        let serialized = serde_json::to_value(error_type).unwrap();
        assert_eq!(serialized.as_str(), Some(error_type.kind()));
    }
}

#[test]
fn create_report_hashes_a_bare_client_ip() {
    let r = create_report(
        ReportErrorType::ClientBlocked,
        ReportInput {
            context: Some(ConnectionContext {
                client_ip: Some("203.0.113.5".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert_eq!(
        r.ip_hash,
        hash_client_ip_keyed(Some("203.0.113.5")),
        "derived hash must match the one the transports ban on"
    );
}

#[test]
fn hostname_is_dropped_unless_enabled() {
    assert_eq!(gate_hostname(Some("example.com".to_owned()), false), None);
    assert_eq!(
        gate_hostname(Some("example.com".to_owned()), true).as_deref(),
        Some("example.com")
    );
    assert_eq!(gate_hostname(None, true), None);
}

#[test]
fn detail_lists_present_fields_in_order() {
    let r = create_report(
        ReportErrorType::ConnectionRateLimited,
        ReportInput {
            transport: Some(Transport::Ws),
            origin: Some("https://example.test".to_owned()),
            transport_close_code: Some(429),
            limit_type: Some("connection_start".to_owned()),
            ..Default::default()
        },
    );
    assert_eq!(
        r.detail().as_deref(),
        Some(
            "transport=ws origin=https://example.test limit_type=connection_start \
             transport_close_code=429"
        )
    );
    let bare = create_report(ReportErrorType::ClientBlocked, ReportInput::default());
    assert_eq!(bare.detail(), None);
}

#[test]
fn hook_receives_emitted_reports() {
    use std::sync::mpsc;
    let marker = "https://hook-test.example";
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    set_report_hook(Some(Arc::new(move |report: &Report| {
        if report.origin.as_deref() == Some(marker) {
            let _ = tx.lock().unwrap().send((
                report.report_code,
                report.error_type.kind(),
                report.ip_hash.clone(),
            ));
        }
    })));
    emit_report(
        ReportErrorType::IpHashBanned,
        ReportInput {
            origin: Some(marker.to_owned()),
            ip_hash: Some("hashy".to_owned()),
            ..Default::default()
        },
    );
    let (code, kind, ip_hash) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(code, "WISP_IP_HASH_BANNED");
    assert_eq!(kind, "ip_hash_banned");
    assert_eq!(ip_hash.as_deref(), Some("hashy"));

    set_report_hook(None);
    emit_report(
        ReportErrorType::IpHashBanned,
        ReportInput {
            origin: Some(marker.to_owned()),
            ..Default::default()
        },
    );
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(50))
            .is_err(),
        "a removed hook must not be called"
    );
}

#[test]
fn detail_escapes_values_that_could_forge_fields() {
    let r = create_report(
        ReportErrorType::OriginBlocked,
        ReportInput {
            origin: Some("https://a.test hostname=evil.test\nport=22".to_owned()),
            ..Default::default()
        },
    );
    assert_eq!(
        r.detail().as_deref(),
        Some("origin=https://a.test%20hostname=evil.test%0Aport=22")
    );
    assert_eq!(
        r.fields(),
        vec![(
            "origin",
            "https://a.test hostname=evil.test\nport=22".to_owned()
        )]
    );
}

#[test]
fn fields_match_detail_for_plain_values() {
    let r = create_report(
        ReportErrorType::ConnectionLimit,
        ReportInput {
            transport: Some(Transport::Wt),
            port: Some(443),
            stream_type: Some(StreamType::Tcp),
            amount: Some(7),
            wisp_close_code: Some(0x48),
            ..Default::default()
        },
    );
    let joined = r
        .fields()
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(r.detail().as_deref(), Some(joined.as_str()));
    assert!(joined.starts_with("transport=wt port=443"));
}

#[test]
fn throttle_caps_a_hash_per_window_and_refreshes() {
    let mut shard = ThrottleShard::default();
    let start = Instant::now();
    for _ in 0..REPORT_BURST {
        assert!(shard.admit(Some("h1"), start));
    }
    assert!(!shard.admit(Some("h1"), start));
    assert!(shard.admit(Some("h2"), start));
    assert!(shard.admit(Some("h1"), start + REPORT_WINDOW));
}

#[test]
fn throttle_stays_bounded_and_never_blocks_new_hashes() {
    let mut shard = ThrottleShard::default();
    let now = Instant::now();
    for index in 0..REPORT_TRACKED_KEYS_PER_SHARD + 100 {
        assert!(shard.admit(Some(&format!("hash-{index}")), now));
    }
    assert!(shard.windows.len() <= REPORT_TRACKED_KEYS_PER_SHARD);
    assert!(shard.admit(Some("late"), now));
    assert!(shard.admit(Some("later"), now + REPORT_WINDOW));
    assert!(shard.windows.len() < 10);
}
