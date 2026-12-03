use crate::cidr::parse_cidr;
use crate::client_ip::cidr_contains;
use crate::options::MAX_ENDPOINT_PATH_TOKEN_BYTES;
use crate::*;
use sha2::{Digest, Sha256};

#[test]
fn defaults_are_stable() {
    let o = WispServerOptions::default();
    assert_eq!(o.endpoint, "/wisp");
    assert_eq!(o.port_whitelist, Some(vec![80, 443]));
    assert!(o.block_blank_origins);
    assert_eq!(o.buffer_size, 256);
    assert_eq!(o.continue_threshold, 128);
    assert_eq!(o.max_pending_packets_per_stream, 512);
    assert_eq!(o.max_pending_bytes_per_stream, 4 * 1024 * 1024);
    assert_eq!(o.max_binary_frame_bytes, 256 * 1024);
    assert_eq!(o.max_egress_queue_bytes, 8 * 1024 * 1024);
    assert_eq!(o.max_ingress_bytes_per_connection, 8 * 1024 * 1024);
    assert_eq!(o.max_buffered_bytes_total, 128 * 1024 * 1024);
    assert_eq!(o.parse_real_ip_from, vec!["127.0.0.1", "::1"]);
    assert_eq!(o.rate_limit_backend, RateLimitBackend::Memory);
}

#[test]
fn flow_control_limits_cover_advertised_window() {
    let mut options = WispServerOptions::default();
    options.max_pending_packets_per_stream = options.buffer_size - 1;
    assert!(options.validate().is_err());

    options = WispServerOptions::default();
    options.max_pending_bytes_per_stream = options.max_binary_frame_bytes - 1;
    assert!(options.validate().is_ok());
    options.max_ingress_bytes_per_connection = 0;
    assert!(options.validate().is_err());
    options = WispServerOptions::default();
    options.max_buffered_bytes_total = 0;
    assert!(options.validate().is_err());

    options = WispServerOptions::default();
    options.continue_threshold = options.buffer_size;
    assert!(options.validate().is_err());
}

#[test]
fn resolve_client_ip_trust_boundary() {
    let mut o = WispServerOptions {
        parse_real_ip: true,
        parse_real_ip_from: vec!["10.0.0.0/8".to_owned(), "127.0.0.1".to_owned()],
        ..Default::default()
    };

    assert_eq!(
        resolve_client_ip("203.0.113.9", Some("1.2.3.4"), &o),
        "203.0.113.9"
    );
    assert_eq!(
        resolve_client_ip("10.1.2.3", Some("1.2.3.4, 10.9.9.9"), &o),
        "1.2.3.4"
    );
    assert_eq!(resolve_client_ip("10.1.2.3", None, &o), "10.1.2.3");
    let compiled = ClientIpPolicy::from_options(&o);
    assert_eq!(
        compiled.resolve_client_ip("10.1.2.3", Some("1.2.3.4, 10.9.9.9")),
        "1.2.3.4"
    );
    o.parse_real_ip = false;
    assert_eq!(
        resolve_client_ip("10.1.2.3", Some("1.2.3.4"), &o),
        "10.1.2.3"
    );
}

fn trusting(from: &[&str]) -> WispServerOptions {
    WispServerOptions {
        parse_real_ip: true,
        parse_real_ip_from: from.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    }
}

#[test]
fn malformed_forwarded_entries_do_not_reject_the_upgrade() {
    let o = trusting(&["127.0.0.1", "::1"]);
    let resolve = |xff: &str| resolve_client_ip_checked("127.0.0.1", Some(xff), &o);
    assert_eq!(resolve("unknown").as_deref(), Some("127.0.0.1"));
    assert_eq!(resolve("").as_deref(), Some("127.0.0.1"));
    assert_eq!(resolve(" , ,").as_deref(), Some("127.0.0.1"));
    assert_eq!(resolve("1.2.3.4:5678").as_deref(), Some("1.2.3.4"));
    assert_eq!(resolve("[2001:db8::7]:443").as_deref(), Some("2001:db8::7"));
    assert_eq!(resolve("[2001:db8::7]").as_deref(), Some("2001:db8::7"));
    assert_eq!(resolve("1.2.3.4,, ").as_deref(), Some("1.2.3.4"));
    assert_eq!(resolve(",1.2.3.4").as_deref(), Some("1.2.3.4"));
    assert_eq!(resolve("9.9.9.9, unknown").as_deref(), Some("127.0.0.1"));
    assert_eq!(
        resolve("9.9.9.9, unknown, ::1").as_deref(),
        Some("::1"),
        "falls back to the nearest trusted hop"
    );
    assert_eq!(resolve("1.2.3.4:99999").as_deref(), Some("127.0.0.1"));
    assert_eq!(resolve("1.2.3.4:").as_deref(), Some("127.0.0.1"));
    assert_eq!(
        resolve("6.6.6.6, 1.2.3.4, 127.0.0.1").as_deref(),
        Some("1.2.3.4")
    );
    assert_eq!(resolve("::1, 127.0.0.1").as_deref(), Some("::1"));
    assert_eq!(
        resolve_client_ip_checked("203.0.113.9", Some("1.2.3.4"), &o),
        None
    );
    assert_eq!(resolve_client_ip_checked("127.0.0.1", None, &o), None);
    assert_eq!(
        resolve_client_ip("127.0.0.1", Some("unknown"), &o),
        "127.0.0.1"
    );
}

#[test]
fn operator_trusted_proxy_list_replaces_the_loopback_default() {
    let raw = r#"
        [wisp.client]
        parse_real_ip = true
        parse_real_ip_from = ["127.0.0.1", "::1", "173.245.48.0/20"]
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert_eq!(
        o.base.parse_real_ip_from,
        vec!["127.0.0.1", "::1", "173.245.48.0/20"]
    );
    assert!(is_trusted_proxy_ip("173.245.48.9", &o.base));
    assert!(!is_trusted_proxy_ip("173.245.64.9", &o.base));
}

#[test]
fn cidr_prefixes_are_validated() {
    for bad in [
        "10.0.0.0/+8",
        "10.0.0.0/",
        "10.0.0.0/33",
        "10.0.0.0/-1",
        "10.0.0.0/8/9",
        "10.0.0.0/0x8",
        "2001:db8::/129",
        "",
        "unknown",
        "::ffff:10.0.0.0/64",
    ] {
        let o = WispServerOptions {
            parse_real_ip_from: vec![bad.to_owned()],
            ..Default::default()
        };
        assert!(o.validate().is_err(), "{bad:?} should be rejected");
    }
    for good in [
        "10.0.0.0/8",
        "10.0.0.1",
        "2001:db8::/32",
        "::1",
        "::ffff:10.0.0.0/104",
    ] {
        let o = WispServerOptions {
            parse_real_ip_from: vec![good.to_owned()],
            ..Default::default()
        };
        assert!(o.validate().is_ok(), "{good:?} should be accepted");
    }
}

#[test]
fn mapped_ipv6_cidr_matches_the_mapped_ipv4_address() {
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert!(cidr_contains("::ffff:10.0.0.0/104", ip("10.1.2.3")));
    assert!(cidr_contains("::ffff:10.0.0.0/104", ip("::ffff:10.1.2.3")));
    assert!(cidr_contains("::ffff:a00:0/104", ip("10.1.2.3")));
    assert!(!cidr_contains("::ffff:10.0.0.0/104", ip("11.0.0.1")));
    assert!(cidr_contains("::ffff:10.0.0.1", ip("10.0.0.1")));
    assert!(!cidr_contains("::ffff:10.0.0.1", ip("10.0.0.2")));
    assert!(cidr_contains("::ffff:0.0.0.0/96", ip("203.0.113.5")));
    assert!(!cidr_contains("::ffff:0.0.0.0/96", ip("2001:db8::1")));
    assert!(!cidr_contains("::ffff:10.0.0.0/64", ip("10.1.2.3")));
    assert!(parse_cidr("::ffff:10.0.0.0/64").is_err());
}

#[test]
fn catch_all_rules_cover_one_family() {
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert!(cidr_contains("0.0.0.0/0", ip("203.0.113.5")));
    assert!(!cidr_contains("0.0.0.0/0", ip("2001:db8::1")));
    assert!(cidr_contains("::/0", ip("2001:db8::1")));
    assert!(!cidr_contains("::/0", ip("203.0.113.5")));
    let o = WispServerOptions {
        parse_real_ip_from: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        ..Default::default()
    };
    assert!(o.validate().is_ok());
}

#[test]
fn trusted_edge_secret_comes_from_toml_and_is_validated() {
    let raw = format!(
        r#"
        [wisp_websocket]
        enabled = true
        host = "127.0.0.1"
        port = 4001
        ingress_mode = "trusted_edge"
        trusted_edge_secret = "{}"
    "#,
        "s".repeat(32)
    );
    let cfg = parse_toml(&raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    let secret = o.websocket.trusted_edge_secret.as_ref().expect("secret");
    assert_eq!(secret.as_bytes(), "s".repeat(32).as_bytes());
    assert!(o.validate().is_ok());
    assert!(
        !format!("{o:?}").contains(&"s".repeat(32)),
        "the secret must not appear in Debug output"
    );

    let mut short = o.clone();
    short.websocket.trusted_edge_secret = Some(Secret::new("s".repeat(31)));
    assert!(short.validate().is_err());
    short.websocket.trusted_edge_secret = Some(Secret::new(""));
    assert!(short.validate().is_err());

    let mut unset = o;
    unset.websocket.trusted_edge_secret = None;
    assert!(unset.validate().is_ok());
}

#[test]
fn redis_backend_requires_complete_explicit_config() {
    let mut o = WispServerOptions {
        rate_limit_backend: RateLimitBackend::Redis,
        ..Default::default()
    };
    assert!(o.validate().is_err());
    o.redis_rate_limit_url = Some("redis://127.0.0.1/".to_owned());
    assert!(o.validate().is_ok());

    o.redis_rate_limit_hash_tag = "bad{tag}".to_owned();
    assert!(o.validate().is_err());
    o.redis_rate_limit_hash_tag = "rate-limit".to_owned();
    o.redis_rate_limit_key_prefix = "bad{prefix}".to_owned();
    assert!(o.validate().is_err());
    o.redis_rate_limit_key_prefix = "wisp".to_owned();
}

#[test]
fn memory_backend_rejects_redis_options() {
    let o = WispServerOptions {
        redis_rate_limit_url: Some("redis://127.0.0.1/".to_owned()),
        ..Default::default()
    };
    assert!(o.validate().is_err());
}

#[test]
fn automatic_backend_is_rejected() {
    let raw = r#"
        [wisp.rate_limit]
        backend = "auto"
    "#;
    assert!(parse_toml(raw, "test").is_err());
}

#[test]
fn wt_defaults() {
    let o = WispWtServerOptions::default();
    assert_eq!(o.base.endpoint, "/wisp-wt");
    assert_eq!(o.host, "0.0.0.0");
    assert_eq!(o.port, 4433);
    assert_eq!(o.max_datagram_bytes, 65_535);
}

#[test]
fn trusted_edge_rejects_public_bind() {
    let mut options = WispWtServerOptions::default();
    options.websocket.enabled = true;
    options.websocket.ingress_mode = IngressMode::TrustedEdge;
    options.websocket.host = "0.0.0.0".to_owned();
    assert!(options.validate().is_err());
    options.websocket.host = "127.0.0.1".to_owned();
    assert!(options.validate().is_ok());
}

#[test]
fn direct_plain_accepts_only_loopback_bind() {
    let mut options = WispWtServerOptions::default();
    options.websocket.enabled = true;
    options.websocket.ingress_mode = IngressMode::DirectPlain;
    options.websocket.host = "127.0.0.1".into();
    assert!(options.validate().is_ok());

    options.websocket.host = "0.0.0.0".into();
    assert!(options.validate().is_err());
}

#[test]
fn direct_tls_rejects_missing_identity() {
    let mut options = WispWtServerOptions::default();
    options.websocket.enabled = true;
    assert!(options.validate().is_err());
}

#[test]
fn normalize_endpoint_examples() {
    assert_eq!(normalize_endpoint(""), "/wisp");
    assert_eq!(normalize_endpoint("/"), "/");
    assert_eq!(normalize_endpoint("wisp"), "/wisp");
    assert_eq!(normalize_endpoint("/wisp/"), "/wisp");
    assert_eq!(normalize_endpoint("/wisp-wt//"), "/wisp-wt");
}

#[test]
fn endpoint_token_examples() {
    assert_eq!(
        endpoint_path_token("/wisp/token-1", "/wisp"),
        Some("token-1")
    );
    assert_eq!(
        endpoint_path_token("/wisp/token-1/", "/wisp"),
        Some("token-1")
    );
    assert_eq!(endpoint_path_token("/wisp", "/wisp"), None);
    assert_eq!(endpoint_path_token("/wisp/a/b", "/wisp"), None);
    let long = format!("/wisp/{}/", "a".repeat(487));
    assert_eq!(endpoint_path_token(&long, "/wisp").map(str::len), Some(487));
    let too_long = format!("/wisp/{}/", "a".repeat(MAX_ENDPOINT_PATH_TOKEN_BYTES + 1));
    assert_eq!(endpoint_path_token(&too_long, "/wisp"), None);
}

#[test]
fn parse_minimal_toml() {
    let raw = r#"
        [wisp_wt]
        enabled = true
        host = "127.0.0.1"
        port = 5433
        cert_path = "/etc/cert.pem"
        key_path = "/etc/key.pem"
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(o.enabled);
    assert_eq!(o.host, "127.0.0.1");
    assert_eq!(o.port, 5433);
    assert_eq!(o.cert_path.as_deref(), Some("/etc/cert.pem"));
}

#[test]
fn parses_auth_toml() {
    let raw = r#"
        [wisp.auth]
        required = true
        token_path = true
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(o.base.auth.required);
    assert!(o.base.auth.token_path);
}

#[test]
fn rejects_unknown_keys() {
    let raw = r#"
        [wisp_wt]
        enabled = true
        mystery = 1
    "#;
    let err = parse_toml(raw, "test").expect_err("unknown key should reject");
    let s = format!("{err}");
    assert!(s.contains("mystery"), "{s}");
}

#[test]
fn domain_policy_has_one_canonical_name() {
    let raw = r#"
        [wisp.destination]
        domain_blacklist = ["bad.example"]
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert_eq!(
        o.base.domain_blacklist.as_deref(),
        Some(&["bad.example".to_owned()][..])
    );
    let legacy = r#"
        [wisp.destination]
        hostname_blacklist = ["bad.example"]
    "#;
    assert!(parse_toml(legacy, "test").is_err());
}

#[test]
fn fixed_transport_engine_rejects_engine_selector() {
    let raw = r#"
        [wisp_wt]
        wt_engine = "msquic"
    "#;
    assert!(parse_toml(raw, "test").is_err());
}

#[test]
fn removed_hop_limit_is_rejected() {
    let raw = r#"
        [wisp.proxy]
        max_session_hops = -1
    "#;
    assert!(parse_toml(raw, "test").is_err());
}

#[test]
fn limit_negative_sentinel_is_unlimited() {
    let raw = r#"
        [wisp.limits]
        max_connection_starts_per_minute = -1
        max_tcp_bytes_per_ip_per_second = -1
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert_eq!(o.base.max_connection_starts_per_minute, u64::MAX);
    assert_eq!(o.base.max_tcp_bytes_per_ip_per_second, u64::MAX);
}

#[test]
fn limit_non_negative_maps_through() {
    let raw = r#"
        [wisp.limits]
        max_connection_starts_per_minute = 4096
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert_eq!(o.base.max_connection_starts_per_minute, 4096);
}

#[test]
fn limit_rejects_bad_string() {
    let raw = r#"
        [wisp.limits]
        max_connection_starts_per_minute = "banana"
    "#;
    assert!(parse_toml(raw, "test").is_err());
}

#[test]
fn parse_wisp_websocket_block() {
    let raw = r#"
        [wisp_wt]
        cert_path = "/etc/wt.pem"
        key_path = "/etc/wt.key"

        [wisp_websocket]
        enabled = true
        host = "127.0.0.1"
        port = 8443
        endpoint = "wisp-ws"

        [wisp_proxy_control]
        enabled = true
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(o.websocket.enabled);
    assert_eq!(o.websocket.host, "127.0.0.1");
    assert_eq!(o.websocket.port, 8443);
    assert_eq!(o.websocket.endpoint.as_deref(), Some("/wisp-ws"));
    assert_eq!(o.websocket.cert_path, None);
    assert_eq!(o.websocket.key_path, None);
    assert_eq!(o.cert_path.as_deref(), Some("/etc/wt.pem"));
    assert!(o.proxy_control_enabled);
}

#[test]
fn ws_disabled_by_default() {
    let raw = r#"
        [wisp_wt]
        enabled = true
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(!o.websocket.enabled);
    assert!(!o.proxy_control_enabled);
    assert!(!o.webtransport_proxy_enabled);
    assert!(!o.webtransport_proxy_allow_cert_hashes);
}

#[test]
fn parses_webtransport_proxy_limits() {
    let raw = r#"
        [wisp_wt]
        enabled = true
        cert_path = "/etc/wt.pem"
        key_path = "/etc/wt.key"
        webtransport_proxy_enabled = true
        webtransport_proxy_allow_cert_hashes = true
        max_proxy_sessions_per_connection = 3
        max_proxy_substreams_per_session = 24
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(o.webtransport_proxy_enabled);
    assert!(o.webtransport_proxy_allow_cert_hashes);
    assert_eq!(o.max_proxy_sessions_per_connection, 3);
    assert_eq!(o.max_proxy_substreams_per_session, 24);
    o.validate().expect("valid WT proxy settings");
}

#[test]
fn webtransport_proxy_requires_webtransport_listener() {
    let options = WispWtServerOptions {
        webtransport_proxy_enabled: true,
        ..Default::default()
    };
    assert!(options.validate().is_err());
}

#[test]
fn ws_bind_addr_and_proxy_control_override() {
    let raw = r#"
        [wisp_wt]
        cert_path = "/etc/wt.pem"
        key_path = "/etc/wt.key"

        [wisp_websocket]
        enabled = true
        bind_addr = "[::]:8443"
        proxy_control_enabled = true
    "#;
    let cfg = parse_toml(raw, "test").expect("parse");
    let o = build_wisp_wt_options(&cfg);
    assert!(o.websocket.enabled);
    assert_eq!(o.websocket.bind_addr.as_deref(), Some("[::]:8443"));
    assert_eq!(o.websocket.proxy_control_enabled, Some(true));
    assert!(!o.proxy_control_enabled);
}

#[test]
fn hashed_token_file_loads_and_reloads() {
    let path = std::env::temp_dir().join(format!(
        "wisp-token-test-{}-{}.toml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let first = hex::encode(Sha256::digest(b"first-secret"));
    std::fs::write(
        &path,
        format!(
            "version = 1\n[[tokens]]\nid = \"first\"\nsha256 = \"{first}\"\n[tokens.policy]\nport_whitelist = [443]\n"
        ),
    )
    .expect("write token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("set token permissions");
    }
    let resolver = ReloadingTokenResolver::load(&path).expect("load tokens");
    let policy = futures::executor::block_on(resolver.resolve("first-secret".to_owned()))
        .expect("known token");
    assert_eq!(policy.port_whitelist, Some(vec![443]));

    let second = hex::encode(Sha256::digest(b"second-secret"));
    std::fs::write(
        &path,
        format!("version = 1\n[[tokens]]\nid = \"second\"\nsha256 = \"{second}\"\n"),
    )
    .expect("replace token file");
    resolver.reload().expect("reload tokens");
    assert!(futures::executor::block_on(resolver.resolve("first-secret".to_owned())).is_none());
    assert!(futures::executor::block_on(resolver.resolve("second-secret".to_owned())).is_some());
    std::fs::remove_file(path).expect("remove token file");
}

#[test]
fn ws_section_rejects_unknown_keys() {
    let raw = r#"
        [wisp_websocket]
        enabled = true
        mystery = "?"
    "#;
    let err = parse_toml(raw, "test").expect_err("unknown key should reject");
    assert!(format!("{err}").contains("mystery"));
}

#[test]
fn auth_registry_rejects_invalid_profile_names() {
    let reg = WispAuthRegistry::default();
    assert!(!reg.register_profile("".to_owned(), WispServerOptions::default()));
    assert!(!reg.register_profile("a/b".to_owned(), WispServerOptions::default()));
    assert!(reg.register_profile("good".to_owned(), WispServerOptions::default()));
    assert!(reg.profile("good").is_some());
}

#[test]
fn limit_option_fields_are_all_options_and_match_the_toml_limits() {
    let serialized = serde_json::to_value(WispServerOptions::default()).unwrap();
    for name in LIMIT_OPTION_FIELDS {
        assert!(serialized.get(*name).is_some(), "{name} is not an option");
    }
    let toml_limits = [
        "max_dns_resolutions_per_ip_per_minute",
        "max_dns_resolutions_per_minute",
        "max_unique_hostnames_per_ip_per_minute",
        "max_connection_starts_per_ip_per_minute",
        "max_connection_starts_per_minute",
        "max_tcp_stream_opens_per_connection_per_minute",
        "max_tcp_stream_opens_per_ip_per_minute",
        "max_tcp_bytes_per_connection_per_second",
        "max_tcp_bytes_per_ip_per_second",
        "max_datagrams_per_connection_per_second",
        "max_datagram_bytes_per_connection_per_second",
        "max_datagrams_per_ip_per_second",
        "max_datagram_bytes_per_ip_per_second",
        "max_control_messages_per_connection_per_minute",
        "max_control_messages_per_ip_per_minute",
        "max_binary_packets_per_connection_per_minute",
    ];
    assert_eq!(toml_limits.len(), LIMIT_OPTION_FIELDS.len());
    let source = include_str!("toml.rs");
    for snake in toml_limits {
        assert!(
            source.contains(&format!("pub {snake}: Option<Limit>,")),
            "{snake} is not a Limit in the TOML"
        );
        let camel: String = snake
            .split('_')
            .enumerate()
            .map(|(i, part)| {
                if i == 0 {
                    part.to_owned()
                } else {
                    part[..1].to_uppercase() + &part[1..]
                }
            })
            .collect();
        assert!(LIMIT_OPTION_FIELDS.contains(&camel.as_str()), "{camel}");
    }
}

#[test]
fn patch_minus_one_means_unlimited_for_limit_fields_only() {
    let mut patch = serde_json::json!({
        "maxTcpBytesPerIpPerSecond": -1,
        "maxConnectionStartsPerMinute": -1.0,
        "maxDnsResolutionsPerMinute": -1,
        "streamLimitPerHost": -1,
        "maxDatagramsPerIpPerSecond": 7,
        "maxConnections": -1,
    });
    minus_one_to_unlimited(&mut patch);
    assert_eq!(patch["maxTcpBytesPerIpPerSecond"], u64::MAX);
    assert_eq!(patch["maxConnectionStartsPerMinute"], u64::MAX);
    assert_eq!(patch["maxDnsResolutionsPerMinute"], u64::MAX);
    assert_eq!(patch["streamLimitPerHost"], -1);
    assert_eq!(patch["maxDatagramsPerIpPerSecond"], 7);
    assert_eq!(
        patch["maxConnections"], -1,
        "plain counters keep their value"
    );
}

#[test]
fn reported_sentinel_is_minus_one_and_round_trips() {
    let options = WispServerOptions {
        max_tcp_bytes_per_ip_per_second: u64::MAX,
        max_connection_starts_per_minute: 30,
        stream_limit_per_host: -1,
        ..WispServerOptions::default()
    };
    let mut reported = serde_json::to_value(&options).unwrap();
    unlimited_to_minus_one(&mut reported);
    assert_eq!(reported["maxTcpBytesPerIpPerSecond"], -1);
    assert_eq!(reported["maxConnectionStartsPerMinute"], 30);
    assert_eq!(reported["streamLimitPerHost"], -1);

    minus_one_to_unlimited(&mut reported);
    let back: WispServerOptions = serde_json::from_value(reported).unwrap();
    assert_eq!(back, options);
}

fn tweaked(edit: impl FnOnce(&mut WispServerOptions)) -> WispServerOptions {
    let mut options = WispServerOptions::default();
    edit(&mut options);
    options
}

#[test]
fn zero_rate_limits_are_rejected_but_documented_zeroes_stay() {
    assert!(WispServerOptions::default().validate().is_ok());
    assert!(tweaked(|o| o.max_connection_starts_per_minute = 0)
        .validate()
        .is_err());
    assert!(tweaked(|o| o.max_connection_starts_per_minute = u64::MAX)
        .validate()
        .is_ok());
    assert!(tweaked(|o| o.max_dns_resolutions_per_ip_per_minute = 0)
        .validate()
        .is_err());

    let o = WispServerOptions {
        max_connections: 0,
        max_connections_per_ip: 0,
        stream_limit_total: 0,
        max_binary_packets_per_connection_per_minute: 0,
        ..WispServerOptions::default()
    };
    assert!(o.validate().is_ok());

    assert!(tweaked(|o| o.stream_limit_per_host = 0).validate().is_err());
    assert!(tweaked(|o| o.stream_limit_per_host = -5)
        .validate()
        .is_err());
    assert!(tweaked(|o| o.stream_limit_per_host = 4).validate().is_ok());
    assert!(tweaked(|o| o.datagram_rate_limit_strikes = 0)
        .validate()
        .is_err());
    assert!(tweaked(|o| o.handshake_timeout_ms = Some(0))
        .validate()
        .is_err());
}

#[test]
fn host_byte_and_ipv6_prefix_bounds() {
    assert!(tweaked(|o| o.max_host_bytes = 256).validate().is_err());
    assert!(tweaked(|o| o.max_host_bytes = 255).validate().is_ok());
    assert!(tweaked(|o| o.max_host_bytes = 0).validate().is_err());

    assert_eq!(WispServerOptions::default().rate_limit_ipv6_prefix, 56);
    assert!(tweaked(|o| o.rate_limit_ipv6_prefix = 128)
        .validate()
        .is_err());
    assert!(tweaked(|o| o.rate_limit_ipv6_prefix = 48)
        .validate()
        .is_ok());
}

#[test]
fn global_budgets_are_backstops() {
    let o = WispServerOptions::default();
    assert!(o.max_connection_starts_per_minute >= 200 * o.max_connection_starts_per_ip_per_minute);
    assert!(o.max_dns_resolutions_per_minute >= 200 * o.max_dns_resolutions_per_ip_per_minute);
}

#[test]
fn token_without_profile_uses_the_base_profile() {
    let registry = WispAuthRegistry::default();
    let startup = WispServerOptions::default();
    let mut patched = startup.clone();
    patched.max_tcp_stream_opens_per_ip_per_minute = 7;
    assert!(registry.register_profile(WISP_BASE_LIMIT_PROFILE.to_owned(), patched));

    let resolved = registry
        .resolve_policy(WispAuthTokenPolicy::default(), &startup)
        .expect("policy resolves");
    assert_eq!(resolved.options.max_tcp_stream_opens_per_ip_per_minute, 7);

    let bare = WispAuthRegistry::default();
    let resolved = bare
        .resolve_policy(WispAuthTokenPolicy::default(), &startup)
        .expect("policy resolves");
    assert_eq!(
        resolved.options.max_tcp_stream_opens_per_ip_per_minute,
        startup.max_tcp_stream_opens_per_ip_per_minute
    );
}

#[test]
fn rate_limit_ipv6_prefix_parses_from_toml() {
    let parsed = parse_toml("[wisp.rate_limit]\nipv6_prefix = 48\n", "test").unwrap();
    let options = build_wisp_wt_options(&parsed);
    assert_eq!(options.base.rate_limit_ipv6_prefix, 48);
}

fn token_policy(json: serde_json::Value) -> WispAuthTokenPolicy {
    serde_json::from_value(json).expect("policy")
}

#[test]
fn token_policy_rejects_unknown_fields() {
    assert!(serde_json::from_value::<WispAuthTokenPolicy>(
        serde_json::json!({ "portWhitlist": [443] })
    )
    .is_err());
    assert!(
        serde_json::from_value::<WispAuthTokenPolicy>(serde_json::json!({
            "hostPortWhitelist": [{ "host": "a.example", "port": 1, "extra": 1 }]
        }))
        .is_err()
    );
    assert!(::toml::from_str::<WispAuthTokenPolicy>("port_whitlist = [443]\n").is_err());
    let policy = token_policy(serde_json::json!({ "hostnameBlacklist": ["bad.example"] }));
    assert_eq!(
        policy.domain_blacklist,
        Some(vec!["bad.example".to_owned()])
    );
}

#[test]
fn token_policy_only_narrows_the_base() {
    let base = WispServerOptions {
        domain_blacklist: Some(vec!["a.example".to_owned()]),
        port_whitelist: Some(vec![80, 443]),
        udp_port_whitelist: Some(vec![443, 3478]),
        ..WispServerOptions::default()
    };
    let out = token_policy(serde_json::json!({
        "portWhitelist": [443, 8080],
        "domainBlacklist": ["b.example"],
        "allowPrivateIps": true,
        "allowDirectIp": true,
        "allowLoopbackIps": true,
    }))
    .apply_to(&base);
    assert_eq!(out.port_whitelist, Some(vec![443]));
    assert_eq!(out.udp_port_whitelist, Some(vec![443]));
    assert_eq!(
        out.domain_blacklist,
        Some(vec!["a.example".to_owned(), "b.example".to_owned()])
    );
    assert!(!out.allow_private_ips && !out.allow_direct_ip && !out.allow_loopback_ips);

    let open = WispServerOptions {
        port_whitelist: None,
        ..WispServerOptions::default()
    };
    let out = token_policy(serde_json::json!({ "portWhitelist": [22] })).apply_to(&open);
    assert_eq!(out.port_whitelist, Some(vec![22]));

    let permissive = WispServerOptions {
        allow_direct_ip: true,
        ..WispServerOptions::default()
    };
    let out = token_policy(serde_json::json!({ "allowDirectIp": false })).apply_to(&permissive);
    assert!(!out.allow_direct_ip);
}

#[test]
fn token_with_empty_or_disjoint_whitelist_is_refused() {
    let registry = WispAuthRegistry::default();
    let base = WispServerOptions::default();
    for policy in [
        serde_json::json!({ "portWhitelist": [] }),
        serde_json::json!({ "domainWhitelist": [] }),
        serde_json::json!({ "ipWhitelist": [] }),
        serde_json::json!({ "portWhitelist": [8080] }),
        serde_json::json!({ "ipWhitelist": ["not-an-ip"] }),
    ] {
        assert!(
            registry
                .resolve_policy(token_policy(policy.clone()), &base)
                .is_none(),
            "{policy} must be refused"
        );
    }
    assert!(registry
        .resolve_policy(
            token_policy(serde_json::json!({ "portWhitelist": [443] })),
            &base
        )
        .is_some());
}

#[test]
fn empty_whitelists_fail_validation_and_none_stays_unrestricted() {
    assert!(WispServerOptions::default().validate().is_ok());
    for edit in [
        (|o: &mut WispServerOptions| o.port_whitelist = Some(vec![])) as fn(&mut _),
        |o| o.udp_port_whitelist = Some(vec![]),
        |o| o.domain_whitelist = Some(vec![]),
        |o| o.ip_whitelist = Some(vec![]),
        |o| o.client_ip_whitelist = Some(vec![]),
    ] {
        let mut o = WispServerOptions::default();
        edit(&mut o);
        assert!(o.validate().is_err());
    }
    let mut o = WispServerOptions {
        client_ip_whitelist: Some(vec![]),
        ..WispServerOptions::default()
    };
    assert!(!is_client_ip_allowed("203.0.113.1", &o));
    o.client_ip_whitelist = None;
    assert!(is_client_ip_allowed("203.0.113.1", &o));
}

#[test]
fn invalid_domain_and_origin_patterns_fail_validation() {
    for edit in [
        (|o: &mut WispServerOptions| o.domain_blacklist = Some(vec!["bad..example".to_owned()]))
            as fn(&mut _),
        |o| o.domain_whitelist = Some(vec!["*".to_owned()]),
        |o| o.origin_blacklist = Some(vec!["https://*.example.com:abc".to_owned()]),
        |o| o.origin_whitelist = Some(vec!["example.com".to_owned()]),
    ] {
        let mut o = WispServerOptions::default();
        edit(&mut o);
        assert!(o.validate().is_err());
    }
    let o = WispServerOptions {
        domain_blacklist: Some(vec!["*.Example.COM.".to_owned()]),
        origin_whitelist: Some(vec!["https://*.example.com".to_owned()]),
        ..WispServerOptions::default()
    };
    assert!(o.validate().is_ok());
}

#[test]
fn udp_port_whitelist_parses_under_destination() {
    let parsed = parse_toml(
        "[wisp.destination]\nport_whitelist = [80, 443]\nudp_port_whitelist = [443]\n",
        "test",
    )
    .unwrap();
    let options = build_wisp_wt_options(&parsed);
    assert_eq!(options.base.udp_port_whitelist, Some(vec![443]));
    assert_eq!(
        build_wisp_wt_options(&parse_toml("", "test").unwrap())
            .base
            .udp_port_whitelist,
        None
    );
}

#[test]
fn token_file_rejects_misspelled_or_empty_policies() {
    let digest = hex::encode(Sha256::digest(b"some-secret"));
    for policy in ["port_whitlist = [443]\n", "port_whitelist = []\n"] {
        let path = std::env::temp_dir().join(format!(
            "wisp-token-policy-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(
            &path,
            format!(
                "version = 1\n[[tokens]]\nid = \"t\"\nsha256 = \"{digest}\"\n[tokens.policy]\n{policy}"
            ),
        )
        .expect("write token file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("set token permissions");
        }
        assert!(
            ReloadingTokenResolver::load(&path).is_err(),
            "{policy:?} must not load"
        );
        std::fs::remove_file(path).expect("remove token file");
    }
}

#[test]
fn host_port_rule_takes_address_ranges() {
    let rule = |host: &str| HostPortRule {
        host: host.to_owned(),
        port: 27017,
    };
    assert_eq!(
        rule("162.254.192.0/21").normalized_host().as_deref(),
        Some("162.254.192.0/21")
    );
    assert!(rule("2a01:4f8::/32").normalized_host().is_some());
    assert!(rule("162.254.192.0/33").normalized_host().is_none());
    assert!(rule("cm.example/21").normalized_host().is_none());
}

#[test]
fn host_port_rule_rejects_unknown_fields() {
    assert!(serde_json::from_value::<HostPortRule>(
        serde_json::json!({ "host": "a.example", "port": 1, "prot": 2 })
    )
    .is_err());
}
