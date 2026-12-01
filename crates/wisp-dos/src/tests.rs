use crate::bucket::{normalize_batch, NormalizedConsume, MAX_BUCKETS};
use crate::redis_backend::{
    redis_lease, redis_lease_ttl, RedisGuard, REDIS_CONSUME_SCRIPT, REDIS_MAX_EXACT_INTEGER,
};
use crate::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use wisp_config::{RateLimitBackend, WispServerOptions};

#[test]
fn prepared_tcp_limiter_reuses_finite_buckets() {
    let options = WispServerOptions {
        max_tcp_bytes_per_connection_per_second: 10,
        max_tcp_bytes_per_ip_per_second: UNLIMITED,
        ..WispServerOptions::default()
    };
    let connection = ConnectionDosGuard::new();
    let store = DosGuard::new();
    let limiter = TcpByteLimiter::new("192.0.2.1", &connection, &options, &store);
    assert!(limiter.is_active());
    assert!(limiter.is_allowed(6));
    assert!(!limiter.is_allowed(5));
}

#[test]
fn prepared_datagram_limiter_enforces_and_escalates() {
    let options = WispServerOptions {
        max_datagrams_per_connection_per_second: 2,
        max_datagram_bytes_per_connection_per_second: 100,
        max_datagrams_per_ip_per_second: UNLIMITED,
        max_datagram_bytes_per_ip_per_second: UNLIMITED,
        datagram_rate_limit_strikes: 2,
        datagram_rate_limit_strike_window_ms: 10_000,
        ..WispServerOptions::default()
    };
    let conn = ConnectionDosGuard::new();
    let store = DosGuard::new();
    let limiter = PreparedDatagramLimiter::new("192.0.2.1", &conn, &options, &store);
    assert!(limiter.is_active());
    assert_eq!(limiter.check(&conn, 60), DatagramDecision::Allow);
    // Atomic all-or-nothing: 60 bytes exceeds remaining 40 bytes without burning a datagram slot.
    assert_eq!(limiter.check(&conn, 60), DatagramDecision::Drop);
    // 30 bytes still fits in the 1 remaining datagram and 40 remaining bytes!
    assert_eq!(limiter.check(&conn, 30), DatagramDecision::Allow);
    // Next packet exceeds datagram count and hits strike 2 -> Close.
    assert_eq!(limiter.check(&conn, 1), DatagramDecision::Close);
}

#[test]
fn prepared_tunnel_limiter_matches_direct_limits() {
    let limits = TunnelLimits {
        packets_per_tunnel_per_second: 2,
        bytes_per_tunnel_per_second: 500,
        packets_per_ip_per_second: 3,
        bytes_per_ip_per_second: UNLIMITED,
        new_flows_per_tunnel_per_minute: 1,
    };
    let store = DosGuard::new();
    let t1 = ConnectionDosGuard::new();
    let t2 = ConnectionDosGuard::new();
    let l1 = PreparedTunnelLimiter::new("1.2.3.4", &t1, &limits, &store);
    let l2 = PreparedTunnelLimiter::new("1.2.3.4", &t2, &limits, &store);
    assert!(l1.allow_flow_open());
    assert!(!l1.allow_flow_open());
    assert!(l1.allow_packet(100));
    assert!(l1.allow_packet(100));
    assert!(!l1.allow_packet(100));
    assert!(l2.allow_packet(100));
    assert!(!l2.allow_packet(100));
}

fn redis_options(url: &str) -> WispServerOptions {
    WispServerOptions {
        rate_limit_backend: RateLimitBackend::Redis,
        redis_rate_limit_url: Some(url.to_owned()),
        redis_rate_limit_key_prefix: "wisp-test".to_owned(),
        redis_rate_limit_hash_tag: "limits".to_owned(),
        ..WispServerOptions::default()
    }
}

#[test]
fn redis_keys_share_cluster_hash_tag() {
    let backend = RedisGuard::from_options(&redis_options("redis://127.0.0.1:0/"))
        .expect("valid Redis options");
    let first = backend.key("bucket", "global");
    let second = backend.key("bucket", "ip:203.0.113.7");
    assert!(first.contains("{limits}"));
    assert!(second.contains("{limits}"));
    assert_ne!(first, second);
    assert_eq!(backend.pool.inner.max_size, 1);
}

#[test]
fn redis_batch_script_validates_before_mutation() {
    let validation = REDIS_CONSUME_SCRIPT
        .find("if amount > tokens")
        .expect("validation branch");
    let mutation = REDIS_CONSUME_SCRIPT
        .find("redis.call('HSET'")
        .expect("atomic mutation");
    assert!(validation < mutation);
    assert!(REDIS_CONSUME_SCRIPT.contains("return 0"));
    assert!(REDIS_CONSUME_SCRIPT.contains("redis.call('PEXPIRE'"));
}

#[test]
fn redis_connection_failure_denies_after_the_seed() {
    let guard = DosGuard::from_options(&redis_options("redis://127.0.0.1:0/"))
        .expect("valid Redis options");
    assert!(guard.consume(&[ConsumeRequest::new("global", 10, MINUTE_MS)]));
    assert!(!guard.consume(&[ConsumeRequest::new("global", 10, MINUTE_MS)]));
    assert!(guard.consume_unique("hosts", "example.com", 10, MINUTE_MS));
    for _ in 0..200 {
        if !guard.consume_unique("hosts", "example.com", 10, MINUTE_MS) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("failed Redis check was never recorded as a refusal");
}

#[test]
fn redis_lease_covers_one_chunk_and_outlives_a_second() {
    assert!(redis_lease(1024 * 1024, 64 * 1024) >= 64 * 1024);
    assert_eq!(redis_lease(100, 1), 5);
    assert_eq!(redis_lease(10, 1), 1);
    assert!(redis_lease_ttl(SECOND_MS) >= Duration::from_secs(1));
    assert_eq!(redis_lease_ttl(MINUTE_MS), Duration::from_secs(3));
}

#[test]
fn redis_denies_values_lua_cannot_represent_exactly() {
    let backend = RedisGuard::from_options(&redis_options("redis://127.0.0.1:0/"))
        .expect("valid Redis options");
    let request = NormalizedConsume {
        key: "global",
        limit: REDIS_MAX_EXACT_INTEGER + 1,
        window_ms: MINUTE_MS,
        amount: 1,
    };
    assert!(!backend.consume(&[request], 0));
    assert!(!backend.consume_unique(
        "hosts",
        "example.com",
        REDIS_MAX_EXACT_INTEGER + 1,
        MINUTE_MS,
        0,
    ));
}

#[test]
fn consume_respects_limit() {
    let g = DosGuard::new();
    let req = ConsumeRequest::new("k", 3, MINUTE_MS);
    assert!(g.consume(std::slice::from_ref(&req)));
    assert!(g.consume(std::slice::from_ref(&req)));
    assert!(g.consume(std::slice::from_ref(&req)));
    assert!(!g.consume(&[req]));
}

#[test]
fn unlimited_sentinel_allows_anything() {
    let g = DosGuard::new();
    let req = ConsumeRequest::new("k", UNLIMITED, MINUTE_MS).with_amount(1_000_000);
    for _ in 0..100 {
        assert!(g.consume(std::slice::from_ref(&req)));
    }
    assert!(g.buckets.is_empty());
    assert_eq!(g.ops.load(Ordering::Relaxed), 0);
}

#[test]
fn batch_normalization_orders_keys_and_coalesces_duplicates() {
    let reqs = [
        ConsumeRequest::new("z", 8, MINUTE_MS).with_amount(2),
        ConsumeRequest::new("a", 4, 0).with_amount(3),
        ConsumeRequest::new("z", 5, MINUTE_MS).with_amount(4),
        ConsumeRequest::new("ignored", UNLIMITED, MINUTE_MS),
    ];
    let batch = normalize_batch(&reqs).unwrap();

    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].key, "a");
    assert_eq!(batch[0].window_ms, 1);
    assert_eq!(batch[0].limit, 4);
    assert_eq!(batch[0].amount, 3);
    assert_eq!(batch[1].key, "z");
    assert_eq!(batch[1].window_ms, MINUTE_MS);
    assert_eq!(batch[1].limit, 5);
    assert_eq!(batch[1].amount, 6);
}

#[test]
fn incompatible_duplicate_windows_fail_before_bucket_creation() {
    let g = DosGuard::new();
    assert!(!g.consume(&[
        ConsumeRequest::new("same", 10, SECOND_MS),
        ConsumeRequest::new("same", 10, MINUTE_MS),
    ]));
    assert!(g.buckets.is_empty());
}

#[test]
fn consume_all_or_nothing() {
    let g = DosGuard::new();
    g.consume(&[ConsumeRequest::new("b", 1, MINUTE_MS)]);
    assert!(!g.consume(&[
        ConsumeRequest::new("a", 100, MINUTE_MS),
        ConsumeRequest::new("b", 1, MINUTE_MS),
    ]));
    assert!(g.consume(&[ConsumeRequest::new("a", 1, MINUTE_MS)]));
}

#[test]
fn consume_coalesces_duplicate_keys_without_partial_commit() {
    let g = DosGuard::new();
    assert!(g.consume(&[
        ConsumeRequest::new("same", 3, MINUTE_MS),
        ConsumeRequest::new("same", 3, MINUTE_MS),
    ]));
    assert!(!g.consume(&[
        ConsumeRequest::new("other", 1, MINUTE_MS),
        ConsumeRequest::new("same", 3, MINUTE_MS),
        ConsumeRequest::new("same", 3, MINUTE_MS),
    ]));
    assert!(g.consume(&[ConsumeRequest::new("other", 1, MINUTE_MS)]));
    assert!(g.consume(&[ConsumeRequest::new("same", 3, MINUTE_MS)]));
}

#[test]
fn concurrent_batches_lock_keys_in_stable_order() {
    let guard = Arc::new(DosGuard::new());
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let threads: Vec<_> = [("a", "b"), ("b", "a")]
        .into_iter()
        .map(|(first, second)| {
            let guard = guard.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..1_000 {
                    assert!(guard.consume(&[
                        ConsumeRequest::new(first, 10_000, MINUTE_MS),
                        ConsumeRequest::new(second, 10_000, MINUTE_MS),
                    ]));
                }
            })
        })
        .collect();
    barrier.wait();
    for thread in threads {
        thread.join().unwrap();
    }
}

#[test]
fn unique_caps_distinct_values() {
    let g = DosGuard::new();
    assert!(g.consume_unique("k", "host1", 2, MINUTE_MS));
    assert!(g.consume_unique("k", "host2", 2, MINUTE_MS));
    assert!(g.consume_unique("k", "host1", 2, MINUTE_MS));
    assert!(!g.consume_unique("k", "host3", 2, MINUTE_MS));
    assert!(g.consume_unique("k", "host2", 2, MINUTE_MS));
}

#[test]
fn datagram_strike_escalation() {
    let c = ConnectionDosGuard::new();
    assert!(!c.record_datagram_limit(3, MINUTE_MS));
}

#[test]
fn unlimited_limits_short_circuit_hot_paths() {
    let store = DosGuard::new();
    let conn = ConnectionDosGuard::new();
    let opts = WispServerOptions {
        max_connection_starts_per_minute: UNLIMITED,
        max_connection_starts_per_ip_per_minute: UNLIMITED,
        max_control_messages_per_connection_per_minute: UNLIMITED,
        max_control_messages_per_ip_per_minute: UNLIMITED,
        max_tcp_stream_opens_per_connection_per_minute: UNLIMITED,
        max_tcp_stream_opens_per_ip_per_minute: UNLIMITED,
        max_tcp_bytes_per_connection_per_second: UNLIMITED,
        max_tcp_bytes_per_ip_per_second: UNLIMITED,
        max_datagrams_per_connection_per_second: UNLIMITED,
        max_datagram_bytes_per_connection_per_second: UNLIMITED,
        max_datagrams_per_ip_per_second: UNLIMITED,
        max_datagram_bytes_per_ip_per_second: UNLIMITED,
        max_dns_resolutions_per_minute: UNLIMITED,
        max_dns_resolutions_per_ip_per_minute: UNLIMITED,
        max_unique_hostnames_per_ip_per_minute: UNLIMITED,
        ..WispServerOptions::default()
    };
    assert!(!tcp_byte_limits_active(&opts));
    assert!(!datagram_limits_active(&opts));
    let tcp_limiter = TcpByteLimiter::new("not-an-ip", &conn, &opts, &store);
    assert!(!tcp_limiter.is_active());
    let dgram_limiter = PreparedDatagramLimiter::new("not-an-ip", &conn, &opts, &store);
    assert!(!dgram_limiter.is_active());
    for _ in 0..100_000 {
        assert!(is_connection_start_allowed("not-an-ip", &opts, &store));
        assert!(is_control_message_allowed(
            "not-an-ip",
            &conn,
            &opts,
            &store
        ));
        assert!(is_tcp_stream_open_allowed(
            "not-an-ip",
            &conn,
            &opts,
            &store
        ));
        assert_eq!(dgram_limiter.check(&conn, 1200), DatagramDecision::Allow);
        assert_eq!(
            datagram_limit_decision("not-an-ip", &conn, &opts, 1200, &store),
            DatagramDecision::Allow
        );
        assert!(is_dns_resolution_allowed(
            "not-an-ip",
            "example.com",
            &opts,
            &store
        ));
    }
    assert_eq!(store.buckets.len(), 0);
    assert_eq!(store.unique.len(), 0);
    assert_eq!(store.ops.load(Ordering::Relaxed), 0);
    assert_eq!(conn.guard.buckets.len(), 0);
    assert_eq!(conn.guard.unique.len(), 0);
    assert_eq!(conn.guard.ops.load(Ordering::Relaxed), 0);
}

#[test]
fn connection_limiter_caps_and_releases() {
    let lim = Arc::new(ConnectionLimiter::new());
    let g1 = lim.try_acquire("1.2.3.4", 0, 2);
    let g2 = lim.try_acquire("1.2.3.4", 0, 2);
    assert!(g1.is_some() && g2.is_some());
    assert!(lim.try_acquire("1.2.3.4", 0, 2).is_none());
    assert!(lim.try_acquire("5.6.7.8", 0, 2).is_some());
    drop(g1);
    assert!(lim.try_acquire("1.2.3.4", 0, 2).is_some());
    let l2 = Arc::new(ConnectionLimiter::new());
    let _a = l2.try_acquire("a", 1, 0).unwrap();
    assert!(l2.try_acquire("b", 1, 0).is_none());
}

#[test]
fn unlimited_connection_caps_skip_the_per_ip_map() {
    let limiter = Arc::new(ConnectionLimiter::new());
    for _ in 0..100_000 {
        let guard = limiter
            .try_acquire("not-an-ip", 0, 0)
            .expect("uncapped connection admitted");
        assert_eq!(limiter.active(), 1);
        drop(guard);
    }
    assert_eq!(limiter.active(), 0);
    assert!(limiter.per_ip.is_empty());
}

#[test]
fn uncapped_connections_are_counted_while_open() {
    let limiter = Arc::new(ConnectionLimiter::new());
    let first = limiter.try_acquire("203.0.113.5", 0, 0).unwrap();
    let second = limiter.try_acquire("203.0.113.6", 0, 0).unwrap();
    assert_eq!(limiter.active(), 2);
    let capped = limiter.try_acquire("203.0.113.5", 0, 1).unwrap();
    assert!(limiter.try_acquire("203.0.113.5", 0, 1).is_none());
    drop(first);
    drop(second);
    assert_eq!(limiter.active(), 1);
    drop(capped);
    assert_eq!(limiter.active(), 0);
    assert!(limiter.per_ip.is_empty());
}

#[test]
fn unidentifiable_ips_share_one_strict_bucket() {
    let store = DosGuard::new();
    let opts = WispServerOptions {
        max_connection_starts_per_minute: UNLIMITED,
        max_connection_starts_per_ip_per_minute: 2,
        ..WispServerOptions::default()
    };
    assert!(is_connection_start_allowed("not-an-ip", &opts, &store));
    assert!(is_connection_start_allowed("also-garbage", &opts, &store));
    assert!(!is_connection_start_allowed("yet-more-junk", &opts, &store));
    assert!(is_connection_start_allowed("203.0.113.5", &opts, &store));
}

#[test]
fn helpers_compile_with_default_options() {
    let opts = WispServerOptions::default();
    let store = DosGuard::new();
    let conn = ConnectionDosGuard::new();
    assert!(is_connection_start_allowed("203.0.113.5", &opts, &store));
    assert!(is_control_message_allowed(
        "203.0.113.5",
        &conn,
        &opts,
        &store
    ));
    assert!(is_tcp_stream_open_allowed(
        "203.0.113.5",
        &conn,
        &opts,
        &store
    ));
    assert!(matches!(
        datagram_limit_decision("203.0.113.5", &conn, &opts, 100, &store),
        DatagramDecision::Allow
    ));
    assert!(is_dns_resolution_allowed(
        "203.0.113.5",
        "example.com",
        &opts,
        &store
    ));
}

#[test]
fn ip_budget_is_shared_per_class_and_ip() {
    let store = DosGuard::new();
    let spend = |ip: &str, class: &str| is_ip_budget_allowed(ip, class, 2, 60_000, &store);
    assert!(spend("203.0.113.9", "demo"));
    assert!(spend("203.0.113.9", "demo"));
    assert!(!spend("203.0.113.9", "demo"));
    assert!(spend("203.0.113.10", "demo"));
    assert!(spend("203.0.113.9", "other"));
    for _ in 0..10 {
        assert!(is_ip_budget_allowed(
            "203.0.113.9",
            "free",
            UNLIMITED,
            60_000,
            &store
        ));
    }
}

fn fill(guard: &DosGuard, count: usize) {
    for index in 0..count {
        assert!(guard.consume(&[ConsumeRequest::new(format!("fill:{index}"), 5, MINUTE_MS)]));
    }
}

#[test]
fn full_map_evicts_the_oldest_instead_of_denying() {
    let guard = DosGuard::new();
    fill(&guard, MAX_BUCKETS);
    assert_eq!(guard.buckets.len(), MAX_BUCKETS);
    assert!(guard.consume(&[ConsumeRequest::new("new-client", 5, MINUTE_MS)]));
    assert!(guard.buckets.len() <= MAX_BUCKETS);
    assert!(guard.buckets.contains_key("new-client"));
    assert!(!guard.buckets.contains_key("fill:0"));
    assert!(guard
        .buckets
        .contains_key(format!("fill:{}", MAX_BUCKETS - 1).as_str()));
}

#[test]
fn recently_used_buckets_survive_eviction() {
    let guard = DosGuard::new();
    fill(&guard, MAX_BUCKETS);
    for _ in 0..6 {
        guard.consume(&[ConsumeRequest::new("fill:0", 5, MINUTE_MS)]);
    }
    assert!(guard.consume(&[ConsumeRequest::new("new-client", 5, MINUTE_MS)]));
    assert!(guard.buckets.contains_key("fill:0"));
    assert!(!guard.buckets.contains_key("fill:1"));
}

#[test]
fn saturated_store_does_not_throttle_new_tcp_streams() {
    let store = DosGuard::new();
    let conn = ConnectionDosGuard::new();
    let options = WispServerOptions {
        max_tcp_bytes_per_connection_per_second: UNLIMITED,
        max_tcp_bytes_per_ip_per_second: 1_000_000,
        ..WispServerOptions::default()
    };
    fill(&store, MAX_BUCKETS);
    let limiter = TcpByteLimiter::new("203.0.113.9", &conn, &options, &store);
    assert!(limiter.is_allowed(1024));
    assert!(store.buckets.len() <= MAX_BUCKETS);
}

#[test]
fn held_buckets_are_never_evicted_and_new_keys_get_a_detached_bucket() {
    let store = DosGuard::new();
    let held: Vec<_> = (0..MAX_BUCKETS)
        .map(|index| {
            store
                .prepare_bucket(format!("held:{index}"), 1000, SECOND_MS)
                .expect("finite limit")
        })
        .collect();
    assert_eq!(store.buckets.len(), MAX_BUCKETS);
    let fresh = store
        .prepare_bucket("fresh".to_owned(), 1000, SECOND_MS)
        .expect("finite limit");
    assert!(fresh.consume(1000));
    assert!(!fresh.consume(1000));
    assert_eq!(store.buckets.len(), MAX_BUCKETS);
    assert!(!store.buckets.contains_key("fresh"));
    assert!(held[0].consume(1));
}

#[test]
fn eviction_applies_to_unique_buckets_too() {
    let guard = DosGuard::new();
    for index in 0..MAX_BUCKETS {
        assert!(guard.consume_unique(&format!("u:{index}"), "a", 2, MINUTE_MS));
    }
    assert!(guard.consume_unique("u:new", "a", 2, MINUTE_MS));
    assert!(guard.unique.len() <= MAX_BUCKETS);
    assert!(guard.unique.contains_key("u:new"));
}

#[test]
fn rejected_connections_leave_no_zero_entries() {
    let limiter = Arc::new(ConnectionLimiter::new());
    let held = limiter.try_acquire("198.51.100.1", 1, 0).unwrap();
    for index in 0..1000 {
        assert!(limiter
            .try_acquire(&format!("203.0.113.{}", index % 250), 1, 4)
            .is_none());
    }
    assert_eq!(limiter.per_ip.len(), 1);
    let per_ip = Arc::new(ConnectionLimiter::new());
    let first = per_ip.try_acquire("192.0.2.1", 0, 1).unwrap();
    assert!(per_ip.try_acquire("192.0.2.1", 0, 1).is_none());
    assert_eq!(per_ip.per_ip.len(), 1);
    drop(first);
    assert!(per_ip.per_ip.is_empty());
    drop(held);
    assert!(limiter.per_ip.is_empty());
}

#[test]
fn changing_a_shared_key_limit_clamps_instead_of_refilling() {
    let guard = DosGuard::new();
    assert!(guard.consume(&[ConsumeRequest::new("shared", 10, MINUTE_MS).with_amount(10)]));
    assert!(!guard.consume(&[ConsumeRequest::new("shared", 1000, MINUTE_MS)]));
    assert!(!guard.consume(&[ConsumeRequest::new("shared", 10, MINUTE_MS)]));
    let other = DosGuard::new();
    assert!(other.consume(&[ConsumeRequest::new("k", 100, MINUTE_MS)]));
    assert!(other.consume(&[ConsumeRequest::new("k", 2, MINUTE_MS).with_amount(2)]));
    assert!(!other.consume(&[ConsumeRequest::new("k", 2, MINUTE_MS)]));
}

#[test]
fn prepared_bucket_clamps_on_retune() {
    let store = DosGuard::new();
    let wide = store
        .prepare_bucket("tcp:bytes:ip:x".to_owned(), 100, SECOND_MS)
        .unwrap();
    assert!(wide.consume(100));
    let narrow = store
        .prepare_bucket("tcp:bytes:ip:x".to_owned(), 200, SECOND_MS)
        .unwrap();
    assert!(!narrow.consume(150));
}

#[test]
fn ipv6_keys_aggregate_to_the_configured_prefix() {
    let a = aggregate_ip_key("2001:0db8:1234:5600:0000:0000:0000:0000/64", 56).unwrap();
    let b = aggregate_ip_key("2001:0db8:1234:56ff:0000:0000:0000:0000/64", 56).unwrap();
    let c = aggregate_ip_key("2001:0db8:1234:5700:0000:0000:0000:0000/64", 56).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a, "2001:db8:1234:5600::/56");
    let narrow = aggregate_ip_key("2001:0db8:1234:56ff:0000:0000:0000:0000/64", 64).unwrap();
    assert_ne!(narrow, a);
    let wide = aggregate_ip_key("2001:0db8:1234:5700:0000:0000:0000:0000/64", 48).unwrap();
    assert_eq!(
        wide,
        aggregate_ip_key("2001:0db8:1234:9900:0000:0000:0000:0000/64", 48).unwrap()
    );
    assert_eq!(
        aggregate_ip_key("203.0.113.5", 56).as_deref(),
        Some("203.0.113.5")
    );
    assert!(aggregate_ip_key("garbage", 56).is_none());
    assert_eq!(
        dos_ip_key("2001:db8:1234:5600::1"),
        dos_ip_key("2001:db8:1234:56ab::2")
    );
}

#[test]
fn tunnel_packets_are_bounded_per_tunnel_and_per_address() {
    let limits = TunnelLimits {
        packets_per_tunnel_per_second: 3,
        bytes_per_tunnel_per_second: 10_000,
        packets_per_ip_per_second: 5,
        bytes_per_ip_per_second: UNLIMITED,
        new_flows_per_tunnel_per_minute: 2,
    };
    let store = DosGuard::new();
    let a = ConnectionDosGuard::new();
    let b = ConnectionDosGuard::new();
    for _ in 0..3 {
        assert!(is_tunnel_packet_allowed(
            "1.2.3.4", &a, &limits, 100, &store
        ));
    }
    assert!(!is_tunnel_packet_allowed(
        "1.2.3.4", &a, &limits, 100, &store
    ));
    assert!(is_tunnel_packet_allowed(
        "1.2.3.4", &b, &limits, 100, &store
    ));
    assert!(is_tunnel_packet_allowed(
        "1.2.3.4", &b, &limits, 100, &store
    ));
    assert!(!is_tunnel_packet_allowed(
        "1.2.3.4", &b, &limits, 100, &store
    ));
    let big = ConnectionDosGuard::new();
    assert!(!is_tunnel_packet_allowed(
        "5.6.7.8", &big, &limits, 20_000, &store
    ));
}

#[test]
fn tunnel_flow_opens_are_bounded() {
    let limits = TunnelLimits {
        packets_per_tunnel_per_second: 3,
        bytes_per_tunnel_per_second: 10_000,
        packets_per_ip_per_second: 5,
        bytes_per_ip_per_second: UNLIMITED,
        new_flows_per_tunnel_per_minute: 2,
    };
    let t = ConnectionDosGuard::new();
    assert!(is_tunnel_flow_open_allowed(&t, &limits));
    assert!(is_tunnel_flow_open_allowed(&t, &limits));
    assert!(!is_tunnel_flow_open_allowed(&t, &limits));
    assert!(is_tunnel_flow_open_allowed(&t, &TunnelLimits::UNLIMITED));
    let store = DosGuard::new();
    for _ in 0..100 {
        assert!(is_tunnel_packet_allowed(
            "1.2.3.4",
            &t,
            &TunnelLimits::UNLIMITED,
            1500,
            &store
        ));
    }
}
