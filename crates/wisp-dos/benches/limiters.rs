use std::hint::black_box;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};
use wisp_config::WispServerOptions;
use wisp_dos::{
    ConnectionDosGuard, ConnectionLimiter, DosGuard, PreparedDatagramLimiter,
    PreparedTunnelLimiter, TcpByteLimiter, TunnelLimits,
};

fn bench_limiters(c: &mut Criterion) {
    let store = DosGuard::new();
    let conn = ConnectionDosGuard::new();
    let options = WispServerOptions {
        max_datagrams_per_connection_per_second: u64::MAX / 2,
        max_datagram_bytes_per_connection_per_second: u64::MAX / 2,
        max_tcp_bytes_per_connection_per_second: u64::MAX / 2,
        ..WispServerOptions::default()
    };

    let dgram = PreparedDatagramLimiter::new("192.0.2.10", &conn, &options, &store);
    let tcp = TcpByteLimiter::new("192.0.2.10", &conn, &options, &store);
    let tun_limits = TunnelLimits {
        packets_per_tunnel_per_second: u64::MAX / 2,
        bytes_per_tunnel_per_second: u64::MAX / 2,
        packets_per_ip_per_second: u64::MAX / 2,
        bytes_per_ip_per_second: u64::MAX / 2,
        new_flows_per_tunnel_per_minute: u64::MAX / 2,
    };
    let tunnel = PreparedTunnelLimiter::new("192.0.2.10", &conn, &tun_limits, &store);
    let conns = Arc::new(ConnectionLimiter::new());

    let mut group = c.benchmark_group("wisp_dos");
    group.bench_function("prepared_datagram_allow", |b| {
        b.iter(|| black_box(dgram.check(&conn, black_box(1200))));
    });
    group.bench_function("prepared_tcp_bytes_allow", |b| {
        b.iter(|| black_box(tcp.is_allowed(black_box(16 * 1024))));
    });
    group.bench_function("prepared_tunnel_packet_allow", |b| {
        b.iter(|| black_box(tunnel.allow_packet(black_box(1200))));
    });
    group.bench_function("connection_acquire_drop", |b| {
        b.iter(|| {
            let g = conns.try_acquire("192.0.2.10", 4096, 64);
            black_box(g);
        });
    });
    group.finish();
}

criterion_group!(benches, bench_limiters);
criterion_main!(benches);
