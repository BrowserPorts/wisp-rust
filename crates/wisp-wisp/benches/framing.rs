use std::hint::black_box;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use wisp_wisp::{encode_connect, encode_data, parse_packet, write_data_header, ConnectPacket};

fn bench_wisp_framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("wisp_wisp/data");
    for size in [64usize, 1024, 16 * 1024] {
        let payload = vec![0xabu8; size];
        let encoded = encode_data(7, &payload);
        let mut header_buf = [0u8; 5];

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            BenchmarkId::new("encode_data", size),
            &payload,
            |b, data| {
                b.iter(|| black_box(encode_data(black_box(7), black_box(data))));
            },
        );
        group.bench_with_input(BenchmarkId::new("parse_data", size), &encoded, |b, raw| {
            b.iter(|| black_box(parse_packet(black_box(raw.clone())).unwrap()));
        });
        group.bench_with_input(
            BenchmarkId::new("write_data_header", size),
            &size,
            |b, _| {
                b.iter(|| {
                    write_data_header(black_box(7), black_box(&mut header_buf));
                    black_box(header_buf);
                });
            },
        );
    }
    group.finish();

    let pkt = ConnectPacket {
        stream_id: 42,
        stream_type: 1,
        port: 443,
        hostname: "example.com".to_owned(),
    };
    let encoded_connect: Bytes = encode_connect(&pkt);
    let mut ctrl = c.benchmark_group("wisp_wisp/connect");
    ctrl.bench_function("encode_connect", |b| {
        b.iter(|| black_box(encode_connect(black_box(&pkt))));
    });
    ctrl.bench_function("parse_connect", |b| {
        b.iter(|| black_box(parse_packet(black_box(encoded_connect.clone())).unwrap()));
    });
    ctrl.finish();
}

criterion_group!(benches, bench_wisp_framing);
criterion_main!(benches);
