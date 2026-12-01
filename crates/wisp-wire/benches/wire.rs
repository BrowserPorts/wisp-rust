use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use wisp_wire::{
    datagram_class, datagram_kind, encode_datagram, encode_tcp_stream_header, parse_datagram_bytes,
    try_parse_bidi_stream_header,
};

fn bench_wire(c: &mut Criterion) {
    let mut dgram = c.benchmark_group("wisp_wire/datagram");
    for size in [64usize, 1200] {
        let payload = vec![0x5au8; size];
        let encoded = encode_datagram(datagram_class::NORMAL, datagram_kind::UDP, 9, &payload);
        dgram.throughput(Throughput::Bytes(size as u64));
        dgram.bench_with_input(
            BenchmarkId::new("encode_datagram", size),
            &payload,
            |b, p| {
                b.iter(|| {
                    black_box(encode_datagram(
                        datagram_class::NORMAL,
                        datagram_kind::UDP,
                        black_box(9),
                        black_box(p),
                    ))
                });
            },
        );
        dgram.bench_with_input(
            BenchmarkId::new("parse_datagram_bytes", size),
            &encoded,
            |b, raw| {
                b.iter(|| black_box(parse_datagram_bytes(black_box(raw.clone())).unwrap()));
            },
        );
    }
    dgram.finish();

    let hdr = encode_tcp_stream_header("api.example.com", 443, 0);
    let mut stream = c.benchmark_group("wisp_wire/bidi_header");
    stream.bench_function("encode_tcp_stream_header", |b| {
        b.iter(|| black_box(encode_tcp_stream_header("api.example.com", 443, 0)));
    });
    stream.bench_function("try_parse_bidi_stream_header", |b| {
        b.iter(|| black_box(try_parse_bidi_stream_header(black_box(&hdr)).unwrap()));
    });
    stream.finish();
}

criterion_group!(benches, bench_wire);
criterion_main!(benches);
