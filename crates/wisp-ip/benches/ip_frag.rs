use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use wisp_ip::frag::{self, FragHeader, Reassembler, PIECE_HEADER_LEN};
use wisp_ip::packet::{inspect, internet_checksum};

fn sample_udp_ipv4(payload_len: usize) -> Vec<u8> {
    let total_len = 20 + 8 + payload_len;
    let mut p = vec![0u8; total_len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17; // UDP
    p[12..16].copy_from_slice(&[10, 0, 0, 2]);
    p[16..20].copy_from_slice(&[1, 1, 1, 1]);
    let csum = internet_checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    p
}

fn bench_ip(c: &mut Criterion) {
    let pkt = sample_udp_ipv4(1400);
    let mut group = c.benchmark_group("wisp_ip");
    group.throughput(Throughput::Bytes(pkt.len() as u64));

    group.bench_function("inspect_ipv4_udp", |b| {
        b.iter(|| black_box(inspect(black_box(&pkt)).unwrap()));
    });

    group.bench_function("frag_split_and_encode_1200", |b| {
        let mut hdr = [0u8; PIECE_HEADER_LEN];
        b.iter(|| {
            let pieces = frag::split(black_box(pkt.len()), black_box(1200), black_box(42)).unwrap();
            for (h, range) in pieces {
                let n = h.write_to(&mut hdr);
                black_box((n, range));
            }
        });
    });

    let pieces: Vec<(FragHeader, Vec<u8>)> = frag::split(pkt.len(), 1200, 7)
        .unwrap()
        .into_iter()
        .map(|(h, r)| (h, pkt[r].to_vec()))
        .collect();
    let mut reassembler = Reassembler::new(2048);
    group.bench_function("reassemble_two_pieces", |b| {
        let mut t = 1u64;
        b.iter(|| {
            t += 1;
            for (h, slice) in &pieces {
                black_box(reassembler.push(t, *h, black_box(slice)));
            }
        });
    });
    group.finish();
}

criterion_group!(benches, bench_ip);
criterion_main!(benches);
