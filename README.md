# wisp-rust

High-performance Wisp v1/v2 proxy server, WebTransport/HTTP/3 & WebSocket transports, and IP-over-Wisp tunnel engine in Rust.

## Workspace Layout

### Binaries & Bindings
- `crates/wispd` — Standalone server binary (`quic` and `ws` transport features, token generator, config validator).
- `crates/wisp-core` — Embeddable runtime façade (`Runtime`, `RuntimeConfig`) coordinating listeners, DoS protection, auth, and tunnels.
- `crates/wisp-rust-napi` — Node/Bun N-API native addon (`proxy-providers` optional feature).

### Transports & Front Ends
- `crates/wisp-quic-msquic` — `msquic` engine and async stream/datagram adapter.
- `crates/wisp-server` — HTTP/3 + WebTransport listener, WT-proxy, UDP/IP-tunnel demux, and session lifecycle.
- `crates/wisp-router` — Plain/TLS HTTP/1.1 + HTTP/2 WebSocket ingress listener.
- `crates/wisp-ws-h2` — Extended-CONNECT WebSocket-over-HTTP/2 server and WebSocket stream bridge.
- `crates/wisp-ws-h3` — Extended-CONNECT WebSocket-over-HTTP/3 server.

### Data Plane, Security & Policy
- `crates/wisp-wisp` — Wisp v1/v2 packet codec.
- `crates/wisp-wire` — Wisp-over-WebTransport framing (`INFO`, UDP, WT-proxy, `IP_TUNNEL`).
- `crates/wisp-wisp-server` — Transport-agnostic Wisp connection multiplexer, TCP/UDP forwarders, and `EgressPlugin` extension point.
- `crates/wisp-proxy` — Outbound destination policy, DNS resolver, and TCP/UDP connectors.
- `crates/wisp-inspect` — First-packet protocol sniffer (HTTP/1.x, HTTP/2, TLS SNI/ALPN).
- `crates/wisp-origin` — HTTP `Origin` header validation and CORS policy.
- `crates/wisp-dos` — Memory and Redis token-bucket rate limiters and connection limiter.
- `crates/wisp-iphash` — Client IP normalization, keyed SHA-256 hashing, and ban set.
- `crates/wisp-reports` — Structured throttled security/policy event reporting.
- `crates/wisp-config` — TOML/JSON schema, validation, auth registry, and token narrowing.

### IP Tunnel (`IP_TUNNEL`, extension `0xF3`)
- `crates/wisp-ip` — `#![no_std]`-compatible IPv4/IPv6 packet inspection, checksums, fragmentation, and capsules.
- `crates/wisp-tun` — Linux network-namespace / TUN / nftables tunnel service.
- `crates/wisp-ip-client` — Client-side IP tunnel router/mux (native + `wasm32-unknown-unknown`).

### Benchmarks
- `bench/loadgen` — Wisp load generator and local echo server.
- `bench/ab.sh` — Repeatable local A/B benchmark runner against `configs/wispd.test.toml`.

## Common Commands

```sh
# Check & test all crates (WS-only works on hosts without msquic)
cargo check --workspace --tests
cargo test --workspace --all-targets

# WS-only build of wispd
cargo build --release -p wispd --no-default-features --features ws

# Formatting and lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run microbenchmarks
cargo bench --workspace
```
