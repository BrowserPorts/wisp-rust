//! End-to-end WebTransport proxy relay over real QUIC:
//! `web-transport-quinn` client -> `wisp-server` (msquic) -> `web-transport-quinn` upstream.
//!
//! Verifies:
//! - `WEBTRANSPORT_PROXY` (`0x02`) capability negotiation (modern and legacy peers)
//! - `WT_PROXY_OPEN` with query strings and W3C §6.9 `serverCertificateHashes` validation
//! - Operator toggle `webtransport_proxy_allow_cert_hashes` and fail-closed behavior
//! - 8-byte `WT_PROXY_OPENED` carrying upstream `maxDatagramSize` vs legacy 4-byte format
//! - Client -> Upstream and Upstream -> Client unidirectional streams via `WT_PROXY_UNI` (`0x03`)
//! - Prompt `STOP_SENDING` / `RESET_STREAM` abort and WebTransport error code propagation
//! - Bidirectional substreams (`WT_PROXY_SUB`), datagrams (`WT_PROXY`), and `WT_PROXY_CLOSE` cleanup

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use wisp_config::{WispAuthRegistry, WispWtServerOptions};
use wisp_dos::{ConnectionLimiter, DosGuard};
use wisp_iphash::IpHashBans;
use wisp_server::{serve, ServeExtras, ServeHandle};
use wisp_wire::{
    datagram_class, datagram_kind, decode_frame_body, encode_datagram, encode_frame,
    encode_info_frame, encode_wt_proxy_caps, encode_wt_proxy_close_frame,
    encode_wt_proxy_open_frame, encode_wt_proxy_open_with_hashes_frame,
    encode_wt_proxy_sub_stream_header, encode_wt_proxy_uni_stream_header, frame_type,
    parse_datagram, parse_extensions, parse_wt_proxy_caps, parse_wt_proxy_close_payload,
    parse_wt_proxy_opened_ext_payload, try_parse_bidi_stream_header, wt_proxy_cap, BidiStreamKind,
    Extension, ExtensionEntry, WebTransportProxy,
};

const WT_PATH: &str = "/wisp-wt";
const STEP: Duration = Duration::from_secs(10);

fn generate_ecdsa_p256_cert(
    sans: Vec<String>,
    not_before: SystemTime,
    not_after: SystemTime,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
    let mut params = rcgen::CertificateParams::new(sans).expect("cert params");
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key pair");
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let der = cert.der().clone();
    let hash: [u8; 32] = Sha256::digest(der.as_ref()).into();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    (der, key, hash)
}

fn generate_valid_short_lived_cert(
    sans: Vec<String>,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
    let now = SystemTime::now();
    generate_ecdsa_p256_cert(
        sans,
        now - Duration::from_secs(3600),
        now + Duration::from_secs(7 * 86_400),
    )
}

struct ProxyHarness {
    _dir: tempfile::TempDir,
    handle: Option<ServeHandle>,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
}

impl ProxyHarness {
    async fn start_with(
        allowed_ports: Vec<u16>,
        configure: impl FnOnce(&mut WispWtServerOptions),
    ) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let dir = tempfile::tempdir().expect("temp dir");
        let now = SystemTime::now();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("server params");
        params.not_before = (now - Duration::from_secs(3600)).into();
        params.not_after = (now + Duration::from_secs(7 * 86_400)).into();
        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("server key");
        let cert = params.self_signed(&key_pair).expect("server cert");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("write cert");
        std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let mut options = WispWtServerOptions {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port,
            cert_path: Some(cert_path.to_string_lossy().into_owned()),
            key_path: Some(key_path.to_string_lossy().into_owned()),
            webtransport_proxy_enabled: true,
            webtransport_proxy_allow_cert_hashes: true,
            ..WispWtServerOptions::default()
        };
        options.base.endpoint = WT_PATH.to_owned();
        options.base.block_blank_origins = false;
        options.base.auth.required = false;
        options.base.allow_loopback_ips = true;
        options.base.allow_private_ips = true;
        options.base.allow_direct_ip = true;
        options.base.port_whitelist = Some(allowed_ports);
        configure(&mut options);

        let handle = serve(
            Arc::new(options),
            Arc::new(DosGuard::new()),
            CancellationToken::new(),
            None,
            Arc::new(ConnectionLimiter::new()),
            WispAuthRegistry::default(),
            ServeExtras {
                proxy_template: None,
                ip_bans: Arc::new(IpHashBans::new()),
                tunnels: None,
            },
        )
        .await
        .expect("serve binds loopback listener");

        Self {
            _dir: dir,
            handle: Some(handle),
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            cert: cert.der().clone(),
        }
    }

    async fn start(upstream_port: u16) -> Self {
        Self::start_with(vec![443, upstream_port], |_| {}).await
    }

    async fn connect_client(&self) -> (quinn::Endpoint, web_transport_quinn::Session) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).expect("trust test cert");
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let connection = timeout(
            STEP,
            endpoint
                .connect(self.addr, "localhost")
                .expect("connect starts"),
        )
        .await
        .expect("QUIC handshake finishes")
        .expect("QUIC connection");
        let url = format!("https://localhost:{}{WT_PATH}", self.addr.port())
            .parse::<url::Url>()
            .unwrap();
        let session = timeout(STEP, web_transport_quinn::Session::connect(connection, url))
            .await
            .expect("WT CONNECT answered")
            .expect("WT session admitted");
        (endpoint, session)
    }
}

impl Drop for ProxyHarness {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
    }
}

async fn read_frame(recv: &mut web_transport_quinn::RecvStream) -> wisp_wire::Frame {
    let mut len_buf = [0u8; 4];
    timeout(STEP, recv.read_exact(&mut len_buf))
        .await
        .expect("frame length in time")
        .expect("frame length bytes");
    let body_len = u32::from_le_bytes(len_buf) as usize;
    let mut body = vec![0u8; body_len];
    timeout(STEP, recv.read_exact(&mut body))
        .await
        .expect("frame body in time")
        .expect("frame body bytes");
    decode_frame_body(&body).expect("valid frame")
}

async fn handshake_with_extensions(
    session: &web_transport_quinn::Session,
    client_exts: &[ExtensionEntry],
) -> (
    web_transport_quinn::SendStream,
    web_transport_quinn::RecvStream,
    Vec<ExtensionEntry>,
) {
    let (mut ctrl_send, mut ctrl_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open control bi in time")
        .expect("open control bi");

    let client_info = encode_info_frame(client_exts);
    timeout(STEP, ctrl_send.write_all(&client_info))
        .await
        .expect("write client INFO in time")
        .expect("write client INFO");

    let info = read_frame(&mut ctrl_recv).await;
    assert_eq!(info.frame_type, frame_type::INFO);
    let server_exts = parse_extensions(&info.payload).expect("server extensions");

    let ready = read_frame(&mut ctrl_recv).await;
    assert_eq!(ready.frame_type, frame_type::READY);

    (ctrl_send, ctrl_recv, server_exts)
}

async fn handshake_wt_proxy_with_caps(
    session: &web_transport_quinn::Session,
    client_caps_payload: Bytes,
) -> (
    web_transport_quinn::SendStream,
    web_transport_quinn::RecvStream,
    u32,
) {
    let (ctrl_send, ctrl_recv, server_exts) = handshake_with_extensions(
        session,
        &[ExtensionEntry {
            id: WebTransportProxy::ID,
            payload: client_caps_payload,
        }],
    )
    .await;
    let entry = server_exts
        .iter()
        .find(|e| e.id == WebTransportProxy::ID)
        .expect("server must advertise WEBTRANSPORT_PROXY");
    let server_caps = parse_wt_proxy_caps(&entry.payload);
    (ctrl_send, ctrl_recv, server_caps)
}

async fn read_wt_uni_reply(session: &web_transport_quinn::Session) -> wisp_wire::Frame {
    let mut reply_uni = timeout(STEP, session.accept_uni())
        .await
        .expect("accept reply uni")
        .expect("accept reply uni");
    read_frame(&mut reply_uni).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_cert_hash_query_uni_streams_bidi_and_datagrams() {
    let (upstream_cert_der, upstream_key, upstream_hash) =
        generate_valid_short_lived_cert(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]);

    let mut upstream_server = web_transport_quinn::ServerBuilder::new()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_certificate(vec![upstream_cert_der], upstream_key)
        .expect("upstream WT server");
    let upstream_addr = upstream_server.local_addr().expect("upstream addr");

    let (url_tx, url_rx) = oneshot::channel::<String>();
    let (upstream_done_tx, upstream_done_rx) = oneshot::channel::<()>();
    let large_c2u: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_large_c2u = large_c2u.clone();

    let upstream_task = tokio::spawn(async move {
        let req = upstream_server.accept().await.expect("upstream request");
        let _ = url_tx.send(req.url.to_string());
        let session = req.ok().await.expect("accept upstream WT session");

        // Immediately open an upstream -> client uni stream right after accept
        // (before the client opens any streams) to test ordering against WT_PROXY_OPENED.
        let mut early_u2c = timeout(STEP, session.open_uni())
            .await
            .expect("upstream early open_uni")
            .expect("upstream early open_uni");
        timeout(STEP, early_u2c.write_all(b"early-upstream-uni"))
            .await
            .expect("write early u2c")
            .expect("write early u2c");
        timeout(STEP, early_u2c.shutdown())
            .await
            .expect("finish early u2c")
            .expect("finish early u2c");

        // Receive large client -> upstream uni stream.
        let mut c2u_uni = timeout(STEP, session.accept_uni())
            .await
            .expect("upstream accept_uni in time")
            .expect("upstream accept_uni");
        let got_c2u = timeout(STEP, c2u_uni.read_to_end(256 * 1024))
            .await
            .expect("read c2u uni in time")
            .expect("read c2u uni");
        assert_eq!(got_c2u, expected_large_c2u);

        // Echo one bidi substream.
        let (mut bi_send, mut bi_recv) = timeout(STEP, session.accept_bi())
            .await
            .expect("upstream accept_bi in time")
            .expect("upstream accept_bi");
        let got_bi = timeout(STEP, bi_recv.read_to_end(1024))
            .await
            .expect("read bi in time")
            .expect("read bi");
        assert_eq!(got_bi, b"ping-bidi");
        timeout(STEP, bi_send.write_all(b"pong-bidi"))
            .await
            .expect("write bi in time")
            .expect("write bi");
        timeout(STEP, bi_send.shutdown())
            .await
            .expect("finish bi in time")
            .expect("finish bi");

        // Receive client -> upstream datagram and reply with upstream -> client datagram.
        let dgram = timeout(STEP, session.read_datagram())
            .await
            .expect("upstream read_datagram in time")
            .expect("upstream read_datagram");
        assert_eq!(dgram.as_ref(), b"ping-dgram");
        session
            .send_datagram(Bytes::from_static(b"pong-dgram"))
            .expect("upstream send_datagram");

        let _ = upstream_done_rx.await;
    });

    let harness = ProxyHarness::start(upstream_addr.port()).await;
    let (_client_ep, session) = harness.connect_client().await;
    let all_caps =
        wt_proxy_cap::CERT_HASHES | wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM;
    let (mut ctrl_send, _ctrl_recv, server_caps) =
        handshake_wt_proxy_with_caps(&session, encode_wt_proxy_caps(all_caps)).await;
    assert_eq!(server_caps, all_caps);

    let upstream_url = format!(
        "https://127.0.0.1:{}/connect?ticket=abc&v=2",
        upstream_addr.port()
    );

    // 1. Without hashes, a self-signed upstream MUST be rejected by platform CA verification.
    let no_hash_open = encode_wt_proxy_open_frame(&upstream_url);
    timeout(STEP, ctrl_send.write_all(&no_hash_open))
        .await
        .expect("send no-hash open")
        .expect("send no-hash open");
    let no_hash_reply = read_wt_uni_reply(&session).await;
    assert_eq!(no_hash_reply.frame_type, frame_type::WT_PROXY_CLOSE);
    let no_hash_close = parse_wt_proxy_close_payload(&no_hash_reply.payload).unwrap();
    assert_eq!(no_hash_close.session_id, 0);
    assert_eq!(no_hash_close.code, 0x03);
    assert_eq!(no_hash_close.reason, "upstream connection failed");

    // 2. Mismatched cert hash MUST be rejected cleanly.
    let mut wrong_hash = upstream_hash;
    wrong_hash[0] ^= 0xff;
    let bad_open = encode_wt_proxy_open_with_hashes_frame(&upstream_url, &[wrong_hash]).unwrap();
    timeout(STEP, ctrl_send.write_all(&bad_open))
        .await
        .expect("send bad open")
        .expect("send bad open");
    let bad_reply = read_wt_uni_reply(&session).await;
    assert_eq!(bad_reply.frame_type, frame_type::WT_PROXY_CLOSE);
    let bad_close = parse_wt_proxy_close_payload(&bad_reply.payload).expect("parse close");
    assert_eq!(bad_close.session_id, 0);
    assert_eq!(bad_close.code, 0x03);
    assert_eq!(bad_close.reason, "upstream connection failed");

    // 3. Matching SHA-256 leaf cert hash succeeds and returns 8-byte WT_PROXY_OPENED with max_datagram_size.
    let open = encode_wt_proxy_open_with_hashes_frame(&upstream_url, &[upstream_hash]).unwrap();
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let opened = read_wt_uni_reply(&session).await;
    assert_eq!(opened.frame_type, frame_type::WT_PROXY_OPENED);
    assert_eq!(opened.payload.len(), 8);
    let parsed_opened = parse_wt_proxy_opened_ext_payload(&opened.payload).expect("parse opened");
    let proxy_session_id = parsed_opened.session_id;
    assert_ne!(proxy_session_id, 0);
    assert!(
        parsed_opened.max_datagram_size.unwrap_or(0) > 0,
        "expected positive upstream max_datagram_size, got {:?}",
        parsed_opened.max_datagram_size
    );

    // Verify upstream saw the exact URL including query parameters.
    let seen_url = timeout(STEP, url_rx)
        .await
        .expect("upstream saw url")
        .expect("url channel");
    assert_eq!(seen_url, upstream_url);

    // 4. Receive the early upstream -> client uni stream.
    let (_u2c_unused_send, mut u2c_recv) = timeout(STEP, session.accept_bi())
        .await
        .expect("accept u2c uni bidi")
        .expect("accept u2c uni bidi");
    let u2c_buf = timeout(STEP, u2c_recv.read_to_end(1024))
        .await
        .expect("read u2c uni bidi")
        .expect("read u2c uni bidi");
    let (hdr, consumed) = try_parse_bidi_stream_header(&u2c_buf)
        .expect("valid header")
        .expect("complete header");
    assert_eq!(hdr.priority, 0);
    assert!(matches!(
        hdr.kind,
        BidiStreamKind::WtProxyUni { session_id } if session_id == proxy_session_id
    ));
    assert_eq!(&u2c_buf[consumed..], b"early-upstream-uni");

    // 5. Large client -> upstream uni stream via WT_PROXY_UNI bidi header.
    let (mut c2u_send, mut c2u_unused_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open c2u uni bidi")
        .expect("open c2u uni bidi");
    let mut c2u_payload = Vec::with_capacity(9 + large_c2u.len());
    c2u_payload.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 5));
    c2u_payload.extend_from_slice(&large_c2u);
    timeout(STEP, c2u_send.write_all(&c2u_payload))
        .await
        .expect("write c2u uni")
        .expect("write c2u uni");
    timeout(STEP, c2u_send.shutdown())
        .await
        .expect("finish c2u uni")
        .expect("finish c2u uni");
    let unused_bytes = timeout(STEP, c2u_unused_recv.read_to_end(1024))
        .await
        .expect("c2u unused read finishes")
        .expect("c2u unused read ok");
    assert!(unused_bytes.is_empty());

    // 6. Client -> Upstream bidi substream via WT_PROXY_SUB.
    let (mut bi_send, mut bi_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open bidi sub")
        .expect("open bidi sub");
    let mut bi_payload = Vec::new();
    bi_payload.extend_from_slice(&encode_wt_proxy_sub_stream_header(proxy_session_id, 0));
    bi_payload.extend_from_slice(b"ping-bidi");
    timeout(STEP, bi_send.write_all(&bi_payload))
        .await
        .expect("write bidi sub")
        .expect("write bidi sub");
    timeout(STEP, bi_send.shutdown())
        .await
        .expect("finish bidi sub")
        .expect("finish bidi sub");
    let got_pong = timeout(STEP, bi_recv.read_to_end(1024))
        .await
        .expect("read bidi sub pong")
        .expect("read bidi sub pong");
    assert_eq!(got_pong, b"pong-bidi");

    // 7. Bidirectional WT_PROXY datagrams.
    let dgram_frame = encode_datagram(
        datagram_class::NORMAL,
        datagram_kind::WT_PROXY,
        proxy_session_id,
        b"ping-dgram",
    );
    session
        .send_datagram(dgram_frame)
        .expect("client send WT_PROXY datagram");
    let reply_dgram_raw = timeout(STEP, session.read_datagram())
        .await
        .expect("client read WT_PROXY datagram")
        .expect("client read WT_PROXY datagram");
    let reply_dgram = parse_datagram(&reply_dgram_raw).expect("parse reply datagram");
    assert_eq!(reply_dgram.kind, datagram_kind::WT_PROXY);
    assert_eq!(reply_dgram.flow_id, proxy_session_id);
    assert_eq!(reply_dgram.payload.as_ref(), b"pong-dgram");

    let _ = upstream_done_tx.send(());
    timeout(STEP, upstream_task)
        .await
        .expect("upstream task joins")
        .expect("upstream task ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_cert_hashes_when_disabled_and_keeps_session_alive() {
    let harness = ProxyHarness::start_with(vec![443], |opts| {
        opts.webtransport_proxy_allow_cert_hashes = false;
    })
    .await;
    let (_client_ep, session) = harness.connect_client().await;
    let all_caps =
        wt_proxy_cap::CERT_HASHES | wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM;
    let (mut ctrl_send, _ctrl_recv, server_caps) =
        handshake_wt_proxy_with_caps(&session, encode_wt_proxy_caps(all_caps)).await;
    assert_eq!(
        server_caps,
        wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM,
        "server must not advertise CERT_HASHES when disabled"
    );

    // Sending cert hashes must return WT_PROXY_CLOSE(0, 0x03, "certificate hashes disabled")
    // without closing the Wisp session.
    let open =
        encode_wt_proxy_open_with_hashes_frame("https://127.0.0.1:443/connect", &[[0x11; 32]])
            .unwrap();
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let reply = read_wt_uni_reply(&session).await;
    assert_eq!(reply.frame_type, frame_type::WT_PROXY_CLOSE);
    let close = parse_wt_proxy_close_payload(&reply.payload).expect("parse close");
    assert_eq!(close.session_id, 0);
    assert_eq!(close.code, 0x03);
    assert_eq!(close.reason, "certificate hashes disabled");

    // Malformed WT_PROXY_OPEN must also reply with WT_PROXY_CLOSE and keep the session alive.
    let malformed = encode_frame(frame_type::WT_PROXY_OPEN, &[20, 0, b'h', b'i']);
    timeout(STEP, ctrl_send.write_all(&malformed))
        .await
        .expect("send malformed open")
        .expect("send malformed open");
    let bad_reply = read_wt_uni_reply(&session).await;
    assert_eq!(bad_reply.frame_type, frame_type::WT_PROXY_CLOSE);
    let bad_close = parse_wt_proxy_close_payload(&bad_reply.payload).expect("parse bad close");
    assert_eq!(bad_close.session_id, 0);
    assert_eq!(bad_close.reason, "invalid WT_PROXY_OPEN frame");

    // Session is still alive: sending another open with cert hashes still gets answered.
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send second open")
        .expect("send second open");
    let reply2 = read_wt_uni_reply(&session).await;
    assert_eq!(reply2.frame_type, frame_type::WT_PROXY_CLOSE);
    let close2 = parse_wt_proxy_close_payload(&reply2.payload).expect("parse close2");
    assert_eq!(close2.reason, "certificate hashes disabled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_expired_future_and_overlong_pinned_certs_end_to_end() {
    let now = SystemTime::now();
    let cases = [
        (
            "expired",
            now - Duration::from_secs(5 * 86_400),
            now - Duration::from_secs(60),
        ),
        (
            "not-yet-valid",
            now + Duration::from_secs(3600),
            now + Duration::from_secs(5 * 86_400),
        ),
        (
            "over-14-days",
            now - Duration::from_secs(60),
            now + Duration::from_secs(15 * 86_400),
        ),
    ];

    let mut ports = Vec::new();
    let mut servers = Vec::new();
    let mut hashes = Vec::new();
    for (_label, nb, na) in cases {
        let (der, key, hash) =
            generate_ecdsa_p256_cert(vec!["127.0.0.1".to_owned(), "localhost".to_owned()], nb, na);
        let server = web_transport_quinn::ServerBuilder::new()
            .with_addr("127.0.0.1:0".parse().unwrap())
            .with_certificate(vec![der], key)
            .expect("upstream server");
        ports.push(server.local_addr().unwrap().port());
        servers.push(server);
        hashes.push(hash);
    }

    let harness = ProxyHarness::start_with(ports.clone(), |_| {}).await;
    let (_client_ep, session) = harness.connect_client().await;
    let all_caps =
        wt_proxy_cap::CERT_HASHES | wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM;
    let (mut ctrl_send, _ctrl_recv, _) =
        handshake_wt_proxy_with_caps(&session, encode_wt_proxy_caps(all_caps)).await;

    for (idx, ((label, _, _), (port, hash))) in cases
        .iter()
        .zip(ports.into_iter().zip(hashes.into_iter()))
        .enumerate()
    {
        let mut srv = servers.remove(0);
        let accept_task = tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(2), srv.accept()).await;
        });
        let url = format!("https://127.0.0.1:{port}/case-{idx}");
        let open = encode_wt_proxy_open_with_hashes_frame(&url, &[hash]).unwrap();
        timeout(STEP, ctrl_send.write_all(&open))
            .await
            .expect("send open")
            .expect("send open");
        let reply = read_wt_uni_reply(&session).await;
        assert_eq!(
            reply.frame_type,
            frame_type::WT_PROXY_CLOSE,
            "case {label} must be rejected"
        );
        let close = parse_wt_proxy_close_payload(&reply.payload).unwrap();
        assert_eq!(close.session_id, 0);
        assert_eq!(close.reason, "upstream connection failed");
        accept_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_client_gets_4_byte_opened_and_upstream_uni_streams_are_stopped() {
    let (upstream_cert_der, upstream_key, upstream_hash) =
        generate_valid_short_lived_cert(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]);
    let mut upstream_server = web_transport_quinn::ServerBuilder::new()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_certificate(vec![upstream_cert_der], upstream_key)
        .expect("upstream WT server");
    let upstream_addr = upstream_server.local_addr().expect("upstream addr");

    let (stopped_tx, stopped_rx) = oneshot::channel::<Option<u32>>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let req = upstream_server.accept().await.expect("upstream req");
        let session = req.ok().await.expect("upstream session");
        let u2c = timeout(STEP, session.open_uni())
            .await
            .expect("open_uni")
            .expect("open_uni");
        let stopped = timeout(STEP, u2c.stopped())
            .await
            .expect("u2c stopped in time")
            .expect("u2c stopped ok");
        let _ = stopped_tx.send(stopped);
        let _ = done_rx.await;
    });

    let harness = ProxyHarness::start(upstream_addr.port()).await;
    let (_client_ep, session) = harness.connect_client().await;
    // Empty payload simulates a legacy client (negotiated caps == 0).
    let (mut ctrl_send, _ctrl_recv, _server_caps) =
        handshake_wt_proxy_with_caps(&session, Bytes::new()).await;

    let url = format!("https://127.0.0.1:{}/legacy", upstream_addr.port());
    let open = encode_wt_proxy_open_with_hashes_frame(&url, &[upstream_hash]).unwrap();
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let opened = read_wt_uni_reply(&session).await;
    assert_eq!(opened.frame_type, frame_type::WT_PROXY_OPENED);
    assert_eq!(
        opened.payload.len(),
        4,
        "legacy client must receive 4-byte WT_PROXY_OPENED"
    );
    let parsed_opened = parse_wt_proxy_opened_ext_payload(&opened.payload).unwrap();
    assert_ne!(parsed_opened.session_id, 0);
    assert_eq!(parsed_opened.max_datagram_size, None);

    // Upstream's uni stream must be stopped with 0x04 instead of forwarded.
    let stopped_code = timeout(STEP, stopped_rx)
        .await
        .expect("stopped_rx")
        .expect("stopped_rx ok");
    assert_eq!(stopped_code, Some(0x04));

    let _ = done_tx.send(());
    timeout(STEP, upstream_task)
        .await
        .expect("upstream joins")
        .expect("upstream ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn propagates_uni_stream_aborts_error_codes_and_releases_permits() {
    let (upstream_cert_der, upstream_key, upstream_hash) =
        generate_valid_short_lived_cert(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]);
    let mut upstream_server = web_transport_quinn::ServerBuilder::new()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_certificate(vec![upstream_cert_der], upstream_key)
        .expect("upstream WT server");
    let upstream_addr = upstream_server.local_addr().expect("upstream addr");

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let req = upstream_server.accept().await.expect("upstream req");
        let session = req.ok().await.expect("upstream session");

        // Case 1: C->U STOP_SENDING while client is idle -> prompt abort + code 0x42.
        let mut c2u_1 = timeout(STEP, session.accept_uni())
            .await
            .expect("accept c2u_1")
            .expect("accept c2u_1");
        let mut buf = [0u8; 5];
        timeout(STEP, c2u_1.read_exact(&mut buf))
            .await
            .expect("read c2u_1")
            .expect("read c2u_1");
        assert_eq!(&buf, b"start");
        c2u_1.stop(0x42).expect("stop c2u_1");

        // Case 2: Subsequent C->U uni stream succeeds (proving the single substream permit was released!).
        let mut c2u_2 = timeout(STEP, session.accept_uni())
            .await
            .expect("accept c2u_2")
            .expect("accept c2u_2");
        let got_2 = timeout(STEP, c2u_2.read_to_end(1024))
            .await
            .expect("read c2u_2")
            .expect("read c2u_2");
        assert_eq!(got_2, b"second");

        // Case 3: C->U client RESET_STREAM with code 0x55 -> upstream sees ReadError::Reset(0x55).
        let mut c2u_3 = timeout(STEP, session.accept_uni())
            .await
            .expect("accept c2u_3")
            .expect("accept c2u_3");
        let mut part = [0u8; 4];
        timeout(STEP, c2u_3.read_exact(&mut part))
            .await
            .expect("read c2u_3 part")
            .expect("read c2u_3 part");
        assert_eq!(&part, b"part");
        let err = timeout(STEP, c2u_3.read_to_end(1024))
            .await
            .expect("c2u_3 reset in time")
            .unwrap_err();
        assert!(
            matches!(
                err,
                web_transport_quinn::ReadToEndError::ReadError(
                    web_transport_quinn::ReadError::Reset(0x55)
                )
            ),
            "expected Reset(0x55), got {err:?}"
        );

        // Case 4: U->C upstream RESET_STREAM with code 0x66 -> client sees ReadError::Reset(0x66).
        let mut u2c_1 = timeout(STEP, session.open_uni())
            .await
            .expect("open u2c_1")
            .expect("open u2c_1");
        timeout(STEP, u2c_1.write_all(b"half"))
            .await
            .expect("write u2c_1")
            .expect("write u2c_1");
        // Small pause so the client receives "half" before reset, or reset immediately.
        tokio::time::sleep(Duration::from_millis(50)).await;
        u2c_1.reset(0x66).expect("reset u2c_1");

        // Case 5: U->C client STOP_SENDING with code 0x77 while upstream is idle.
        let mut u2c_2 = timeout(STEP, session.open_uni())
            .await
            .expect("open u2c_2")
            .expect("open u2c_2");
        timeout(STEP, u2c_2.write_all(b"idle-u2c"))
            .await
            .expect("write u2c_2")
            .expect("write u2c_2");
        let stopped_code = timeout(STEP, u2c_2.stopped())
            .await
            .expect("u2c_2 stopped promptly")
            .expect("u2c_2 stopped ok");
        assert_eq!(stopped_code, Some(0x77));

        let _ = done_rx.await;
    });

    // Limit to 1 concurrent substream so any leaked permit deadlocks Case 2!
    let harness = ProxyHarness::start_with(vec![443, upstream_addr.port()], |opts| {
        opts.max_proxy_substreams_per_session = 1;
    })
    .await;
    let (_client_ep, session) = harness.connect_client().await;
    let all_caps =
        wt_proxy_cap::CERT_HASHES | wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM;
    let (mut ctrl_send, _ctrl_recv, _) =
        handshake_wt_proxy_with_caps(&session, encode_wt_proxy_caps(all_caps)).await;

    let url = format!("https://127.0.0.1:{}/aborts", upstream_addr.port());
    let open = encode_wt_proxy_open_with_hashes_frame(&url, &[upstream_hash]).unwrap();
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let opened = read_wt_uni_reply(&session).await;
    let proxy_session_id = parse_wt_proxy_opened_ext_payload(&opened.payload)
        .unwrap()
        .session_id;

    // Case 1: Open C->U uni, write "start", stay idle; expect prompt STOP_SENDING(0x42).
    let (mut c2u_1_send, _c2u_1_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open c2u_1")
        .expect("open c2u_1");
    let mut init1 = Vec::new();
    init1.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 0));
    init1.extend_from_slice(b"start");
    timeout(STEP, c2u_1_send.write_all(&init1))
        .await
        .expect("write c2u_1")
        .expect("write c2u_1");
    let stopped = timeout(STEP, c2u_1_send.stopped())
        .await
        .expect("c2u_1 stopped promptly")
        .expect("c2u_1 stopped ok");
    assert_eq!(stopped, Some(0x42));
    drop(c2u_1_send);
    drop(_c2u_1_recv);
    // Allow server task to drop its semaphore permit cleanly.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Case 2: Second C->U uni succeeds even with max_proxy_substreams_per_session = 1.
    let (mut c2u_2_send, mut c2u_2_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open c2u_2")
        .expect("open c2u_2");
    let mut init2 = Vec::new();
    init2.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 0));
    init2.extend_from_slice(b"second");
    timeout(STEP, c2u_2_send.write_all(&init2))
        .await
        .expect("write c2u_2")
        .expect("write c2u_2");
    timeout(STEP, c2u_2_send.shutdown())
        .await
        .expect("finish c2u_2")
        .expect("finish c2u_2");
    let _ = timeout(STEP, c2u_2_recv.read_to_end(1024))
        .await
        .expect("c2u_2 unused finishes")
        .expect("c2u_2 unused ok");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Case 3: Client resets C->U uni with code 0x55.
    let (mut c2u_3_send, _c2u_3_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open c2u_3")
        .expect("open c2u_3");
    let mut init3 = Vec::new();
    init3.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 0));
    init3.extend_from_slice(b"part");
    timeout(STEP, c2u_3_send.write_all(&init3))
        .await
        .expect("write c2u_3")
        .expect("write c2u_3");
    tokio::time::sleep(Duration::from_millis(50)).await;
    c2u_3_send.reset(0x55).expect("reset c2u_3");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Case 4: Accept U->C uni stream and observe Reset(0x66).
    let (_u2c_1_send, mut u2c_1_recv) = timeout(STEP, session.accept_bi())
        .await
        .expect("accept u2c_1")
        .expect("accept u2c_1");
    let err = timeout(STEP, u2c_1_recv.read_to_end(1024))
        .await
        .expect("u2c_1 reset in time")
        .unwrap_err();
    assert!(
        matches!(
            err,
            web_transport_quinn::ReadToEndError::ReadError(web_transport_quinn::ReadError::Reset(
                0x66
            ))
        ),
        "expected Reset(0x66), got {err:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Case 5: Accept U->C uni stream, read header + "idle-u2c", then send STOP_SENDING(0x77).
    let (_u2c_2_send, mut u2c_2_recv) = timeout(STEP, session.accept_bi())
        .await
        .expect("accept u2c_2")
        .expect("accept u2c_2");
    let mut head_and_data = [0u8; 9 + 8];
    timeout(STEP, u2c_2_recv.read_exact(&mut head_and_data))
        .await
        .expect("read u2c_2")
        .expect("read u2c_2");
    let (hdr, consumed) = try_parse_bidi_stream_header(&head_and_data)
        .unwrap()
        .unwrap();
    assert!(matches!(
        hdr.kind,
        BidiStreamKind::WtProxyUni { session_id } if session_id == proxy_session_id
    ));
    assert_eq!(&head_and_data[consumed..], b"idle-u2c");
    u2c_2_recv.stop(0x77).expect("stop u2c_2");

    let _ = done_tx.send(());
    timeout(STEP, upstream_task)
        .await
        .expect("upstream joins")
        .expect("upstream ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wt_proxy_close_mid_stream_cleans_up_and_unknown_uni_is_refused() {
    let (upstream_cert_der, upstream_key, upstream_hash) =
        generate_valid_short_lived_cert(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]);
    let mut upstream_server = web_transport_quinn::ServerBuilder::new()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_certificate(vec![upstream_cert_der], upstream_key)
        .expect("upstream WT server");
    let upstream_addr = upstream_server.local_addr().expect("upstream addr");

    let (upstream_started_tx, upstream_started_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let req = upstream_server.accept().await.expect("upstream req");
        let session = req.ok().await.expect("upstream session");
        let mut c2u = timeout(STEP, session.accept_uni())
            .await
            .expect("accept c2u")
            .expect("accept c2u");
        let mut b = [0u8; 4];
        timeout(STEP, c2u.read_exact(&mut b))
            .await
            .expect("read c2u")
            .expect("read c2u");
        assert_eq!(&b, b"live");
        let _ = upstream_started_tx.send(());
        // Should be aborted when client sends WT_PROXY_CLOSE.
        let res = timeout(STEP, c2u.read_to_end(1024))
            .await
            .expect("c2u ends on close");
        assert!(res.is_err(), "expected stream reset on WT_PROXY_CLOSE");
    });

    let harness = ProxyHarness::start(upstream_addr.port()).await;

    // 1. Without negotiating WEBTRANSPORT_PROXY, WT_PROXY_UNI must be refused.
    {
        let (_ep_unneg, session_unneg) = harness.connect_client().await;
        let (_ctrl_send, _ctrl_recv, _exts) = handshake_with_extensions(&session_unneg, &[]).await;
        let (mut send, mut recv) = timeout(STEP, session_unneg.open_bi())
            .await
            .expect("open unneg uni")
            .expect("open unneg uni");
        timeout(
            STEP,
            send.write_all(&encode_wt_proxy_uni_stream_header(1, 0)),
        )
        .await
        .expect("write unneg header")
        .expect("write unneg header");
        assert!(timeout(STEP, recv.read_to_end(1024))
            .await
            .expect("unneg refused")
            .is_err());
    }

    // 2. With WEBTRANSPORT_PROXY negotiated, unknown session id is refused, and
    //    WT_PROXY_CLOSE mid-stream cleanly resets active uni streams.
    let (_client_ep, session) = harness.connect_client().await;
    let all_caps =
        wt_proxy_cap::CERT_HASHES | wt_proxy_cap::UNI_STREAMS | wt_proxy_cap::OPENED_MAX_DATAGRAM;
    let (mut ctrl_send, _ctrl_recv, _) =
        handshake_wt_proxy_with_caps(&session, encode_wt_proxy_caps(all_caps)).await;

    // Unknown session id 9999 -> refused.
    let (mut bad_send, mut bad_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open unknown uni")
        .expect("open unknown uni");
    timeout(
        STEP,
        bad_send.write_all(&encode_wt_proxy_uni_stream_header(9999, 0)),
    )
    .await
    .expect("write unknown header")
    .expect("write unknown header");
    assert!(timeout(STEP, bad_recv.read_to_end(1024))
        .await
        .expect("unknown refused")
        .is_err());

    // Open live upstream session and start a C->U uni stream, then send WT_PROXY_CLOSE mid-stream.
    let url = format!("https://127.0.0.1:{}/mid-close", upstream_addr.port());
    let open = encode_wt_proxy_open_with_hashes_frame(&url, &[upstream_hash]).unwrap();
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let opened = read_wt_uni_reply(&session).await;
    let proxy_session_id = parse_wt_proxy_opened_ext_payload(&opened.payload)
        .unwrap()
        .session_id;

    let (mut c2u_send, mut c2u_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open mid-stream uni")
        .expect("open mid-stream uni");
    let mut init = Vec::new();
    init.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 0));
    init.extend_from_slice(b"live");
    timeout(STEP, c2u_send.write_all(&init))
        .await
        .expect("write live")
        .expect("write live");
    timeout(STEP, upstream_started_rx)
        .await
        .expect("upstream got live")
        .expect("upstream_started_rx");

    let close_frame = encode_wt_proxy_close_frame(proxy_session_id, 0, "done");
    timeout(STEP, ctrl_send.write_all(&close_frame))
        .await
        .expect("send WT_PROXY_CLOSE")
        .expect("send WT_PROXY_CLOSE");

    // Client's stream halves are aborted promptly.
    assert!(timeout(STEP, c2u_recv.read_to_end(1024))
        .await
        .expect("c2u_recv aborted on WT_PROXY_CLOSE")
        .is_err());
    let stopped = timeout(STEP, c2u_send.stopped())
        .await
        .expect("c2u_send stopped on WT_PROXY_CLOSE")
        .expect("c2u_send stopped ok");
    assert_eq!(stopped, Some(0));

    timeout(STEP, upstream_task)
        .await
        .expect("upstream joins")
        .expect("upstream ok");
}
