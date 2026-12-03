//! End-to-end WebTransport proxy relay over real QUIC:
//! `web-transport-quinn` client -> `wisp-server` (msquic) -> `web-transport-quinn` upstream.
//!
//! Verifies:
//! - `WT_PROXY_OPEN` with query strings and `serverCertificateHashes` (self-signed upstream cert)
//! - Client -> Upstream and Upstream -> Client unidirectional streams via `WT_PROXY_UNI` (0x03)
//! - Bidirectional substreams via `WT_PROXY_SUB` (0x02)
//! - Bidirectional `WT_PROXY` datagrams
//! - Rejection of `WT_PROXY_OPEN` when `serverCertificateHashes` does not match the upstream cert

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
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
    datagram_class, datagram_kind, decode_frame_body, encode_datagram, encode_info_frame,
    encode_wt_proxy_open_with_hashes_frame, encode_wt_proxy_sub_stream_header,
    encode_wt_proxy_uni_stream_header, frame_type, parse_datagram, parse_extensions,
    parse_wt_proxy_close_payload, parse_wt_proxy_opened_payload, try_parse_bidi_stream_header,
    BidiStreamKind, Extension, ExtensionEntry, WebTransportProxy,
};

const WT_PATH: &str = "/wisp-wt";
const STEP: Duration = Duration::from_secs(10);

struct ProxyHarness {
    _dir: tempfile::TempDir,
    handle: Option<ServeHandle>,
    addr: SocketAddr,
    cert: rustls::pki_types::CertificateDer<'static>,
}

impl ProxyHarness {
    async fn start(upstream_port: u16) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let dir = tempfile::tempdir().expect("temp dir");
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("self-signed certificate");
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
            ..WispWtServerOptions::default()
        };
        options.base.endpoint = WT_PATH.to_owned();
        options.base.block_blank_origins = false;
        options.base.auth.required = false;
        options.base.allow_loopback_ips = true;
        options.base.allow_private_ips = true;
        options.base.allow_direct_ip = true;
        options.base.port_whitelist = Some(vec![443, upstream_port]);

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

async fn handshake_wt_proxy(
    session: &web_transport_quinn::Session,
) -> (
    web_transport_quinn::SendStream,
    web_transport_quinn::RecvStream,
) {
    let (mut ctrl_send, mut ctrl_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open control bi in time")
        .expect("open control bi");

    let client_info = encode_info_frame(&[ExtensionEntry {
        id: WebTransportProxy::ID,
        payload: Bytes::new(),
    }]);
    timeout(STEP, ctrl_send.write_all(&client_info))
        .await
        .expect("write client INFO in time")
        .expect("write client INFO");

    let info = read_frame(&mut ctrl_recv).await;
    assert_eq!(info.frame_type, frame_type::INFO);
    let server_exts = parse_extensions(&info.payload).expect("server extensions");
    assert!(
        server_exts.iter().any(|e| e.id == WebTransportProxy::ID),
        "server must advertise WEBTRANSPORT_PROXY"
    );

    let ready = read_frame(&mut ctrl_recv).await;
    assert_eq!(ready.frame_type, frame_type::READY);

    (ctrl_send, ctrl_recv)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_cert_hash_query_uni_streams_bidi_and_datagrams() {
    // 1. Start a self-signed upstream WebTransport server on loopback.
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("upstream self-signed cert");
    let upstream_cert_der = cert.der().clone();
    let upstream_hash: [u8; 32] = Sha256::digest(upstream_cert_der.as_ref()).into();
    let upstream_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut upstream_server = web_transport_quinn::ServerBuilder::new()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_certificate(vec![upstream_cert_der], upstream_key)
        .expect("upstream WT server");
    let upstream_addr = upstream_server.local_addr().expect("upstream addr");

    let (url_tx, url_rx) = oneshot::channel::<String>();
    let (upstream_done_tx, upstream_done_rx) = oneshot::channel::<()>();

    let upstream_task = tokio::spawn(async move {
        let req = upstream_server.accept().await.expect("upstream request");
        let _ = url_tx.send(req.url.to_string());
        let session = req.ok().await.expect("accept upstream WT session");

        // Receive client -> upstream uni stream.
        let mut c2u_uni = timeout(STEP, session.accept_uni())
            .await
            .expect("upstream accept_uni in time")
            .expect("upstream accept_uni");
        let got_c2u = timeout(STEP, c2u_uni.read_to_end(1024))
            .await
            .expect("read c2u uni in time")
            .expect("read c2u uni");
        assert_eq!(got_c2u, b"hello-from-client-uni");

        // Send upstream -> client uni stream.
        let mut u2c_uni = timeout(STEP, session.open_uni())
            .await
            .expect("upstream open_uni in time")
            .expect("upstream open_uni");
        timeout(STEP, u2c_uni.write_all(b"hello-from-upstream-uni"))
            .await
            .expect("write u2c uni in time")
            .expect("write u2c uni");
        timeout(STEP, u2c_uni.shutdown())
            .await
            .expect("finish u2c uni in time")
            .expect("finish u2c uni");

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

    // 2. Start wisp-server with webtransport_proxy_enabled.
    let harness = ProxyHarness::start(upstream_addr.port()).await;
    let (_client_ep, session) = harness.connect_client().await;
    let (mut ctrl_send, _ctrl_recv) = handshake_wt_proxy(&session).await;

    // 3. First verify mismatched cert hash is rejected cleanly by TLS verification.
    let mut wrong_hash = upstream_hash;
    wrong_hash[0] ^= 0xff;
    let upstream_url = format!(
        "https://127.0.0.1:{}/connect?ticket=abc&v=2",
        upstream_addr.port()
    );
    let bad_open = encode_wt_proxy_open_with_hashes_frame(&upstream_url, &[wrong_hash]);
    timeout(STEP, ctrl_send.write_all(&bad_open))
        .await
        .expect("send bad open")
        .expect("send bad open");
    let mut bad_reply_uni = timeout(STEP, session.accept_uni())
        .await
        .expect("accept bad reply uni")
        .expect("accept bad reply uni");
    let bad_reply = read_frame(&mut bad_reply_uni).await;
    assert_eq!(bad_reply.frame_type, frame_type::WT_PROXY_CLOSE);
    let bad_close = parse_wt_proxy_close_payload(&bad_reply.payload).expect("parse close");
    assert_eq!(bad_close.session_id, 0);
    assert_eq!(bad_close.code, 0x03);
    assert_eq!(bad_close.reason, "upstream connection failed");

    // 4. Now open with the matching SHA-256 leaf cert hash and query string.
    let open = encode_wt_proxy_open_with_hashes_frame(&upstream_url, &[upstream_hash]);
    timeout(STEP, ctrl_send.write_all(&open))
        .await
        .expect("send open")
        .expect("send open");
    let mut opened_uni = timeout(STEP, session.accept_uni())
        .await
        .expect("accept opened uni")
        .expect("accept opened uni");
    let opened = read_frame(&mut opened_uni).await;
    assert_eq!(opened.frame_type, frame_type::WT_PROXY_OPENED);
    let proxy_session_id = parse_wt_proxy_opened_payload(&opened.payload).expect("parse opened id");
    assert_ne!(proxy_session_id, 0);

    // Verify upstream saw the exact URL including query parameters.
    let seen_url = timeout(STEP, url_rx)
        .await
        .expect("upstream saw url")
        .expect("url channel");
    assert_eq!(seen_url, upstream_url);

    // 5. Client -> Upstream uni stream via WT_PROXY_UNI bidi header.
    let (mut c2u_send, mut c2u_unused_recv) = timeout(STEP, session.open_bi())
        .await
        .expect("open c2u uni bidi")
        .expect("open c2u uni bidi");
    let mut c2u_payload = Vec::new();
    c2u_payload.extend_from_slice(&encode_wt_proxy_uni_stream_header(proxy_session_id, 5));
    c2u_payload.extend_from_slice(b"hello-from-client-uni");
    timeout(STEP, c2u_send.write_all(&c2u_payload))
        .await
        .expect("write c2u uni")
        .expect("write c2u uni");
    timeout(STEP, c2u_send.shutdown())
        .await
        .expect("finish c2u uni")
        .expect("finish c2u uni");
    // Unused downstream_send half should cleanly finish with 0 bytes.
    let unused_bytes = timeout(STEP, c2u_unused_recv.read_to_end(1024))
        .await
        .expect("c2u unused read finishes")
        .expect("c2u unused read ok");
    assert!(unused_bytes.is_empty());

    // 6. Upstream -> Client uni stream received on server-initiated bidi with WT_PROXY_UNI header.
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
    assert_eq!(&u2c_buf[consumed..], b"hello-from-upstream-uni");

    // 7. Client -> Upstream bidi substream via WT_PROXY_SUB.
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

    // 8. Bidirectional WT_PROXY datagrams.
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
