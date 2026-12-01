mod serve_connection_tests {
    use crate::context::{ServerContext, ServerError, ServerOptions};
    use crate::egress::{EgressSender, WispMessage};
    use crate::handshake::{build_server_info, intersect_extensions};
    use crate::{serve_connection, ConnectError};
    use bytes::Bytes;
    use futures::{channel::mpsc as fmpsc, Sink, SinkExt, StreamExt};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Duration};
    use wisp_config::WispServerOptions;
    use wisp_dos::{tcp_byte_limits_active, DosGuard, UNLIMITED};
    use wisp_ip::ServerInfo;
    use wisp_proxy::HostPolicy;
    use wisp_tun::TunnelService;
    use wisp_wisp::{
        close_reason, encode_close, encode_connect, encode_data, encode_fin, encode_info,
        extension_id, parse_extensions, parse_packet, stream_type, ClosePacket, ConnectPacket,
        ExtensionEntry, FinPacket, WispPacket,
    };

    #[tokio::test]
    async fn egress_budget_tracks_bytes_until_receive() {
        let (raw_tx, mut raw_rx) = mpsc::channel(4);
        let (flow_tx, _flow_rx) = mpsc::channel(4);
        let tx = EgressSender::new(raw_tx, flow_tx, 4);
        assert!(tx
            .send(WispMessage::Binary(Bytes::from_static(b"1234")))
            .await
            .is_ok());
        assert!(tx
            .try_send(WispMessage::Binary(Bytes::from_static(b"5")))
            .is_err());
        drop(raw_rx.recv().await);
        assert!(tx
            .try_send(WispMessage::Binary(Bytes::from_static(b"5")))
            .is_ok());
    }

    fn loopback_test_options(echo_port: u16) -> Arc<WispServerOptions> {
        Arc::new(WispServerOptions {
            protocol_inspection: false,
            allow_loopback_ips: true,
            allow_private_ips: true,
            allow_direct_ip: true,
            port_whitelist: Some(vec![echo_port]),
            max_tcp_bytes_per_connection_per_second: UNLIMITED,
            max_tcp_bytes_per_ip_per_second: UNLIMITED,
            stream_idle_timeout_ms: Some(5_000),
            idle_timeout_ms: Some(2_000),
            connect_timeout_ms: Some(2_000),
            ..WispServerOptions::default()
        })
    }

    fn test_ctx(options: Arc<WispServerOptions>, advertises_v2: bool) -> ServerContext {
        let server_options = Arc::new(ServerOptions::from_wisp(&options, false));
        ServerContext::new(
            "127.0.0.1".to_owned(),
            None,
            options,
            server_options,
            None,
            advertises_v2,
            Arc::new(DosGuard::new()),
        )
    }

    async fn spawn_serve(
        ctx: ServerContext,
    ) -> (
        fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>,
        fmpsc::UnboundedReceiver<WispMessage>,
        tokio::task::JoinHandle<Result<(), ServerError>>,
    ) {
        let (in_tx, in_rx) = fmpsc::unbounded();
        let (out_tx, out_rx) = fmpsc::unbounded();
        let handle = tokio::spawn(async move { serve_connection(out_tx, in_rx, ctx).await });
        (in_tx, out_rx, handle)
    }

    async fn next_packet(rx: &mut fmpsc::UnboundedReceiver<WispMessage>) -> WispPacket {
        let msg = timeout(Duration::from_secs(2), rx.next())
            .await
            .expect("server packet timed out")
            .expect("server closed");
        match msg {
            WispMessage::Binary(b) => parse_packet(b).expect("valid wisp packet"),
            WispMessage::Text(t) => panic!("unexpected text frame {t}"),
        }
    }

    #[tokio::test]
    async fn v1_handshake_emits_continue_first() {
        let opts = loopback_test_options(6002);
        let ctx = test_ctx(opts, false);
        let (_in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => {
                assert_eq!(c.stream_id, 0);
                assert!(c.remaining > 0);
            }
            other => panic!("v1 must start with CONTINUE, got {other:?}"),
        }
        drop(_in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn v2_handshake_info_then_continue() {
        let opts = loopback_test_options(6002);
        let ctx = test_ctx(opts, true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Info(info) => {
                assert_eq!(info.stream_id, 0);
                assert_eq!(info.major, 2);
            }
            other => panic!("v2 must start with INFO, got {other:?}"),
        }
        in_tx
            .send(Ok(WispMessage::Binary(encode_info(2, 0, &[]))))
            .await
            .unwrap();
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("v2 must CONTINUE after INFO, got {other:?}"),
        }
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    async fn echo_listener() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn connect_data_echo_roundtrip() {
        let (port, echo) = echo_listener().await;
        let opts = loopback_test_options(port);
        assert!(
            !tcp_byte_limits_active(&opts),
            "unlimited sentinels must skip TCP byte metering"
        );
        let ctx = test_ctx(opts, false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;

        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }

        in_tx
            .send(Ok(WispMessage::Binary(encode_connect(&ConnectPacket {
                stream_id: 1,
                stream_type: stream_type::TCP,
                port,
                hostname: "127.0.0.1".to_owned(),
            }))))
            .await
            .unwrap();

        let payload = Bytes::from_static(b"wisp-echo-payload");
        in_tx
            .send(Ok(WispMessage::Binary(encode_data(1, &payload))))
            .await
            .unwrap();

        match next_packet(&mut out_rx).await {
            WispPacket::Data(d) => {
                assert_eq!(d.stream_id, 1);
                assert_eq!(&d.payload[..], &payload[..]);
            }
            other => panic!("expected echoed DATA, got {other:?}"),
        }

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        echo.abort();
    }

    #[tokio::test]
    async fn data_queued_during_connect_is_flushed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let opts = loopback_test_options(port);
        let ctx = test_ctx(opts, false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;

        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }

        in_tx
            .send(Ok(WispMessage::Binary(encode_connect(&ConnectPacket {
                stream_id: 1,
                stream_type: stream_type::TCP,
                port,
                hostname: "127.0.0.1".to_owned(),
            }))))
            .await
            .unwrap();

        let payload = Bytes::from_static(b"queued-before-tcp-ready");
        in_tx
            .send(Ok(WispMessage::Binary(encode_data(1, &payload))))
            .await
            .unwrap();

        match next_packet(&mut out_rx).await {
            WispPacket::Data(d) => {
                assert_eq!(d.stream_id, 1);
                assert_eq!(&d.payload[..], &payload[..]);
            }
            other => panic!("expected flushed DATA, got {other:?}"),
        }

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        echo.abort();
    }

    #[tokio::test]
    async fn full_initial_window_fits_bounded_stream_queue() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await
        });
        let opts = loopback_test_options(port);
        let ctx = test_ctx(opts, false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;

        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        in_tx
            .send(Ok(WispMessage::Binary(encode_connect(&ConnectPacket {
                stream_id: 1,
                stream_type: stream_type::TCP,
                port,
                hostname: "127.0.0.1".to_owned(),
            }))))
            .await
            .unwrap();

        let chunk = vec![b'x'; 50 * 1024];
        for _ in 0..256 {
            in_tx
                .send(Ok(WispMessage::Binary(encode_data(1, &chunk))))
                .await
                .unwrap();
        }

        // The upstream takes nothing, so the stream earns no new credit, and
        // the full initial window must not close it either.
        expect_quiet(&mut out_rx).await;
        assert!(!handle.is_finished());

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        upstream.abort();
    }

    #[tokio::test]
    async fn mux_does_not_stall_other_streams_when_one_tcp_blocks() {
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let block_port = blocker.local_addr().unwrap().port();
        let block_task = tokio::spawn(async move {
            let (_sock, _) = blocker.accept().await.unwrap();
            std::future::pending::<()>().await
        });

        let (echo_port, echo) = echo_listener().await;
        let opts = Arc::new(WispServerOptions {
            protocol_inspection: false,
            allow_loopback_ips: true,
            allow_private_ips: true,
            allow_direct_ip: true,
            port_whitelist: Some(vec![echo_port, block_port]),
            max_tcp_bytes_per_connection_per_second: UNLIMITED,
            max_tcp_bytes_per_ip_per_second: UNLIMITED,
            stream_idle_timeout_ms: Some(5_000),
            idle_timeout_ms: Some(2_000),
            connect_timeout_ms: Some(2_000),
            ..WispServerOptions::default()
        });
        let ctx = test_ctx(opts, false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;

        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }

        in_tx
            .send(Ok(WispMessage::Binary(encode_connect(&ConnectPacket {
                stream_id: 1,
                stream_type: stream_type::TCP,
                port: block_port,
                hostname: "127.0.0.1".to_owned(),
            }))))
            .await
            .unwrap();

        let chunk = vec![b'x'; 32 * 1024];
        for _ in 0..256 {
            in_tx
                .send(Ok(WispMessage::Binary(encode_data(1, &chunk))))
                .await
                .unwrap();
        }

        in_tx
            .send(Ok(WispMessage::Binary(encode_connect(&ConnectPacket {
                stream_id: 2,
                stream_type: stream_type::TCP,
                port: echo_port,
                hostname: "127.0.0.1".to_owned(),
            }))))
            .await
            .unwrap();

        let payload = Bytes::from_static(b"other-stream-still-live");
        in_tx
            .send(Ok(WispMessage::Binary(encode_data(2, &payload))))
            .await
            .unwrap();
        loop {
            match next_packet(&mut out_rx).await {
                WispPacket::Data(d) if d.stream_id == 2 => {
                    assert_eq!(&d.payload[..], &payload[..]);
                    break;
                }
                WispPacket::Continue(c) if c.stream_id == 1 => {}
                WispPacket::Close(c) if c.stream_id == 1 => {}
                other => panic!("mux stalled: no echo on stream 2, got {other:?}"),
            }
        }

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        echo.abort();
        block_task.abort();
    }

    const HALF_CLOSE: &[u8] = &[
        extension_id::STREAM_OPEN_CONFIRMATION,
        extension_id::TCP_HALF_CLOSE,
    ];

    async fn send_packet(
        in_tx: &mut fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>,
        packet: Bytes,
    ) {
        in_tx.send(Ok(WispMessage::Binary(packet))).await.unwrap();
    }

    /// Runs the v2 handshake offering `ids` and returns the server's extensions.
    async fn v2_handshake(
        in_tx: &mut fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>,
        out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>,
        ids: &[u8],
    ) -> Vec<ExtensionEntry> {
        let server = match next_packet(out_rx).await {
            WispPacket::Info(info) => parse_extensions(info.extensions).unwrap(),
            other => panic!("v2 must start with INFO, got {other:?}"),
        };
        let offered: Vec<ExtensionEntry> = ids
            .iter()
            .map(|&id| ExtensionEntry {
                id,
                payload: Bytes::new(),
            })
            .collect();
        send_packet(in_tx, encode_info(2, 0, &offered)).await;
        match next_packet(out_rx).await {
            WispPacket::Continue(c) if c.stream_id == 0 => {}
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        server
    }

    /// Opens a TCP stream to `listener` and waits for its open confirmation.
    async fn open_tcp(
        in_tx: &mut fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>,
        out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>,
        listener: &TcpListener,
        stream_id: u32,
    ) -> tokio::net::TcpStream {
        send_packet(
            in_tx,
            encode_connect(&ConnectPacket {
                stream_id,
                stream_type: stream_type::TCP,
                port: listener.local_addr().unwrap().port(),
                hostname: "127.0.0.1".to_owned(),
            }),
        )
        .await;
        let (upstream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("upstream accept timed out")
            .unwrap();
        match next_packet(out_rx).await {
            WispPacket::Continue(c) if c.stream_id == stream_id => {}
            other => panic!("expected open confirmation, got {other:?}"),
        }
        upstream
    }

    async fn expect_data(
        out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>,
        stream_id: u32,
        expected: &[u8],
    ) {
        let mut got = Vec::new();
        while got.len() < expected.len() {
            match next_packet(out_rx).await {
                WispPacket::Data(d) if d.stream_id == stream_id => {
                    got.extend_from_slice(&d.payload)
                }
                other => panic!("expected DATA on stream {stream_id}, got {other:?}"),
            }
        }
        assert_eq!(got, expected);
    }

    async fn expect_quiet(out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>) {
        if let Ok(Some(msg)) = timeout(Duration::from_millis(200), out_rx.next()).await {
            panic!("unexpected server message {msg:?}");
        }
    }

    /// A connection-level protocol error ends the connection; its CLOSE(0) is
    /// best effort because teardown cancels the egress writer.
    async fn expect_protocol_violation(
        mut out_rx: fmpsc::UnboundedReceiver<WispMessage>,
        handle: tokio::task::JoinHandle<Result<(), ServerError>>,
        stream_id: u32,
    ) {
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("connection must end")
            .unwrap();
        assert!(matches!(result, Err(ServerError::ProtocolViolation(_))));
        while let Some(WispMessage::Binary(b)) = out_rx.next().await {
            match parse_packet(b).unwrap() {
                WispPacket::Continue(c) if c.stream_id == stream_id => {}
                other => assert_eq!(other, close(0, close_reason::CLIENT_ERROR)),
            }
        }
    }

    fn close(stream_id: u32, reason: u8) -> WispPacket {
        WispPacket::Close(ClosePacket { stream_id, reason })
    }

    fn fin(stream_id: u32) -> WispPacket {
        WispPacket::Fin(FinPacket { stream_id })
    }

    #[test]
    fn half_close_negotiates_only_with_empty_payload() {
        let opts = ServerOptions::from_wisp(&WispServerOptions::default(), false);
        let info = parse_packet(build_server_info(&opts, false, None)).unwrap();
        let WispPacket::Info(info) = info else {
            panic!("server INFO must be INFO");
        };
        assert!(parse_extensions(info.extensions)
            .unwrap()
            .contains(&ExtensionEntry {
                id: extension_id::TCP_HALF_CLOSE,
                payload: Bytes::new(),
            }));

        let offer = |payload: &'static [u8]| {
            vec![ExtensionEntry {
                id: extension_id::TCP_HALF_CLOSE,
                payload: Bytes::from_static(payload),
            }]
        };
        assert!(intersect_extensions(&opts, false, None, offer(b"")).tcp_half_close);
        assert!(!intersect_extensions(&opts, false, None, offer(b"\0")).tcp_half_close);
        assert!(!intersect_extensions(&opts, false, None, Vec::new()).tcp_half_close);
    }

    #[tokio::test]
    async fn client_fin_shuts_upstream_write_and_reading_continues() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx(
            loopback_test_options(listener.local_addr().unwrap().port()),
            true,
        );
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;

        send_packet(&mut in_tx, encode_data(1, b"request")).await;
        send_packet(&mut in_tx, encode_fin(1)).await;
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut received))
            .await
            .expect("upstream never saw the FIN")
            .unwrap();
        assert_eq!(received, b"request");

        upstream.write_all(b"response-after-fin").await.unwrap();
        expect_data(&mut out_rx, 1, b"response-after-fin").await;
        expect_quiet(&mut out_rx).await;

        upstream.shutdown().await.unwrap();
        assert_eq!(next_packet(&mut out_rx).await, fin(1));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::VOLUNTARY)
        );
        expect_quiet(&mut out_rx).await;

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn upstream_eof_sends_fin_and_client_keeps_writing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx(
            loopback_test_options(listener.local_addr().unwrap().port()),
            true,
        );
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;

        upstream.write_all(b"goodbye").await.unwrap();
        upstream.shutdown().await.unwrap();
        expect_data(&mut out_rx, 1, b"goodbye").await;
        assert_eq!(next_packet(&mut out_rx).await, fin(1));
        expect_quiet(&mut out_rx).await;

        send_packet(&mut in_tx, encode_data(1, b"written-after-remote-fin")).await;
        let mut received = [0u8; 24];
        timeout(Duration::from_secs(2), upstream.read_exact(&mut received))
            .await
            .expect("upstream never got the late write")
            .unwrap();
        assert_eq!(&received, b"written-after-remote-fin");

        send_packet(&mut in_tx, encode_fin(1)).await;
        let mut rest = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut rest))
            .await
            .expect("upstream never saw the FIN")
            .unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::VOLUNTARY)
        );
        expect_quiet(&mut out_rx).await;

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn data_or_fin_after_client_fin_closes_the_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx(
            loopback_test_options(listener.local_addr().unwrap().port()),
            true,
        );
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;

        let _first = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;
        send_packet(&mut in_tx, encode_fin(1)).await;
        send_packet(&mut in_tx, encode_data(1, b"late")).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::UNKNOWN)
        );

        let _second = open_tcp(&mut in_tx, &mut out_rx, &listener, 3).await;
        send_packet(&mut in_tx, encode_fin(3)).await;
        send_packet(&mut in_tx, encode_fin(3)).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(3, close_reason::UNKNOWN)
        );
        expect_quiet(&mut out_rx).await;
        assert!(!handle.is_finished());

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn without_negotiation_eof_closes_and_fin_is_a_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx(
            loopback_test_options(listener.local_addr().unwrap().port()),
            true,
        );
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        let server = v2_handshake(
            &mut in_tx,
            &mut out_rx,
            &[extension_id::STREAM_OPEN_CONFIRMATION],
        )
        .await;
        assert!(server.iter().any(|e| e.id == extension_id::TCP_HALF_CLOSE));

        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;
        upstream.write_all(b"last").await.unwrap();
        upstream.shutdown().await.unwrap();
        expect_data(&mut out_rx, 1, b"last").await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::VOLUNTARY)
        );

        let _second = open_tcp(&mut in_tx, &mut out_rx, &listener, 3).await;
        send_packet(&mut in_tx, encode_fin(3)).await;
        expect_protocol_violation(out_rx, handle, 3).await;
    }

    #[tokio::test]
    async fn fin_on_a_udp_stream_is_a_protocol_error() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx(
            loopback_test_options(socket.local_addr().unwrap().port()),
            true,
        );
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(
            &mut in_tx,
            &mut out_rx,
            &[extension_id::UDP, extension_id::TCP_HALF_CLOSE],
        )
        .await;
        send_packet(
            &mut in_tx,
            encode_connect(&ConnectPacket {
                stream_id: 1,
                stream_type: stream_type::UDP,
                port: socket.local_addr().unwrap().port(),
                hostname: "127.0.0.1".to_owned(),
            }),
        )
        .await;
        send_packet(&mut in_tx, encode_fin(1)).await;
        expect_protocol_violation(out_rx, handle, 1).await;
    }

    #[tokio::test]
    async fn fin_behind_a_full_write_queue_waits_and_takes_no_credit() {
        // The first chunk outgrows the socket buffers and blocks the writer,
        // and the rest fill its queue to capacity.
        const CHUNK: usize = 4 * 1024 * 1024;
        const CHUNKS: usize = 5;
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let mut opts = (*loopback_test_options(listener.local_addr().unwrap().port())).clone();
        opts.buffer_size = 8;
        opts.continue_threshold = CHUNKS as u64 + 1;
        opts.max_pending_packets_per_stream = CHUNKS as u64 - 1;
        opts.max_pending_bytes_per_stream = (CHUNK * CHUNKS) as u64;
        opts.max_binary_frame_bytes = (CHUNK * 2) as u64;
        let ctx = test_ctx(Arc::new(opts), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;

        let chunk = vec![b'x'; CHUNK];
        for _ in 0..CHUNKS {
            send_packet(&mut in_tx, encode_data(1, &chunk)).await;
        }
        send_packet(&mut in_tx, encode_fin(1)).await;
        expect_quiet(&mut out_rx).await;

        let mut received = Vec::new();
        timeout(Duration::from_secs(10), upstream.read_to_end(&mut received))
            .await
            .expect("upstream never saw the FIN")
            .unwrap();
        assert_eq!(received.len(), CHUNK * CHUNKS);

        upstream.shutdown().await.unwrap();
        assert_eq!(next_packet(&mut out_rx).await, fin(1));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::VOLUNTARY)
        );
        expect_quiet(&mut out_rx).await;

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    fn queue(in_tx: &fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>, packet: Bytes) {
        in_tx
            .unbounded_send(Ok(WispMessage::Binary(packet)))
            .unwrap();
    }

    fn tcp_connect(stream_id: u32, hostname: &str, port: u16) -> Bytes {
        encode_connect(&ConnectPacket {
            stream_id,
            stream_type: stream_type::TCP,
            port,
            hostname: hostname.to_owned(),
        })
    }

    #[tokio::test]
    async fn connection_close_reason_is_delivered() {
        // The CLOSE used to lose a race with the writer's cancellation on
        // every run, so repeat it.
        for _ in 0..20 {
            let mut options = (*loopback_test_options(6002)).clone();
            options.max_binary_packets_per_connection_per_minute = 2;
            let ctx = test_ctx(Arc::new(options), false);
            let (in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
            match next_packet(&mut out_rx).await {
                WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
                other => panic!("expected handshake CONTINUE, got {other:?}"),
            }
            for _ in 0..3 {
                queue(&in_tx, encode_data(1, b"x"));
            }
            assert_eq!(
                next_packet(&mut out_rx).await,
                close(0, close_reason::CONN_THROTTLED)
            );
            let _ = timeout(Duration::from_secs(2), handle).await;
        }
    }

    #[tokio::test]
    async fn protocol_violation_close_reason_is_delivered() {
        let ctx = test_ctx(loopback_test_options(6002), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[]).await;
        send_packet(&mut in_tx, encode_data(0, b"x")).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(0, close_reason::CLIENT_ERROR)
        );
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("connection must end")
            .unwrap();
        assert!(matches!(result, Err(ServerError::ProtocolViolation(_))));
    }

    #[tokio::test]
    async fn reused_stream_id_never_reaches_the_old_destination() {
        let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_port = old.local_addr().unwrap().port();
        let (new_port, echo) = echo_listener().await;
        let mut options = (*loopback_test_options(new_port)).clone();
        options.port_whitelist = Some(vec![old_port, new_port]);
        let ctx = test_ctx(Arc::new(options), false);
        let (in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }

        // All queued before the server runs, so the first stream's dial has
        // not completed when its ID is reused.
        queue(&in_tx, tcp_connect(5, "127.0.0.1", old_port));
        queue(&in_tx, encode_data(5, b"for-old"));
        queue(&in_tx, encode_close(5, close_reason::VOLUNTARY));
        queue(&in_tx, tcp_connect(5, "127.0.0.1", new_port));
        queue(&in_tx, encode_data(5, b"for-new"));

        // Echo of exactly the new stream's payload: nothing of the old
        // stream's reached it.
        expect_data(&mut out_rx, 5, b"for-new").await;

        // The old destination may have received what the client sent while
        // its stream was open, but never what was sent to the new one.
        let mut seen = Vec::new();
        if let Ok(Ok((mut sock, _))) = timeout(Duration::from_millis(300), old.accept()).await {
            let mut buf = [0u8; 64];
            while let Ok(Ok(n)) = timeout(Duration::from_millis(300), sock.read(&mut buf)).await {
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..n]);
            }
        }
        assert!(
            !String::from_utf8_lossy(&seen).contains("for-new"),
            "old destination received {seen:?}"
        );

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        echo.abort();
    }

    #[tokio::test]
    async fn closing_a_connecting_stream_aborts_its_dial() {
        // The echo listener serves one connection. Were the first stream's
        // dial left running after CLOSE it would take that connection, and
        // the second stream's would never be answered. The cap of one also
        // has to be free again by the second CONNECT.
        let mut options = (*loopback_test_options(6002)).clone();
        options.stream_limit_total = 1;
        options.port_whitelist = None;
        let ctx = test_ctx(Arc::new(options), false);
        let (in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        let (port, echo) = echo_listener().await;
        queue(&in_tx, tcp_connect(1, "127.0.0.1", port));
        queue(&in_tx, encode_close(1, close_reason::VOLUNTARY));
        queue(&in_tx, tcp_connect(2, "127.0.0.1", port));
        queue(&in_tx, encode_data(2, b"second"));
        expect_data(&mut out_rx, 2, b"second").await;
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        echo.abort();
    }

    #[tokio::test]
    async fn reused_udp_stream_id_reaches_the_new_flow() {
        let old = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (old_port, new_port) = (
            old.local_addr().unwrap().port(),
            new.local_addr().unwrap().port(),
        );
        let mut options = (*loopback_test_options(new_port)).clone();
        options.port_whitelist = Some(vec![old_port, new_port]);
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[extension_id::UDP]).await;

        let udp_connect = |port| {
            encode_connect(&ConnectPacket {
                stream_id: 7,
                stream_type: stream_type::UDP,
                port,
                hostname: "127.0.0.1".to_owned(),
            })
        };
        queue(&in_tx, udp_connect(old_port));
        queue(&in_tx, encode_close(7, close_reason::VOLUNTARY));
        queue(&in_tx, udp_connect(new_port));
        queue(&in_tx, encode_data(7, b"udp-new"));

        let mut buf = [0u8; 32];
        let (n, _) = timeout(Duration::from_secs(2), new.recv_from(&mut buf))
            .await
            .expect("new flow got no datagram")
            .unwrap();
        assert_eq!(&buf[..n], b"udp-new");

        // The first flow ending must not have unregistered the new one.
        tokio::time::sleep(Duration::from_millis(100)).await;
        queue(&in_tx, encode_data(7, b"second"));
        let (n, _) = timeout(Duration::from_secs(2), new.recv_from(&mut buf))
            .await
            .expect("new flow was black-holed")
            .unwrap();
        assert_eq!(&buf[..n], b"second");
        assert!(
            timeout(Duration::from_millis(200), old.recv_from(&mut buf))
                .await
                .map_or(true, |got| got.is_err() || &buf[..4] != b"udp-"),
            "old flow received the new flow's datagram"
        );

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    fn udp_connect(stream_id: u32, hostname: &str, port: u16) -> Bytes {
        encode_connect(&ConnectPacket {
            stream_id,
            stream_type: stream_type::UDP,
            port,
            hostname: hostname.to_owned(),
        })
    }

    /// Runs one UDP open against a local socket and returns the first packet
    /// the server sends for that stream, plus whether a datagram arrived.
    async fn udp_open_outcome(
        edit: impl FnOnce(&mut WispServerOptions, u16),
    ) -> (WispPacket, bool) {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let mut options = (*loopback_test_options(port)).clone();
        edit(&mut options, port);
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[extension_id::UDP]).await;
        queue(&in_tx, udp_connect(7, "127.0.0.1", port));
        queue(&in_tx, encode_data(7, b"leak"));
        let first = next_packet(&mut out_rx).await;
        let mut buf = [0u8; 16];
        let arrived = timeout(Duration::from_millis(300), target.recv_from(&mut buf))
            .await
            .is_ok_and(|got| got.is_ok());
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        (first, arrived)
    }

    #[tokio::test]
    async fn udp_is_refused_where_tcp_must_be_proxied() {
        let (first, arrived) = udp_open_outcome(|o, _| o.force_proxy = true).await;
        assert_eq!(first, close(7, close_reason::HOST_BLOCKED));
        assert!(!arrived, "no datagram may leave from the server's address");
        let (first, arrived) = udp_open_outcome(|_, _| {}).await;
        assert!(matches!(first, WispPacket::Continue(_)), "got {first:?}");
        assert!(arrived);
    }

    #[tokio::test]
    async fn udp_port_whitelist_limits_udp_destinations() {
        let (first, arrived) =
            udp_open_outcome(|o, port| o.udp_port_whitelist = Some(vec![port.wrapping_add(1)]))
                .await;
        assert_eq!(first, close(7, close_reason::HOST_BLOCKED));
        assert!(!arrived);
        let (first, arrived) =
            udp_open_outcome(|o, port| o.udp_port_whitelist = Some(vec![port])).await;
        assert!(matches!(first, WispPacket::Continue(_)), "got {first:?}");
        assert!(arrived);
    }

    #[tokio::test]
    async fn udp_opens_are_rate_limited_like_tcp() {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let mut options = (*loopback_test_options(port)).clone();
        options.max_tcp_stream_opens_per_connection_per_minute = 1;
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[extension_id::UDP]).await;
        queue(&in_tx, udp_connect(7, "127.0.0.1", port));
        assert!(matches!(
            next_packet(&mut out_rx).await,
            WispPacket::Continue(_)
        ));
        queue(&in_tx, udp_connect(9, "127.0.0.1", port));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(9, close_reason::CONN_THROTTLED)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn a_refused_host_costs_no_dns_token() {
        let mut options = (*loopback_test_options(443)).clone();
        options.port_whitelist = Some(vec![443]);
        options.domain_blacklist = Some(vec!["blocked.example".to_owned()]);
        options.max_dns_resolutions_per_ip_per_minute = 1;
        // Bounds the lookup of the allowed name well inside next_packet's wait.
        options.connect_timeout_ms = Some(500);
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[]).await;
        // Refused names, in any spelling, are closed as blocked and do not
        // spend the single DNS token.
        for (id, host) in [
            (3, "blocked.example"),
            (5, "BLOCKED.example."),
            (7, "16843009"),
        ] {
            queue(&in_tx, tcp_connect(id, host, 443));
            assert_eq!(
                next_packet(&mut out_rx).await,
                close(id, close_reason::HOST_BLOCKED)
            );
        }
        // The token is still there for an allowed name (`.invalid` never
        // resolves, so the stream then fails, but not as throttled).
        queue(&in_tx, tcp_connect(9, "nothing.invalid", 443));
        assert_ne!(
            next_packet(&mut out_rx).await,
            close(9, close_reason::CONN_THROTTLED)
        );
        queue(&in_tx, tcp_connect(11, "other.invalid", 443));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(11, close_reason::CONN_THROTTLED)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    fn inspecting_options(port: u16, timeout_ms: u64) -> Arc<WispServerOptions> {
        let mut options = (*loopback_test_options(port)).clone();
        options.protocol_inspection = true;
        options.protocol_inspection_timeout_ms = Some(timeout_ms);
        Arc::new(options)
    }

    #[tokio::test]
    async fn server_first_output_is_held_until_the_client_is_classified() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"SSH-2.0-banner\r\n").await.unwrap();
            let mut request = vec![0u8; 256];
            let n = sock.read(&mut request).await.unwrap();
            request.truncate(n);
            request
        });
        let ctx = test_ctx(inspecting_options(port, 5_000), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        // The banner is waiting on the socket, but nothing is forwarded while
        // the client has sent nothing to classify.
        expect_quiet(&mut out_rx).await;

        let request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        send_packet(&mut in_tx, encode_data(1, request)).await;
        expect_data(&mut out_rx, 1, b"SSH-2.0-banner\r\n").await;
        assert_eq!(upstream.await.unwrap(), request);

        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn host_rule_destination_speaks_first_through_inspection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"VT01-challenge").await.unwrap();
            let mut reply = vec![0u8; 64];
            let n = sock.read(&mut reply).await.unwrap();
            reply.truncate(n);
            reply
        });
        // Inspection is on and the port is outside port_whitelist; only an
        // address-range rule admits it, so it carries any protocol.
        let mut options = (*inspecting_options(port, 5_000)).clone();
        options.allow_direct_ip = false;
        options.port_whitelist = Some(vec![80, 443]);
        options.host_port_whitelist = Some(vec![wisp_config::HostPortRule {
            host: "127.0.0.0/8".to_owned(),
            port,
        }]);
        let ctx = test_ctx(Arc::new(options), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        expect_data(&mut out_rx, 1, b"VT01-challenge").await;
        send_packet(&mut in_tx, encode_data(1, b"\x00\x01binary")).await;
        assert_eq!(upstream.await.unwrap(), b"\x00\x01binary");
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn open_confirmation_precedes_upstream_first_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"hello-first").await.unwrap();
            sock
        });
        let ctx = test_ctx(loopback_test_options(port), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) if c.stream_id == 1 => {}
            other => panic!("expected open confirmation first, got {other:?}"),
        }
        expect_data(&mut out_rx, 1, b"hello-first").await;
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        let _ = upstream.await;
    }

    #[tokio::test]
    async fn silent_stream_hits_the_inspection_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ctx = test_ctx(inspecting_options(port, 200), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::TRANSFER_TIMEOUT)
        );
        // A dripping client is bounded the same way: bytes that never form a
        // request do not postpone the deadline.
        send_packet(&mut in_tx, tcp_connect(3, "127.0.0.1", port)).await;
        send_packet(&mut in_tx, encode_data(3, b"GET / HTTP/1.1\r\n")).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(3, close_reason::TRANSFER_TIMEOUT)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn connect_method_is_blocked_on_a_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ctx = test_ctx(inspecting_options(port, 5_000), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        send_packet(
            &mut in_tx,
            encode_data(
                1,
                b"CONNECT evil.example:22 HTTP/1.1\r\nHost: evil.example:22\r\n\r\n",
            ),
        )
        .await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::HOST_BLOCKED)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn host_header_must_name_the_connect_hostname() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // What each of the two connections sent before it ended.
        let upstream = tokio::spawn(async move {
            let mut received = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut request = vec![0u8; 256];
                let n = sock.read(&mut request).await.unwrap();
                request.truncate(n);
                received.push(request);
            }
            received
        });
        let ctx = test_ctx(inspecting_options(port, 5_000), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        // Fronting: the stream was opened to localhost but speaks for another host.
        send_packet(&mut in_tx, tcp_connect(1, "localhost", port)).await;
        send_packet(
            &mut in_tx,
            encode_data(1, b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
        )
        .await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::HOST_BLOCKED)
        );

        let request = format!("GET / HTTP/1.1\r\nHost: LOCALHOST.:{port}\r\n\r\n");
        send_packet(&mut in_tx, tcp_connect(3, "localhost", port)).await;
        send_packet(&mut in_tx, encode_data(3, request.as_bytes())).await;
        let received = upstream.await.unwrap();
        assert!(received[0].is_empty(), "blocked stream leaked bytes");
        assert_eq!(received[1], request.as_bytes());
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn control_messages_are_limited_per_ip_across_connections() {
        let mut options = (*loopback_test_options(6002)).clone();
        options.max_control_messages_per_ip_per_minute = 2;
        options.max_control_messages_per_connection_per_minute = UNLIMITED;
        let options = Arc::new(options);
        let server_options = Arc::new(ServerOptions::from_wisp(&options, true));
        let template = crate::ProxyControllerTemplate::new(crate::proxy_control::test_plugin());
        let dos = Arc::new(DosGuard::new());
        let connect = || {
            let ctx = ServerContext::new(
                "198.51.100.7".to_owned(),
                None,
                options.clone(),
                server_options.clone(),
                Some(template.spawn(server_options.proxy_control_limits(), None)),
                true,
                dos.clone(),
            );
            spawn_serve(ctx)
        };
        let list = || WispMessage::Text(r#"{"type":"proxy_list_providers"}"#.to_owned());

        let (mut first_tx, mut first_rx, first) = connect().await;
        v2_handshake(
            &mut first_tx,
            &mut first_rx,
            &[extension_id::WISP_PROXY_CONTROL],
        )
        .await;
        for _ in 0..2 {
            first_tx.send(Ok(list())).await.unwrap();
            match timeout(Duration::from_secs(2), first_rx.next()).await {
                Ok(Some(WispMessage::Text(reply))) => assert!(reply.contains("providers")),
                other => panic!("expected a control reply, got {other:?}"),
            }
        }

        // A second connection from the same IP finds the budget spent, though
        // its own per-connection limit is off.
        let (mut second_tx, mut second_rx, second) = connect().await;
        v2_handshake(
            &mut second_tx,
            &mut second_rx,
            &[extension_id::WISP_PROXY_CONTROL],
        )
        .await;
        second_tx.send(Ok(list())).await.unwrap();
        loop {
            let msg = timeout(Duration::from_secs(2), second_rx.next())
                .await
                .expect("second connection was never throttled")
                .expect("second connection closed without a reason");
            if let WispMessage::Binary(frame) = msg {
                assert_eq!(
                    parse_packet(frame).unwrap(),
                    close(0, close_reason::CONN_THROTTLED)
                );
                break;
            }
        }
        drop(first_tx);
        drop(second_tx);
        let _ = timeout(Duration::from_secs(2), first).await;
        let _ = timeout(Duration::from_secs(2), second).await;
    }

    /// Accepts every connection and never reads from it.
    async fn stalled_upstream() -> (u16, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(64).unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn many_streams_stay_within_the_connection_upload_budget() {
        const BUDGET: usize = 512 * 1024;
        const CHUNK: usize = 32 * 1024;
        let (port, upstream) = stalled_upstream().await;
        let mut options = (*loopback_test_options(port)).clone();
        options.max_ingress_bytes_per_connection = BUDGET as u64;
        let ctx = test_ctx(Arc::new(options), false);
        let ingress = ctx.ingress.clone();
        let (in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }

        // Eight streams, each well inside its credit, together offer 16 MiB
        // to upstreams that take nothing past their socket buffers.
        let chunk = vec![b'x'; CHUNK];
        for stream_id in 1..=8 {
            queue(&in_tx, tcp_connect(stream_id, "127.0.0.1", port));
        }
        for _ in 0..64 {
            for stream_id in 1..=8 {
                queue(&in_tx, encode_data(stream_id, &chunk));
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let held = ingress.connection_used();
        assert!(held >= BUDGET / 2, "the budget was never reached: {held}");
        assert!(
            held < BUDGET + CHUNK,
            "held {held} bytes, past the {BUDGET} byte budget"
        );
        // Backpressure, not a close.
        expect_quiet(&mut out_rx).await;
        assert!(!handle.is_finished());

        upstream.abort();
        drop(in_tx);
        let _ = timeout(Duration::from_secs(5), handle).await;
        assert_eq!(ingress.connection_used(), 0, "teardown releases every byte");
    }

    #[tokio::test]
    async fn credit_compliant_client_is_paced_not_closed() {
        const CHUNK: usize = 8 * 1024;
        const PACKETS: usize = 512;
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let mut options = (*loopback_test_options(listener.local_addr().unwrap().port())).clone();
        options.buffer_size = 64;
        options.continue_threshold = 32;
        options.max_pending_packets_per_stream = 128;
        options.max_pending_bytes_per_stream = 128 * 1024;
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;
        // A slow upstream: small reads with a pause between them.
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let mut total = 0;
            loop {
                match upstream.read(&mut buf).await {
                    Ok(0) | Err(_) => break total,
                    Ok(n) => {
                        total += n;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            }
        });

        // The client sends only while it holds credit, as the protocol asks.
        let chunk = vec![b'x'; CHUNK];
        let mut credit = 64u32;
        let mut sent = 0;
        let on_packet = |packet: WispPacket, credit: &mut u32| match packet {
            WispPacket::Continue(c) if c.stream_id == 1 => *credit = c.remaining,
            WispPacket::Close(c) => panic!("compliant client closed with reason {:#x}", c.reason),
            other => panic!("unexpected packet {other:?}"),
        };
        while sent < PACKETS {
            while let Ok(WispMessage::Binary(frame)) = out_rx.try_recv() {
                on_packet(parse_packet(frame).unwrap(), &mut credit);
            }
            if credit == 0 {
                let packet = timeout(Duration::from_secs(5), next_packet(&mut out_rx))
                    .await
                    .expect("credit never came back");
                on_packet(packet, &mut credit);
                continue;
            }
            send_packet(&mut in_tx, encode_data(1, &chunk)).await;
            credit -= 1;
            sent += 1;
        }
        send_packet(&mut in_tx, encode_fin(1)).await;
        let total = timeout(Duration::from_secs(10), reader)
            .await
            .expect("upstream never finished")
            .unwrap();
        assert_eq!(total, CHUNK * PACKETS);
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    /// Bytes `offset..offset + len` of a counting sequence that differs per
    /// stream, so a lost, repeated or reordered payload shows.
    fn counting_bytes(stream: usize, offset: usize, len: usize) -> Vec<u8> {
        (offset..offset + len)
            .map(|i| ((i + stream * 97) % 251) as u8)
            .collect()
    }

    #[tokio::test]
    async fn coalesced_bursts_reach_stalled_upstreams_whole_and_in_order() {
        // Each burst outgrows the socket buffers, so a batch is cut short,
        // often partway through a payload, and handed to a queued writer.
        const CHUNK: usize = 16 * 1024;
        const WINDOW: usize = 32;
        const TOTAL: usize = WINDOW * 4;
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(2).unwrap();
        let mut options = (*loopback_test_options(listener.local_addr().unwrap().port())).clone();
        options.buffer_size = WINDOW as u64;
        options.continue_threshold = (WINDOW / 2) as u64;
        options.max_pending_packets_per_stream = (WINDOW * 2) as u64;
        options.max_pending_bytes_per_stream = (CHUNK * WINDOW * 2) as u64;
        let ctx = test_ctx(Arc::new(options), true);
        let ingress = ctx.ingress.clone();
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        let upstreams = [
            open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await,
            open_tcp(&mut in_tx, &mut out_rx, &listener, 2).await,
        ];
        // The upstreams take nothing at first, then read to the FIN.
        let readers = upstreams.map(|mut upstream| {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut received = Vec::new();
                upstream.read_to_end(&mut received).await.map(|_| received)
            })
        });

        // The client spends all its credit at once with the two streams
        // interleaved, so the server finds the payloads queued together.
        // The last burst ends with the FINs, which must not overtake it.
        let mut credit = [WINDOW as u32; 2];
        let mut sent = [0usize; 2];
        let on_packet = |packet: WispPacket, credit: &mut [u32; 2]| match packet {
            WispPacket::Continue(c) if c.stream_id == 1 || c.stream_id == 2 => {
                credit[c.stream_id as usize - 1] = c.remaining;
            }
            other => panic!("unexpected packet {other:?}"),
        };
        while sent != [TOTAL; 2] {
            while let Ok(WispMessage::Binary(frame)) = out_rx.try_recv() {
                on_packet(parse_packet(frame).unwrap(), &mut credit);
            }
            let burst = [0, 1].map(|s| (credit[s] as usize).min(TOTAL - sent[s]));
            if burst == [0, 0] {
                let packet = timeout(Duration::from_secs(5), next_packet(&mut out_rx))
                    .await
                    .expect("credit never came back");
                on_packet(packet, &mut credit);
                continue;
            }
            for k in 0..burst[0].max(burst[1]) {
                for s in 0..2 {
                    if k < burst[s] {
                        let payload = counting_bytes(s, sent[s] * CHUNK, CHUNK);
                        queue(&in_tx, encode_data(s as u32 + 1, &payload));
                        sent[s] += 1;
                        credit[s] -= 1;
                    }
                }
            }
        }
        queue(&in_tx, encode_fin(1));
        queue(&in_tx, encode_fin(2));

        for (s, reader) in readers.into_iter().enumerate() {
            let received = timeout(Duration::from_secs(10), reader)
                .await
                .expect("upstream never saw the FIN")
                .unwrap()
                .unwrap();
            let expected = counting_bytes(s, 0, TOTAL * CHUNK);
            assert_eq!(received.len(), expected.len(), "stream {} length", s + 1);
            let first_wrong = received.iter().zip(&expected).position(|(a, b)| a != b);
            assert_eq!(first_wrong, None, "stream {} bytes out of order", s + 1);
        }
        // Written payloads give back every byte they held.
        let released = timeout(Duration::from_secs(2), async {
            while ingress.connection_used() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "{} bytes still held",
            ingress.connection_used()
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn upload_to_a_quiet_upstream_is_not_cut() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut options = (*loopback_test_options(port)).clone();
        options.stream_idle_timeout_ms = Some(300);
        let ctx = test_ctx(Arc::new(options), false);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tcp_connect(1, "127.0.0.1", port)).await;
        let (mut upstream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("upstream accept timed out")
            .unwrap();
        // The upstream only listens; the client keeps sending for four idle
        // windows.
        for _ in 0..12 {
            send_packet(&mut in_tx, encode_data(1, b"tick")).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(msg) = out_rx.try_recv() {
                panic!("upload was interrupted by {msg:?}");
            }
        }
        let mut received = vec![0u8; 48];
        timeout(Duration::from_secs(2), upstream.read_exact(&mut received))
            .await
            .expect("upstream missed the upload")
            .unwrap();
        assert_eq!(received, b"tick".repeat(12));
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn idle_connection_without_streams_closes() {
        let mut options = (*loopback_test_options(6002)).clone();
        options.idle_timeout_ms = Some(300);
        let ctx = test_ctx(Arc::new(options), true);
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake(&mut in_tx, &mut out_rx, &[]).await;
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("an idle connection was never closed")
            .unwrap();
        assert!(result.is_ok(), "{result:?}");
        drop(in_tx);
    }

    #[tokio::test]
    async fn v1_client_must_send_a_first_frame_in_time() {
        let mut options = (*loopback_test_options(6002)).clone();
        options.handshake_timeout_ms = Some(200);
        options.idle_timeout_ms = Some(60_000);
        let ctx = test_ctx(Arc::new(options), false);
        let (in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        timeout(Duration::from_secs(2), handle)
            .await
            .expect("a silent v1 client was never closed")
            .unwrap()
            .unwrap();
        drop(in_tx);
    }

    /// A client transport that never accepts a frame, like a peer that has
    /// stopped reading with its window full.
    struct StalledSink;

    impl Sink<WispMessage> for StalledSink {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            _item: WispMessage,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn client_that_stops_reading_is_dropped() {
        let mut options = (*loopback_test_options(6002)).clone();
        options.idle_timeout_ms = Some(300);
        let ctx = test_ctx(Arc::new(options), false);
        let (in_tx, in_rx) = fmpsc::unbounded::<Result<WispMessage, std::io::Error>>();
        let handle = tokio::spawn(serve_connection(StalledSink, in_rx, ctx));
        let result = timeout(Duration::from_secs(3), handle)
            .await
            .expect("a client that never reads was never dropped")
            .unwrap();
        assert!(result.is_err(), "{result:?}");
        drop(in_tx);
    }

    #[test]
    fn connect_error_is_typed_not_string() {
        let err = ConnectError::NoAddresses("example.test".to_owned());
        assert!(matches!(err, ConnectError::NoAddresses(_)));
        let policy = HostPolicy::from_options(&WispServerOptions::default());
        let _ = policy;
    }

    // IP tunnels (extension 0xF3), in the style of the half-close tests.

    use std::net::IpAddr;
    use wisp_config::IpTunnelOptions;
    use wisp_ip::capsule::{error_code, want};
    use wisp_ip::{encode_capsules, parse_capsules, Capsule};
    use wisp_tun::icmp::build_udp;
    use wisp_tun::memory::{MemoryBackend, MemoryNetwork};
    use wisp_tun::TunnelConfig;
    use wisp_wisp::encode_tunnel;

    const CLIENT: &str = "192.168.1.100";
    const PUBLIC: &str = "93.184.216.34";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn tunnel_service(
        edit: impl FnOnce(&mut IpTunnelOptions),
    ) -> (
        Arc<TunnelService>,
        tokio::sync::mpsc::UnboundedReceiver<MemoryNetwork>,
    ) {
        let mut o = IpTunnelOptions {
            enabled: true,
            ..IpTunnelOptions::default()
        };
        edit(&mut o);
        let cfg = TunnelConfig::from_options(&o, &WispServerOptions::default()).unwrap();
        let (backend, nets) = MemoryBackend::new();
        (
            TunnelService::new(cfg, backend, Arc::new(DosGuard::new())),
            nets,
        )
    }

    /// Options whose destination policy is the default one, with `port`.
    fn public_options(port: u16) -> Arc<WispServerOptions> {
        let mut o = (*loopback_test_options(port)).clone();
        o.allow_private_ips = false;
        o.allow_loopback_ips = false;
        Arc::new(o)
    }

    fn tunnel_entry(version: u8, magic: &[u8; 4]) -> ExtensionEntry {
        let mut payload = magic.to_vec();
        payload.push(version);
        payload.extend_from_slice(&0x3fu16.to_le_bytes());
        ExtensionEntry {
            id: extension_id::IP_TUNNEL,
            payload: Bytes::from(payload),
        }
    }

    /// Runs the v2 handshake offering `ids` with empty payloads plus the
    /// tunnel entry, and returns the server's extensions.
    async fn v2_handshake_tunnel(
        in_tx: &mut fmpsc::UnboundedSender<Result<WispMessage, std::io::Error>>,
        out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>,
        ids: &[u8],
    ) -> Vec<ExtensionEntry> {
        let server = match next_packet(out_rx).await {
            WispPacket::Info(info) => parse_extensions(info.extensions).unwrap(),
            other => panic!("v2 must start with INFO, got {other:?}"),
        };
        let mut offered: Vec<ExtensionEntry> = ids
            .iter()
            .map(|&id| ExtensionEntry {
                id,
                payload: Bytes::new(),
            })
            .collect();
        offered.push(tunnel_entry(1, b"WIPT"));
        send_packet(in_tx, encode_info(2, 0, &offered)).await;
        match next_packet(out_rx).await {
            WispPacket::Continue(c) if c.stream_id == 0 => {}
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        server
    }

    fn tunnel_open(stream_id: u32, wanted: u16) -> Bytes {
        encode_tunnel(
            stream_id,
            &encode_capsules(&[Capsule::Open { want: wanted }]),
        )
    }

    async fn expect_tunnel(
        out_rx: &mut fmpsc::UnboundedReceiver<WispMessage>,
        stream_id: u32,
    ) -> Vec<Capsule> {
        match next_packet(out_rx).await {
            WispPacket::Tunnel(t) if t.stream_id == stream_id => {
                parse_capsules(&t.capsules).unwrap()
            }
            other => panic!("expected TUNNEL on {stream_id}, got {other:?}"),
        }
    }

    fn resume_token(capsules: &[Capsule]) -> wisp_ip::ResumeToken {
        capsules
            .iter()
            .find_map(|c| match c {
                Capsule::ResumeToken { token, .. } => Some(*token),
                _ => None,
            })
            .expect("a resume token")
    }

    #[test]
    fn ip_tunnel_negotiates_only_with_the_magic_and_a_version_in_range() {
        let opts = ServerOptions::from_wisp(&WispServerOptions::default(), false);
        let info = ServerInfo::v1(0x33, 1, 1500, 1500);
        let WispPacket::Info(pkt) =
            parse_packet(build_server_info(&opts, false, Some(&info))).unwrap()
        else {
            panic!("server INFO must be INFO");
        };
        let entry = parse_extensions(pkt.extensions)
            .unwrap()
            .into_iter()
            .find(|e| e.id == extension_id::IP_TUNNEL)
            .expect("advertised");
        assert_eq!(&entry.payload[..4], b"WIPT");
        assert_eq!(ServerInfo::parse(&entry.payload).unwrap(), info);
        let WispPacket::Info(pkt) = parse_packet(build_server_info(&opts, false, None)).unwrap()
        else {
            panic!("server INFO must be INFO");
        };
        assert!(
            !parse_extensions(pkt.extensions)
                .unwrap()
                .iter()
                .any(|e| e.id == extension_id::IP_TUNNEL),
            "not advertised without a tunnel engine"
        );

        let neg = |entries| intersect_extensions(&opts, false, Some(&info), entries).ip_tunnel;
        assert_eq!(neg(vec![tunnel_entry(1, b"WIPT")]).unwrap().flags, 0x33);
        assert!(neg(vec![tunnel_entry(1, b"WIPX")]).is_none(), "wrong magic");
        assert!(
            neg(vec![tunnel_entry(2, b"WIPT")]).is_none(),
            "version out of range"
        );
        assert!(
            neg(vec![tunnel_entry(0, b"WIPT")]).is_none(),
            "version out of range"
        );
        assert!(neg(Vec::new()).is_none(), "client without the extension");
        assert!(
            intersect_extensions(&opts, false, None, vec![tunnel_entry(1, b"WIPT")])
                .ip_tunnel
                .is_none(),
            "server without the extension"
        );
    }

    #[tokio::test]
    async fn tunnel_before_negotiation_is_a_protocol_error() {
        let (svc, _nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        let server = v2_handshake(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        assert!(server.iter().any(|e| e.id == extension_id::IP_TUNNEL));
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        expect_protocol_violation(out_rx, handle, 5).await;
    }

    #[tokio::test]
    async fn tunnel_on_a_v1_connection_is_a_protocol_error() {
        let (svc, _nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), false).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        match next_packet(&mut out_rx).await {
            WispPacket::Continue(c) => assert_eq!(c.stream_id, 0),
            other => panic!("expected handshake CONTINUE, got {other:?}"),
        }
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        expect_protocol_violation(out_rx, handle, 5).await;
    }

    #[tokio::test]
    async fn tunnel_data_takes_no_credit_and_draws_no_continue() {
        let (svc, mut nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        let confirmation = expect_tunnel(&mut out_rx, 5).await;
        assert!(matches!(
            &confirmation[0],
            Capsule::AddressAssign(a) if a[0].prefix.addr() == ip(CLIENT) && a[0].prefix.len() == 24
        ));
        assert!(confirmation.iter().any(
            |c| matches!(c, Capsule::Link(l) if l.link_mtu == 1500 && l.max_datagram_payload == 0)
        ));
        let mut net = nets.recv().await.unwrap();

        // Far more packets than the connection's CONTINUE window.
        let packet = build_udp(ip(CLIENT), 4000, ip(PUBLIC), 443, b"x");
        for _ in 0..300 {
            send_packet(&mut in_tx, encode_data(5, &packet)).await;
        }
        for _ in 0..300 {
            let got = timeout(Duration::from_secs(2), net.from_tunnel.recv())
                .await
                .expect("packet timed out")
                .unwrap();
            assert_eq!(&got[..], &packet[..]);
        }
        expect_quiet(&mut out_rx).await;

        let reply = build_udp(ip(PUBLIC), 443, ip(CLIENT), 4000, b"y");
        net.to_tunnel
            .send(Bytes::from(reply.clone()))
            .await
            .unwrap();
        match next_packet(&mut out_rx).await {
            WispPacket::Data(d) => {
                assert_eq!(d.stream_id, 5);
                assert_eq!(&d.payload[..], &reply[..]);
            }
            other => panic!("expected the reply as DATA, got {other:?}"),
        }
        expect_quiet(&mut out_rx).await;
        assert!(!handle.is_finished());
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn fin_on_a_tunnel_is_a_protocol_error() {
        let (svc, _nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        expect_tunnel(&mut out_rx, 5).await;
        send_packet(&mut in_tx, encode_fin(5)).await;
        expect_protocol_violation(out_rx, handle, 5).await;
    }

    #[tokio::test]
    async fn streams_beside_a_tunnel_behave_as_before() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (svc, _nets) = tunnel_service(|_| {});
        let ctx = test_ctx(loopback_test_options(port), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, HALF_CLOSE).await;
        send_packet(&mut in_tx, tunnel_open(3, want::IPV4)).await;
        expect_tunnel(&mut out_rx, 3).await;

        let mut upstream = open_tcp(&mut in_tx, &mut out_rx, &listener, 1).await;
        send_packet(&mut in_tx, encode_data(1, b"request")).await;
        send_packet(&mut in_tx, encode_fin(1)).await;
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), upstream.read_to_end(&mut received))
            .await
            .expect("upstream never saw the FIN")
            .unwrap();
        assert_eq!(received, b"request");
        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();
        expect_data(&mut out_rx, 1, b"response").await;
        assert_eq!(next_packet(&mut out_rx).await, fin(1));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(1, close_reason::VOLUNTARY)
        );

        // A CONNECT on the tunnel's stream id collides.
        send_packet(&mut in_tx, tcp_connect(3, "127.0.0.1", port)).await;
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("connection must end")
            .unwrap();
        assert!(matches!(result, Err(ServerError::StreamCollision(3))));
    }

    #[tokio::test]
    async fn close_ends_a_tunnel_and_bad_capsules_close_with_invalid_info() {
        let (svc, mut nets) = tunnel_service(|o| o.max_tunnels_per_connection = 4);
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        expect_tunnel(&mut out_rx, 5).await;
        let net = nets.recv().await.unwrap();
        send_packet(&mut in_tx, encode_close(5, close_reason::VOLUNTARY)).await;
        timeout(Duration::from_secs(2), net.torn_down())
            .await
            .expect("CLOSE tears the tunnel's network down");

        // The first capsule is not OPEN.
        send_packet(
            &mut in_tx,
            encode_tunnel(7, &encode_capsules(&[Capsule::Resume { token: [1; 32] }])),
        )
        .await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(7, close_reason::INVALID_INFO)
        );
        // An unknown capsule type with bit 15 clear.
        let mut bad = encode_capsules(&[Capsule::Open { want: want::IPV4 }]);
        bad.extend_from_slice(&[0x23, 0x01, 0x00, 0x00]);
        send_packet(&mut in_tx, encode_tunnel(9, &bad)).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(9, close_reason::INVALID_INFO)
        );
        // An unknown capsule type with bit 15 set is ignored.
        let mut optional = encode_capsules(&[Capsule::Open { want: want::IPV4 }]);
        optional.extend_from_slice(&[0x23, 0x81, 0x00, 0x00]);
        send_packet(&mut in_tx, encode_tunnel(11, &optional)).await;
        expect_tunnel(&mut out_rx, 11).await;
        expect_quiet(&mut out_rx).await;
        assert!(!handle.is_finished());
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn refused_opens_close_with_their_reasons() {
        let (svc, _nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc.clone()));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        // No IPv6 is offered.
        send_packet(&mut in_tx, tunnel_open(3, want::IPV6)).await;
        assert!(matches!(
            expect_tunnel(&mut out_rx, 3).await[..],
            [Capsule::Error {
                code: error_code::FAMILY_NOT_OFFERED,
                ..
            }]
        ));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(3, close_reason::INVALID_INFO)
        );
        // One tunnel per connection.
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        expect_tunnel(&mut out_rx, 5).await;
        send_packet(&mut in_tx, tunnel_open(7, want::IPV4)).await;
        assert!(matches!(
            expect_tunnel(&mut out_rx, 7).await[..],
            [Capsule::Error {
                code: error_code::TOO_MANY_TUNNELS,
                ..
            }]
        ));
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(7, close_reason::CONN_THROTTLED)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;

        // A credential that may not open tunnels.
        let mut blocked = (*public_options(443)).clone();
        blocked.allow_ip_tunnel = false;
        let ctx = test_ctx(Arc::new(blocked), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        assert_eq!(
            next_packet(&mut out_rx).await,
            close(5, close_reason::HOST_BLOCKED)
        );
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn a_dropped_connection_leaves_its_tunnel_to_resume() {
        let (svc, mut nets) = tunnel_service(|_| {});
        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc.clone()));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        send_packet(&mut in_tx, tunnel_open(5, want::IPV4)).await;
        let token = resume_token(&expect_tunnel(&mut out_rx, 5).await);
        let mut net = nets.recv().await.unwrap();
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
        assert!(!net.is_torn_down());

        let ctx = test_ctx(public_options(443), true).with_tunnels(Some(svc));
        let (mut in_tx, mut out_rx, handle) = spawn_serve(ctx).await;
        v2_handshake_tunnel(&mut in_tx, &mut out_rx, &[]).await;
        let resume = encode_capsules(&[
            Capsule::Open { want: want::IPV4 },
            Capsule::Resume { token },
        ]);
        send_packet(&mut in_tx, encode_tunnel(1, &resume)).await;
        let confirmation = expect_tunnel(&mut out_rx, 1).await;
        assert_ne!(resume_token(&confirmation), token, "a fresh token");
        assert!(
            !confirmation
                .iter()
                .any(|c| matches!(c, Capsule::Error { .. })),
            "resumed, not a new tunnel"
        );
        assert!(nets.try_recv().is_err(), "the same network");
        let packet = build_udp(ip(CLIENT), 4000, ip(PUBLIC), 443, b"again");
        send_packet(&mut in_tx, encode_data(1, &packet)).await;
        let got = timeout(Duration::from_secs(2), net.from_tunnel.recv())
            .await
            .expect("packet timed out")
            .unwrap();
        assert_eq!(&got[..], &packet[..]);
        drop(in_tx);
        let _ = timeout(Duration::from_secs(2), handle).await;
    }
}

mod stream_unit_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use bytes::{Bytes, BytesMut};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::Duration;
    use wisp_config::WispServerOptions;
    use wisp_dos::UNLIMITED;
    use wisp_proxy::{dial_tcp_addrs, interleave_families, HostPolicy, ProxyError};
    use wisp_wisp::{encode_data, parse_packet, write_data_header, WispPacket, PACKET_HEADER_LEN};

    use crate::budget::Budgets;
    use crate::dial::{connect_checked_tcp, TCP_SOCKET_BUF};
    use crate::stream::{HeldBytes, StreamFlow, StreamTable, TcpStreamSlot};

    #[test]
    fn in_place_header_roundtrips_like_encode_data() {
        let payload = b"relay-payload";
        let mut buf = BytesMut::with_capacity(PACKET_HEADER_LEN + payload.len());
        buf.resize(PACKET_HEADER_LEN, 0);
        buf.extend_from_slice(payload);
        write_data_header(42, &mut buf);
        match parse_packet(buf.freeze()).unwrap() {
            WispPacket::Data(d) => {
                assert_eq!(d.stream_id, 42);
                assert_eq!(&d.payload[..], payload);
            }
            other => panic!("got {other:?}"),
        }
        assert_eq!(
            encode_data(42, payload),
            encode_data_via_header(42, payload)
        );
    }

    fn encode_data_via_header(stream_id: u32, payload: &[u8]) -> Bytes {
        let mut buf = BytesMut::with_capacity(PACKET_HEADER_LEN + payload.len());
        buf.resize(PACKET_HEADER_LEN, 0);
        buf.extend_from_slice(payload);
        write_data_header(stream_id, &mut buf);
        buf.freeze()
    }

    #[test]
    fn unlimited_tcp_limits_are_inactive() {
        let opts = WispServerOptions {
            max_tcp_bytes_per_connection_per_second: UNLIMITED,
            max_tcp_bytes_per_ip_per_second: UNLIMITED,
            ..WispServerOptions::default()
        };
        assert!(!wisp_dos::tcp_byte_limits_active(&opts));
    }

    #[test]
    fn finite_tcp_limit_is_active() {
        let opts = WispServerOptions {
            max_tcp_bytes_per_connection_per_second: 1024,
            max_tcp_bytes_per_ip_per_second: UNLIMITED,
            ..WispServerOptions::default()
        };
        assert!(wisp_dos::tcp_byte_limits_active(&opts));
    }

    #[test]
    fn stream_table_handles_sparse_ids() {
        let mut t = StreamTable::new();
        t.insert(1, TcpStreamSlot::connecting());
        t.insert(2, TcpStreamSlot::connecting());
        assert!(t.get_mut(2).is_some());
        assert!(t.get_mut(2).is_some());
        assert!(t.contains(1));
        t.remove(1);
        assert!(!t.contains(1));
        assert!(t.get_mut(2).is_some());
    }

    fn test_flow(buffer_size: u32, threshold: u32, soft_bytes: usize) -> Arc<StreamFlow> {
        StreamFlow::new(
            Budgets::for_connection(1 << 20),
            buffer_size,
            threshold,
            soft_bytes,
        )
    }

    #[test]
    fn credit_is_granted_as_the_upstream_takes_payloads() {
        let flow = test_flow(8, 4, 1 << 20);
        let held: Vec<HeldBytes> = (0..6).map(|_| flow.hold(10)).collect();
        assert_eq!(flow.take_grant(), None, "nothing written yet");
        let mut held = held.into_iter();
        for _ in 0..3 {
            drop(held.next());
        }
        assert_eq!(flow.take_grant(), None, "three of four written");
        flow.note_written();
        assert_eq!(flow.take_grant(), Some(5));
        assert_eq!(flow.take_grant(), None, "the count restarts after a grant");
    }

    #[test]
    fn credit_waits_while_the_stream_holds_too_many_bytes() {
        let flow = test_flow(8, 1, 100);
        let big = flow.hold(150);
        flow.note_written();
        assert_eq!(flow.take_grant(), None, "150 held bytes exceed 100");
        drop(big);
        assert_eq!(flow.take_grant(), Some(8));
    }

    #[test]
    fn held_bytes_count_against_the_connection_budget() {
        let budgets = Budgets::for_connection(100);
        let flow = StreamFlow::new(budgets.clone(), 8, 4, 1 << 20);
        let first = flow.hold(60);
        let second = flow.hold(60);
        assert_eq!(budgets.connection_used(), 120);
        assert!(!budgets.has_room());
        drop(first);
        drop(second);
        assert_eq!(budgets.connection_used(), 0);
    }

    #[test]
    fn connect_addrs_try_ipv4_before_ipv6() {
        let v6 = SocketAddr::from(([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1], 443));
        let v4 = SocketAddr::from(([1, 2, 3, 4], 443));
        let v6_later = SocketAddr::from(([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2], 443));
        let v4_later = SocketAddr::from(([1, 2, 3, 5], 443));
        let mut addrs = vec![v6, v4, v6_later];
        interleave_families(&mut addrs, false);
        assert_eq!(addrs, vec![v4, v6, v6_later]);
        let mut addrs = vec![v6, v4, v6_later, v4_later];
        interleave_families(&mut addrs, false);
        assert_eq!(addrs, vec![v4, v6, v4_later, v6_later]);
        let mut addrs = vec![v4, v4_later, v6];
        interleave_families(&mut addrs, true);
        assert_eq!(addrs, vec![v6, v4, v4_later]);
    }

    #[tokio::test]
    async fn blackholed_first_address_does_not_starve_the_next() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::from(([192, 0, 2, 1], live.port()));
        let started = Instant::now();
        let stream = dial_tcp_addrs(
            &[dead, live],
            Duration::from_secs(5),
            Some(TCP_SOCKET_BUF as u32),
        )
        .await
        .expect("the second address connects");
        assert_eq!(stream.peer_addr().unwrap(), live);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the second attempt starts after the stagger, not after the first times out"
        );
    }

    #[tokio::test]
    async fn refused_dials_are_retried_a_bounded_number_of_times() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let started = Instant::now();
        let err = dial_tcp_addrs(&[addr], Duration::from_secs(1), Some(TCP_SOCKET_BUF as u32))
            .await
            .expect_err("nothing listens");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn resolve_checked_rejects_numeric_aliases_and_blocked_addresses() {
        let policy = HostPolicy::from_options(&WispServerOptions {
            allow_direct_ip: false,
            ..WispServerOptions::default()
        });
        for host in ["16843009", "0x01010101", "1.1.1", "0177.0.0.1"] {
            assert!(
                matches!(
                    policy.resolve(host, 443).await,
                    Err(ProxyError::InvalidHost)
                ),
                "{host}"
            );
        }
        let policy = HostPolicy::from_options(&WispServerOptions {
            allow_direct_ip: true,
            ip_blacklist: Some(vec!["203.0.113.0/24".to_owned()]),
            ..WispServerOptions::default()
        });
        assert!(matches!(
            policy.resolve("203.0.113.9", 443).await,
            Err(ProxyError::HostBlocked(_))
        ));
    }

    #[test]
    fn connecting_queue_has_packet_cap_but_no_byte_cap() {
        let mut slot = TcpStreamSlot::connecting();
        let flow = test_flow(8, 4, 4);
        assert!(slot
            .queue_pending(Bytes::from_static(b"larger than the soft cap"), &flow, 2)
            .is_ok());
        assert!(slot
            .queue_pending(Bytes::from_static(b"2"), &flow, 2)
            .is_ok());
        assert!(slot
            .queue_pending(Bytes::from_static(b"3"), &flow, 2)
            .is_err());
    }

    #[tokio::test]
    async fn resolve_checked_rejects_loopback_when_disallowed() {
        let policy = HostPolicy::from_options(&WispServerOptions {
            allow_loopback_ips: false,
            allow_private_ips: false,
            allow_direct_ip: true,
            port_whitelist: None,
            ..WispServerOptions::default()
        });
        let err = policy
            .resolve("127.0.0.1", 9)
            .await
            .expect_err("loopback must be rejected");
        assert!(
            matches!(err, ProxyError::LoopbackBlocked(_)),
            "expected typed policy error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn connect_retries_until_listener_accepts() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let policy = HostPolicy::from_options(&WispServerOptions {
            allow_loopback_ips: true,
            allow_private_ips: true,
            allow_direct_ip: true,
            port_whitelist: None,
            ..WispServerOptions::default()
        });
        let listener = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let bound = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            let (sock, _) = bound.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(sock);
        });
        let stream = connect_checked_tcp("127.0.0.1", port, &policy)
            .await
            .expect("connect_checked_tcp must retry past ConnectionRefused");
        drop(stream);
        let _ = listener.await;
    }

    #[tokio::test]
    async fn connect_checked_tcp_rejects_blocked_port() {
        let policy = HostPolicy::from_options(&WispServerOptions {
            allow_loopback_ips: true,
            allow_private_ips: true,
            allow_direct_ip: true,
            port_whitelist: Some(vec![80, 443]),
            ..WispServerOptions::default()
        });
        assert!(matches!(
            policy.resolve("127.0.0.1", 9).await,
            Err(ProxyError::PortBlocked(9))
        ));
        let addrs = policy
            .resolve("127.0.0.1", 443)
            .await
            .expect("loopback allowed");
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
    }

    #[test]
    fn stream_table_ignores_a_stale_generation() {
        let mut t = StreamTable::new();
        t.insert(5, TcpStreamSlot::connecting_for(1, None));
        assert!(t.remove(5).is_some());
        t.insert(5, TcpStreamSlot::connecting_for(2, None));
        assert!(t.get_gen_mut(5, 1).is_none());
        assert!(t.remove_gen(5, 1).is_none());
        assert!(t.contains(5), "the reused ID still holds the new stream");
        assert!(t.get_gen_mut(5, 2).is_some());
        assert!(t.remove_gen(5, 2).is_some());
        assert!(!t.contains(5));
    }

    #[test]
    fn upstream_gate_opens_only_after_confirmation_and_classification() {
        let mut slot = TcpStreamSlot::connecting();
        let (tx, mut rx) = oneshot::channel();
        slot.set_gate(tx, true);
        slot.confirm_open();
        assert!(rx.try_recv().is_err(), "unclassified stream stays gated");
        slot.gate.as_mut().unwrap().mark_classified();
        assert!(rx.try_recv().is_ok());

        let mut slot = TcpStreamSlot::connecting();
        let (tx, mut rx) = oneshot::channel();
        slot.set_gate(tx, false);
        assert!(rx.try_recv().is_err(), "unconfirmed stream stays gated");
        slot.confirm_open();
        assert!(rx.try_recv().is_ok());
    }
}
