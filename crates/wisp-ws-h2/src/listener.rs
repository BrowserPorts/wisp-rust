//! Per-connection driver: rustls-terminated TCP into hyper http2 server with
//! extended CONNECT enabled into service dispatch in `service.rs`.

use std::sync::{Arc, Mutex};

use hyper::server::conn::http2::Builder as Http2Builder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, warn};
pub use wisp_wisp_server::frontend::{
    WsConnectionView as ConnectionView, WsServeContext as H2ServeContext, TOKEN_ATTEMPTS_PER_START,
};

use crate::service::handle_request;

#[derive(Debug, Error)]
pub enum H2Error {
    #[error("hyper http2 server error: {0}")]
    Hyper(#[from] hyper::Error),
}

/// Drive one accepted connection. The caller is responsible for the TCP
/// accept and TLS termination — this function takes the post-TLS duplex.
pub async fn accept_h2_connection<I>(
    io: I,
    client_ip: String,
    ctx: Arc<H2ServeContext>,
) -> Result<(), H2Error>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_h2_connection_with_preauth(io, client_ip, ctx, None).await
}

/// Like [`accept_h2_connection`], holding the listener's pre-authentication
/// slot `preauth` until the first WebSocket upgrade succeeds. A connection
/// that has not upgraded within the handshake timeout is closed, so idle
/// TLS connections cannot hold slots.
pub async fn accept_h2_connection_with_preauth<I>(
    io: I,
    client_ip: String,
    ctx: Arc<H2ServeContext>,
    preauth: Option<Box<dyn Send + Sync>>,
) -> Result<(), H2Error>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = Http2Builder::new(TokioExecutor::new());
    builder.enable_connect_protocol();

    let shutdown = ctx.shutdown.clone();
    let upgrade_deadline =
        std::time::Duration::from_millis(ctx.options.handshake_timeout_ms.unwrap_or(10_000).max(1));
    let awaiting_upgrade = preauth.is_some();
    let preauth = Arc::new(Mutex::new(preauth));
    let svc_preauth = preauth.clone();
    let svc = service_fn(move |req| {
        let ctx = ctx.clone();
        let client_ip = client_ip.clone();
        let preauth = svc_preauth.clone();
        async move {
            let response = handle_request(req, client_ip, ctx).await;
            if response
                .as_ref()
                .is_ok_and(|response| response.status() == hyper::StatusCode::OK)
            {
                preauth
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
            }
            response
        }
    });

    let conn = builder.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let deadline = tokio::time::sleep(upgrade_deadline);
    tokio::pin!(deadline);
    let mut deadline_armed = awaiting_upgrade;
    let result = loop {
        tokio::select! {
            result = &mut conn => break result,
            _ = shutdown.cancelled() => return Ok(()),
            _ = &mut deadline, if deadline_armed => {
                deadline_armed = false;
                let upgraded = preauth
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_none();
                if !upgraded {
                    debug!("h2 connection made no upgrade in time, closing");
                    return Ok(());
                }
            }
        }
    };
    if let Err(err) = result {
        let msg = err.to_string();
        if is_clean_disconnect(&msg) {
            debug!(error = %msg, "h2 connection closed");
        } else {
            warn!(error = %msg, "h2 connection error");
        }
        return Err(H2Error::Hyper(err));
    }
    Ok(())
}

fn is_clean_disconnect(msg: &str) -> bool {
    msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("connection closed")
        || msg.contains("NO_ERROR")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use wisp_config::{WispAuthRegistry, WispServerOptions};
    use wisp_dos::{ConnectionLimiter, DosGuard};

    struct Slot(Arc<AtomicBool>);

    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn connection_without_an_upgrade_is_closed_and_frees_its_slot() {
        let options = WispServerOptions {
            handshake_timeout_ms: Some(200),
            ..WispServerOptions::default()
        };
        let ctx = Arc::new(H2ServeContext::with_template_and_auth(
            Arc::new(options),
            false,
            None,
            WispAuthRegistry::default(),
            Arc::new(DosGuard::new()),
            Arc::new(ConnectionLimiter::new()),
        ));
        let (_client, server) = tokio::io::duplex(1024);
        let freed = Arc::new(AtomicBool::new(false));
        let slot: Box<dyn Send + Sync> = Box::new(Slot(freed.clone()));
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            accept_h2_connection_with_preauth(server, "127.0.0.1".to_owned(), ctx, Some(slot)),
        )
        .await
        .expect("a connection that never upgraded was kept open")
        .expect("closed cleanly");
        assert!(freed.load(Ordering::SeqCst));
    }
}
