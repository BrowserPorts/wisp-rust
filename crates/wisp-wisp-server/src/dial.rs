use thiserror::Error;
use tokio::net::TcpStream;
use wisp_proxy::{dial_tcp_addrs, interleave_families, HostPolicy, NormalizedHost, ProxyError};

pub(crate) const TCP_SOCKET_BUF: usize = 512 * 1024;
const MAX_DIAL_ADDRS: usize = 8;

#[derive(Debug, Error)]
pub enum ConnectError {
    #[error("dns lookup failed for {host}: {source}")]
    DnsLookup {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no addresses resolved for {0}")]
    NoAddresses(String),
    #[error(transparent)]
    Policy(#[from] ProxyError),
    #[error("tcp connect failed: {0}")]
    Tcp(#[source] std::io::Error),
    #[error("force_proxy is enabled but no proxy controller is active")]
    ForceProxyWithoutController,
}

#[derive(Debug, Error)]
pub(crate) enum OpenFail {
    #[error(transparent)]
    Connect(ConnectError),
    #[error(transparent)]
    Proxy(crate::proxy_control::ProxyConnectError),
}

/// Dials an already policy-checked host via the shared resolver and Happy
/// Eyeballs dialer in `wisp-proxy`, setting socket buffers pre-`connect` and
/// `TCP_NODELAY` post-`connect`.
pub(crate) async fn connect_checked_normalized(
    host: &NormalizedHost,
    port: u16,
    policy: &HostPolicy,
) -> Result<TcpStream, ConnectError> {
    let mut addrs = policy.resolve_checked(host, port).await?;
    interleave_families(
        &mut addrs,
        matches!(
            policy.dns.result_order,
            wisp_config::DnsResultOrder::Ipv6first
        ),
    );
    addrs.truncate(MAX_DIAL_ADDRS);
    let stream = dial_tcp_addrs(&addrs, policy.dns.timeout, Some(TCP_SOCKET_BUF as u32))
        .await
        .map_err(ConnectError::Tcp)?;
    tune_tcp(&stream);
    Ok(stream)
}

pub(crate) async fn connect_checked_tcp(
    host: &str,
    port: u16,
    policy: &HostPolicy,
) -> Result<TcpStream, ConnectError> {
    let checked = policy.check_host(host, port)?;
    connect_checked_normalized(&checked, port, policy).await
}

pub(crate) fn tune_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let _ = sock.set_recv_buffer_size(TCP_SOCKET_BUF);
    let _ = sock.set_send_buffer_size(TCP_SOCKET_BUF);
}
