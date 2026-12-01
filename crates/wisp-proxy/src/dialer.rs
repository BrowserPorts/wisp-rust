use crate::dns::shared_dns;
use crate::policy::{HostPolicy, NormalizedHost, ProxyError};
use futures::stream::{FuturesUnordered, StreamExt};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use wisp_config::{DnsMethod, DnsResultOrder, WispServerOptions};

const DIAL_STAGGER: Duration = Duration::from_millis(250);
const MAX_DIAL_ADDRS: usize = 8;
const DIAL_RETRY_BACKOFF: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(200)];
pub const DEFAULT_TCP_SOCKET_BUF: u32 = 512 * 1024;

/// Resolves a destination and applies the configured hostname and IP policy
/// before a transport connects to any returned address.
pub struct DestinationResolver {
    policy: HostPolicy,
}

impl DestinationResolver {
    pub fn from_options(opts: &WispServerOptions) -> Result<Self, ProxyError> {
        Ok(Self {
            policy: HostPolicy::from_options(opts),
        })
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
        let host = self.policy.check_host(host, port)?;
        self.resolve_checked(&host, port).await
    }

    pub async fn resolve_udp(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
        let host = self.policy.check_udp_host(host, port)?;
        self.resolve_checked(&host, port).await
    }

    /// Resolves a destination already normalized and verified by [`HostPolicy`].
    pub async fn resolve_checked(
        &self,
        host: &NormalizedHost,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ProxyError> {
        let mut addrs = self.policy.resolve_checked(host, port).await?;
        if matches!(self.policy.dns.method, DnsMethod::Lookup) {
            addrs.truncate(1);
        }
        Ok(addrs)
    }
}

/// Outbound TCP connector: policy, shared DNS, Happy Eyeballs, buffer tuning,
/// `TCP_NODELAY`, and keepalive.
pub struct TcpConnector {
    destination: DestinationResolver,
    connect_timeout: Duration,
    keepalive: Option<Duration>,
}

impl TcpConnector {
    pub fn from_options(opts: &WispServerOptions) -> Result<Self, ProxyError> {
        let destination = DestinationResolver::from_options(opts)?;
        let connect_timeout = Duration::from_millis(opts.connect_timeout_ms.unwrap_or(10_000));
        let keepalive = opts
            .stream_idle_timeout_ms
            .map(|ms| Duration::from_millis(ms.max(1_000)));
        Ok(Self {
            destination,
            connect_timeout,
            keepalive,
        })
    }

    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, ProxyError> {
        let addrs = self.destination.resolve(host, port).await?;
        self.dial_addrs(addrs).await
    }

    /// Connects to a destination already normalized and checked by [`HostPolicy`].
    pub async fn connect_checked(
        &self,
        host: &NormalizedHost,
        port: u16,
    ) -> Result<TcpStream, ProxyError> {
        let addrs = self.destination.resolve_checked(host, port).await?;
        self.dial_addrs(addrs).await
    }

    async fn dial_addrs(&self, mut addrs: Vec<SocketAddr>) -> Result<TcpStream, ProxyError> {
        interleave_families(
            &mut addrs,
            matches!(
                self.destination.policy.dns.result_order,
                DnsResultOrder::Ipv6first
            ),
        );
        addrs.truncate(MAX_DIAL_ADDRS);
        let sock = dial_tcp_addrs(&addrs, self.connect_timeout, Some(DEFAULT_TCP_SOCKET_BUF))
            .await
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::TimedOut {
                    ProxyError::ConnectTimeout(self.connect_timeout)
                } else {
                    ProxyError::Connect(err)
                }
            })?;
        let _ = sock.set_nodelay(true);
        if let Some(ka) = self.keepalive {
            apply_keepalive(&sock, ka);
        }
        Ok(sock)
    }
}

/// Interleaves IPv4 and IPv6 addresses so Happy Eyeballs tries both families early.
pub fn interleave_families(addrs: &mut Vec<SocketAddr>, ipv6_first: bool) {
    let (mut v4, mut v6): (Vec<_>, Vec<_>) = addrs.drain(..).partition(|addr| addr.is_ipv4());
    let (first, second) = if ipv6_first {
        (&mut v6, &mut v4)
    } else {
        (&mut v4, &mut v6)
    };
    let mut a = first.drain(..);
    let mut b = second.drain(..);
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) => {
                addrs.push(x);
                addrs.push(y);
            }
            (Some(x), None) => {
                addrs.push(x);
                addrs.extend(a);
                break;
            }
            (None, Some(y)) => {
                addrs.push(y);
                addrs.extend(b);
                break;
            }
            (None, None) => break,
        }
    }
}

pub fn connect_error_is_retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::Interrupted
    )
}

/// Dials `addrs` with Happy Eyeballs staggering (`250 ms` between attempts),
/// setting `SO_RCVBUF`/`SO_SNDBUF` on the `TcpSocket` *before* `connect()` so
/// SYN-time window scaling negotiates the full buffer.
pub async fn dial_tcp_addrs(
    addrs: &[SocketAddr],
    per_attempt: Duration,
    socket_buf_bytes: Option<u32>,
) -> std::io::Result<TcpStream> {
    let mut last = None;
    for backoff in std::iter::once(None).chain(DIAL_RETRY_BACKOFF.iter().map(Some)) {
        if let Some(delay) = backoff {
            tokio::time::sleep(*delay).await;
        }
        match dial_round(addrs, per_attempt, socket_buf_bytes).await {
            Ok(stream) => return Ok(stream),
            Err((error, retryable)) => {
                last = Some(error);
                if !retryable {
                    break;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no address connected")))
}

async fn dial_one(
    addr: SocketAddr,
    per_attempt: Duration,
    socket_buf_bytes: Option<u32>,
) -> std::io::Result<TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(buf) = socket_buf_bytes {
        let _ = socket.set_recv_buffer_size(buf);
        let _ = socket.set_send_buffer_size(buf);
    }
    match tokio::time::timeout(per_attempt, socket.connect(addr)).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connect timed out",
        )),
    }
}

async fn dial_round(
    addrs: &[SocketAddr],
    per_attempt: Duration,
    socket_buf_bytes: Option<u32>,
) -> Result<TcpStream, (std::io::Error, bool)> {
    let mut attempts = FuturesUnordered::new();
    let mut next = 0;
    let mut last: Option<std::io::Error> = None;
    let mut retryable = true;
    loop {
        if attempts.is_empty() {
            let Some(addr) = addrs.get(next) else {
                break;
            };
            attempts.push(dial_one(*addr, per_attempt, socket_buf_bytes));
            next += 1;
        }
        tokio::select! {
            Some(result) = attempts.next() => match result {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    retryable &= connect_error_is_retryable(&error);
                    last = Some(error);
                }
            },
            _ = tokio::time::sleep(DIAL_STAGGER), if next < addrs.len() => {
                attempts.push(dial_one(addrs[next], per_attempt, socket_buf_bytes));
                next += 1;
            }
        }
    }
    match last {
        Some(error) => Err((error, retryable)),
        None => Err((std::io::Error::other("no address to dial"), false)),
    }
}

fn apply_keepalive(sock: &TcpStream, interval: Duration) {
    let sk = socket2::SockRef::from(sock);
    let _ = sk.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(interval));
}

/// Resolves and dials a checked host using `policy` and its shared DNS cache.
pub async fn resolve_with_policy(
    host: &NormalizedHost,
    port: u16,
    policy: &HostPolicy,
) -> Result<Vec<SocketAddr>, ProxyError> {
    let ips = match host {
        NormalizedHost::Ip(ip) => vec![*ip],
        NormalizedHost::Name(name) => shared_dns(&policy.dns)?.lookup_all(name).await?,
    };
    for ip in &ips {
        policy.check_ip(*ip)?;
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Outbound UDP socket: bind ephemeral, connect to peer, ready for send/recv.
pub struct UdpConnector {
    destination: DestinationResolver,
}

impl UdpConnector {
    pub fn from_options(opts: &WispServerOptions) -> Result<Self, ProxyError> {
        Ok(Self {
            destination: DestinationResolver::from_options(opts)?,
        })
    }

    pub async fn bind(&self, host: &str, port: u16) -> Result<UdpSocket, ProxyError> {
        let addrs = self.destination.resolve_udp(host, port).await?;
        let peer = addrs[0];
        let bind_addr = match peer {
            SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(ProxyError::UdpBind)?;
        sock.connect(peer).await.map_err(ProxyError::UdpBind)?;
        Ok(sock)
    }
}
