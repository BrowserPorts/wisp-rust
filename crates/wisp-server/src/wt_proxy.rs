//! Outbound WebTransport sessions used by the wisp-wt proxy extension.
//!
//! Name resolution goes through the same destination policy as TCP and UDP.
//! The selected address is passed directly to Quinn while the original host
//! remains the TLS server name, preventing a second, unchecked DNS lookup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;
use web_transport_quinn::quinn::{self, crypto::rustls::QuicClientConfig};
use web_transport_quinn::{Session, ALPN};
use wisp_config::WispServerOptions;
use wisp_proxy::DestinationResolver;

#[derive(Debug, Error)]
pub enum WtProxyError {
    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),
    #[error("destination policy: {0}")]
    Destination(String),
    #[error("TLS configuration: {0}")]
    Tls(String),
    #[error("no trusted platform certificates are available")]
    NoTrustRoots,
    #[error("upstream session limit reached")]
    SessionLimit,
    #[error("upstream connection timed out")]
    Timeout,
    #[error("upstream connection failed: {0}")]
    Connect(String),
    #[error("session id space exhausted")]
    SessionIdsExhausted,
}

/// Validated URL fields retained separately so logs never need the full path
/// or query string, which can contain a Wisp path token or session parameters.
#[derive(Debug, Clone)]
pub struct ValidatedWtUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
}

pub fn validate_upstream_url(
    raw: &str,
    max_host_bytes: u64,
) -> Result<ValidatedWtUrl, WtProxyError> {
    let url = Url::parse(raw).map_err(|e| WtProxyError::InvalidUrl(e.to_string()))?;
    if url.scheme() != "https" {
        return Err(WtProxyError::InvalidUrl(
            "WebTransport upstreams require https".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WtProxyError::InvalidUrl(
            "URL user information is not allowed".to_owned(),
        ));
    }
    if url.fragment().is_some() {
        return Err(WtProxyError::InvalidUrl(
            "URL fragments are not allowed".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| WtProxyError::InvalidUrl("URL host is required".to_owned()))?
        .to_owned();
    if host.len() as u64 > max_host_bytes {
        return Err(WtProxyError::InvalidUrl(
            "URL host exceeds the configured host limit".to_owned(),
        ));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| WtProxyError::InvalidUrl("URL port is required".to_owned()))?;
    Ok(ValidatedWtUrl { url, host, port })
}

pub struct WtProxyConnector {
    destination: DestinationResolver,
    client_config: quinn::ClientConfig,
    connect_timeout: Duration,
    max_host_bytes: u64,
}

impl WtProxyConnector {
    pub fn from_options(options: &WispServerOptions) -> Result<Self, WtProxyError> {
        let destination = DestinationResolver::from_options(options)
            .map_err(|e| WtProxyError::Destination(e.to_string()))?;
        let client_config = client_config()?;
        Ok(Self {
            destination,
            client_config,
            connect_timeout: Duration::from_millis(
                options.connect_timeout_ms.unwrap_or(10_000).max(1),
            ),
            max_host_bytes: options.max_host_bytes,
        })
    }

    pub async fn connect(
        &self,
        raw_url: &str,
        cert_hashes: &[[u8; 32]],
    ) -> Result<ConnectedWtProxy, WtProxyError> {
        let target = validate_upstream_url(raw_url, self.max_host_bytes)?;
        let config = if cert_hashes.is_empty() {
            self.client_config.clone()
        } else {
            client_config_with_hashes(cert_hashes)?
        };
        let addresses = self
            .destination
            .resolve(&target.host, target.port)
            .await
            .map_err(|e| WtProxyError::Destination(e.to_string()))?;

        let mut last_error = None;
        for remote in addresses {
            match tokio::time::timeout(
                self.connect_timeout,
                connect_one(remote, &target, config.clone()),
            )
            .await
            {
                Ok(Ok(connected)) => return Ok(connected),
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => last_error = Some(WtProxyError::Timeout),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            WtProxyError::Connect("resolver returned no permitted addresses".to_owned())
        }))
    }
}

fn finish_quinn_client_config(
    mut tls: rustls::ClientConfig,
) -> Result<quinn::ClientConfig, WtProxyError> {
    tls.alpn_protocols = vec![ALPN.as_bytes().to_vec()];
    tls.enable_early_data = false;

    let crypto = QuicClientConfig::try_from(tls).map_err(|e| WtProxyError::Tls(e.to_string()))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn client_config() -> Result<quinn::ClientConfig, WtProxyError> {
    static CLIENT_CONFIG: OnceLock<quinn::ClientConfig> = OnceLock::new();
    if let Some(config) = CLIENT_CONFIG.get() {
        return Ok(config.clone());
    }
    let native = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    for certificate in native.certs {
        if let Err(error) = roots.add(certificate) {
            tracing::warn!(%error, "skipping invalid platform trust certificate");
        }
    }
    if roots.is_empty() {
        return Err(WtProxyError::NoTrustRoots);
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| WtProxyError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let config = finish_quinn_client_config(tls)?;
    let _ = CLIENT_CONFIG.set(config.clone());
    Ok(CLIENT_CONFIG.get().cloned().unwrap_or(config))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// WebTransport `serverCertificateHashes` verifier: accepts any leaf
/// certificate whose SHA-256 DER digest matches one of the caller-supplied
/// hashes, without requiring a platform CA chain (for self-signed/ephemeral
/// WebTransport server certificates).
#[derive(Debug)]
struct PinnedCertHashVerifier {
    hashes: Vec<[u8; 32]>,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedCertHashVerifier {
    fn new(hashes: Vec<[u8; 32]>) -> Self {
        Self {
            hashes,
            supported_algs: rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertHashVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let mut matched = false;
        for expected in &self.hashes {
            matched |= constant_time_eq_32(&actual, expected);
        }
        if matched {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn client_config_with_hashes(
    cert_hashes: &[[u8; 32]],
) -> Result<quinn::ClientConfig, WtProxyError> {
    if cert_hashes.is_empty() || cert_hashes.len() > wisp_wire::MAX_WT_PROXY_CERT_HASHES {
        return Err(WtProxyError::Tls(
            "invalid serverCertificateHashes count".to_owned(),
        ));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertHashVerifier::new(cert_hashes.to_vec()));
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| WtProxyError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    finish_quinn_client_config(tls)
}

async fn connect_one(
    remote: SocketAddr,
    target: &ValidatedWtUrl,
    config: quinn::ClientConfig,
) -> Result<ConnectedWtProxy, WtProxyError> {
    let bind = match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let endpoint = quinn::Endpoint::client(bind)
        .map_err(|e| WtProxyError::Connect(format!("local UDP endpoint: {e}")))?;
    let connection = endpoint
        .connect_with(config, remote, &target.host)
        .map_err(|e| WtProxyError::Connect(e.to_string()))?
        .await
        .map_err(|e| WtProxyError::Connect(e.to_string()))?;
    let session = Session::connect(connection, target.url.clone())
        .await
        .map_err(|e| WtProxyError::Connect(e.to_string()))?;
    Ok(ConnectedWtProxy { endpoint, session })
}

pub struct ConnectedWtProxy {
    endpoint: quinn::Endpoint,
    pub session: Session,
}

pub struct WtProxySession {
    pub id: u32,
    endpoint: quinn::Endpoint,
    pub session: Session,
    pub stream_slots: Arc<Semaphore>,
    pub cancel: CancellationToken,
    _session_slot: OwnedSemaphorePermit,
}

impl WtProxySession {
    fn new(
        id: u32,
        connected: ConnectedWtProxy,
        max_streams: u32,
        session_slot: OwnedSemaphorePermit,
        parent_cancel: &CancellationToken,
    ) -> Self {
        Self {
            id,
            endpoint: connected.endpoint,
            session: connected.session,
            stream_slots: Arc::new(Semaphore::new(max_streams as usize)),
            cancel: parent_cancel.child_token(),
            _session_slot: session_slot,
        }
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.cancel.cancel();
        self.session.close(code, reason);
    }
}

impl Drop for WtProxySession {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.session.close(0, b"downstream session ended");
        self.endpoint
            .close(0u32.into(), b"downstream session ended");
    }
}

pub struct WtProxyRegistry {
    connector: Arc<WtProxyConnector>,
    sessions: DashMap<u32, Arc<WtProxySession>>,
    session_slots: Arc<Semaphore>,
    max_streams: u32,
    next_id: AtomicU32,
    cancel: CancellationToken,
}

impl WtProxyRegistry {
    pub fn new(
        options: &WispServerOptions,
        max_sessions: u32,
        max_streams: u32,
        cancel: CancellationToken,
    ) -> Result<Self, WtProxyError> {
        Ok(Self {
            connector: Arc::new(WtProxyConnector::from_options(options)?),
            sessions: DashMap::new(),
            session_slots: Arc::new(Semaphore::new(max_sessions as usize)),
            max_streams,
            next_id: AtomicU32::new(1),
            cancel,
        })
    }

    pub async fn open(
        &self,
        url: &str,
        cert_hashes: &[[u8; 32]],
    ) -> Result<Arc<WtProxySession>, WtProxyError> {
        let session_slot = self
            .session_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| WtProxyError::SessionLimit)?;
        let connected = tokio::select! {
            _ = self.cancel.cancelled() => {
                return Err(WtProxyError::Connect("downstream session closed".to_owned()));
            }
            result = self.connector.connect(url, cert_hashes) => result?,
        };
        let id = self.allocate_id()?;
        let session = Arc::new(WtProxySession::new(
            id,
            connected,
            self.max_streams,
            session_slot,
            &self.cancel,
        ));
        self.sessions.insert(id, session.clone());
        Ok(session)
    }

    pub fn get(&self, id: u32) -> Option<Arc<WtProxySession>> {
        self.sessions.get(&id).map(|entry| entry.clone())
    }

    pub fn remove(&self, id: u32, code: u32, reason: &[u8]) -> bool {
        let Some((_, session)) = self.sessions.remove(&id) else {
            return false;
        };
        session.close(code, reason);
        true
    }

    pub fn shutdown_all(&self) {
        self.cancel.cancel();
        let ids: Vec<u32> = self.sessions.iter().map(|entry| *entry.key()).collect();
        for id in ids {
            self.remove(id, 0, b"downstream session ended");
        }
    }

    fn allocate_id(&self) -> Result<u32, WtProxyError> {
        for _ in 0..u32::MAX {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
            if !self.sessions.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(WtProxyError::SessionIdsExhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_secure_upstream_url_with_and_without_query() {
        let parsed = validate_upstream_url("https://proxy.example/wisp-wt/token", 255).unwrap();
        assert_eq!(parsed.host, "proxy.example");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.url.path(), "/wisp-wt/token");
        assert_eq!(parsed.url.query(), None);

        let with_query = validate_upstream_url(
            "https://pod-1.qdmux.roblox.com:443/connect?ticket=abc&v=2",
            255,
        )
        .unwrap();
        assert_eq!(with_query.host, "pod-1.qdmux.roblox.com");
        assert_eq!(with_query.port, 443);
        assert_eq!(with_query.url.path(), "/connect");
        assert_eq!(with_query.url.query(), Some("ticket=abc&v=2"));
    }

    #[test]
    fn rejects_unsafe_url_parts() {
        for raw in [
            "http://proxy.example/wisp-wt",
            "https://user:pass@proxy.example/wisp-wt",
            "https://proxy.example/wisp-wt#fragment",
            "https://proxy.example/wisp-wt?token=secret#fragment",
        ] {
            assert!(validate_upstream_url(raw, 255).is_err(), "accepted {raw}");
        }
    }

    #[test]
    fn rejects_oversized_host() {
        assert!(validate_upstream_url("https://proxy.example/wisp-wt", 4).is_err());
    }

    #[test]
    fn pinned_cert_hash_verifier_accepts_matching_and_rejects_mismatched() {
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::{ServerName, UnixTime};

        let certified =
            rcgen::generate_simple_self_signed(vec!["pod-1.qdmux.roblox.com".to_owned()])
                .expect("self-signed cert");
        let der = certified.cert.der().clone();
        let digest: [u8; 32] = Sha256::digest(der.as_ref()).into();
        let server_name = ServerName::try_from("pod-1.qdmux.roblox.com").unwrap();
        let now = UnixTime::now();

        let exact = PinnedCertHashVerifier::new(vec![digest]);
        assert!(exact
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_ok());
        assert!(!exact.supported_verify_schemes().is_empty());

        let multi = PinnedCertHashVerifier::new(vec![[0u8; 32], digest, [0xffu8; 32]]);
        assert!(multi
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_ok());

        let mut wrong = digest;
        wrong[0] ^= 0x01;
        let mismatch = PinnedCertHashVerifier::new(vec![wrong]);
        assert!(mismatch
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_err());

        let empty = PinnedCertHashVerifier::new(vec![]);
        assert!(empty
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_err());
    }
}
