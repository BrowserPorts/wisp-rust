//! Outbound WebTransport sessions used by the wisp-wt proxy extension.
//!
//! Name resolution goes through the same destination policy as TCP and UDP.
//! The selected address is passed directly to Quinn while the original host
//! remains the TLS server name, preventing a second, unchecked DNS lookup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;
use web_transport_quinn::quinn::{self, crypto::rustls::QuicClientConfig};
use web_transport_quinn::{Session, ALPN};
use wisp_config::WispServerOptions;
use wisp_proxy::DestinationResolver;

/// W3C WebTransport §6.9 maximum validity period for `serverCertificateHashes`
/// leaf certificates: two weeks (14 days).
const MAX_PINNED_CERT_VALIDITY_SECS: i64 = 14 * 86_400;

/// DER-encoded OID value bytes (without tag or length) for allowed SPKI types.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112

#[derive(Debug, Error)]
pub enum WtProxyError {
    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),
    #[error("destination policy: {0}")]
    Destination(String),
    #[error("certificate hashes disabled")]
    CertHashesDisabled,
    #[error("no supported certificate hashes")]
    UnsupportedCertHashes,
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
    let host = match url.host() {
        Some(url::Host::Domain(domain)) => domain.to_owned(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        // Strip URL brackets so Quinn / rustls `ServerName::try_from` accepts IPv6 literals.
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => {
            return Err(WtProxyError::InvalidUrl("URL host is required".to_owned()));
        }
    };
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
    allow_cert_hashes: bool,
}

impl WtProxyConnector {
    pub fn from_options(
        options: &WispServerOptions,
        allow_cert_hashes: bool,
    ) -> Result<Self, WtProxyError> {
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
            allow_cert_hashes,
        })
    }

    pub async fn connect(
        &self,
        raw_url: &str,
        cert_hashes: &[[u8; 32]],
        had_cert_hashes: bool,
    ) -> Result<ConnectedWtProxy, WtProxyError> {
        let target = validate_upstream_url(raw_url, self.max_host_bytes)?;
        let use_cert_hashes = had_cert_hashes || !cert_hashes.is_empty();
        if use_cert_hashes {
            if !self.allow_cert_hashes {
                return Err(WtProxyError::CertHashesDisabled);
            }
            if cert_hashes.is_empty() {
                return Err(WtProxyError::UnsupportedCertHashes);
            }
        }
        // Resolve and enforce destination policy before allocating a per-connection TLS config.
        let addresses = self
            .destination
            .resolve(&target.host, target.port)
            .await
            .map_err(|e| WtProxyError::Destination(e.to_string()))?;
        let config = if use_cert_hashes {
            client_config_with_hashes(cert_hashes)?
        } else {
            self.client_config.clone()
        };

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

#[derive(Debug, Error)]
#[error("{0}")]
struct WtCertPolicyError(&'static str);

struct DerReader<'a>(&'a [u8]);

impl<'a> DerReader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), rustls::CertificateError> {
        let (&tag, rest) = self
            .0
            .split_first()
            .ok_or(rustls::CertificateError::BadEncoding)?;
        let (&b0, mut rest) = rest
            .split_first()
            .ok_or(rustls::CertificateError::BadEncoding)?;
        let len = if b0 < 0x80 {
            usize::from(b0)
        } else {
            let num_octets = usize::from(b0 & 0x7f);
            if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
                return Err(rustls::CertificateError::BadEncoding);
            }
            if rest[0] == 0 {
                // Non-minimal DER length encoding.
                return Err(rustls::CertificateError::BadEncoding);
            }
            let mut acc = 0usize;
            for &b in &rest[..num_octets] {
                acc = (acc << 8) | usize::from(b);
            }
            if acc < 128 {
                return Err(rustls::CertificateError::BadEncoding);
            }
            rest = &rest[num_octets..];
            acc
        };
        if rest.len() < len {
            return Err(rustls::CertificateError::BadEncoding);
        }
        let (value, tail) = rest.split_at(len);
        self.0 = tail;
        Ok((tag, value))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], rustls::CertificateError> {
        let (tag, value) = self.read_tlv()?;
        if tag != expected {
            return Err(rustls::CertificateError::BadEncoding);
        }
        Ok(value)
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, rustls::CertificateError> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(rustls::CertificateError::BadEncoding);
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's Gregorian civil-date to Unix days algorithm (1970-01-01 = 0).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parse an X.509 `Time` (`UTCTime` or `GeneralizedTime`, RFC 5280 §4.1.2.5)
/// into seconds since the Unix epoch.
fn parse_x509_time(reader: &mut DerReader<'_>) -> Result<i64, rustls::CertificateError> {
    let (tag, bytes) = reader.read_tlv()?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (13 bytes)
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(rustls::CertificateError::BadEncoding);
            }
            let yy = i64::from(parse_ascii_digits(&bytes[0..2])?);
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(rustls::CertificateError::BadEncoding);
            }
            let year = i64::from(parse_ascii_digits(&bytes[0..4])?);
            (year, &bytes[4..14])
        }
        _ => return Err(rustls::CertificateError::BadEncoding),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(rustls::CertificateError::BadEncoding);
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

/// Enforce W3C WebTransport §6.9 requirements on a hash-pinned leaf certificate:
/// - must be X.509v3 (`version == 2`);
/// - must be currently valid (`not_before <= now <= not_after`);
/// - validity duration must not exceed 14 days;
/// - SubjectPublicKeyInfo must use an allowed non-RSA algorithm
///   (ECDSA P-256, ECDSA P-384, or Ed25519).
fn validate_pinned_x509v3_cert(
    der: &[u8],
    now: rustls::pki_types::UnixTime,
) -> Result<(), rustls::Error> {
    let mut outer = DerReader(der);
    let cert_body = outer
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    if !outer.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }

    let mut cert = DerReader(cert_body);
    let tbs_body = cert
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let _sig_alg = cert
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let _sig_val = cert
        .expect_tag(0x03)
        .map_err(rustls::Error::InvalidCertificate)?;
    if !cert.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }

    let mut tbs = DerReader(tbs_body);
    // Field 0: [0] EXPLICIT Version — MUST be present and equal to 2 (X.509v3).
    let (first_tag, first_val) = tbs.read_tlv().map_err(rustls::Error::InvalidCertificate)?;
    if first_tag != 0xa0 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(WtCertPolicyError(
                "certificate must be X.509v3",
            )))),
        ));
    }
    let mut ver_reader = DerReader(first_val);
    let ver_int = ver_reader
        .expect_tag(0x02)
        .map_err(rustls::Error::InvalidCertificate)?;
    if !ver_reader.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    if ver_int != [0x02] {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(WtCertPolicyError(
                "certificate must be X.509v3",
            )))),
        ));
    }

    // Fields 1..3: serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE).
    let _serial = tbs
        .expect_tag(0x02)
        .map_err(rustls::Error::InvalidCertificate)?;
    let _tbs_sig_alg = tbs
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let _issuer = tbs
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;

    // Field 4: validity (SEQUENCE { notBefore, notAfter }).
    let validity_body = tbs
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let mut validity = DerReader(validity_body);
    let not_before = parse_x509_time(&mut validity).map_err(rustls::Error::InvalidCertificate)?;
    let not_after = parse_x509_time(&mut validity).map_err(rustls::Error::InvalidCertificate)?;
    if !validity.is_empty() || not_after < not_before {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }

    // Field 5: subject (SEQUENCE).
    let _subject = tbs
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;

    // Field 6: subjectPublicKeyInfo (SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }).
    let spki_body = tbs
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let mut spki = DerReader(spki_body);
    let alg_body = spki
        .expect_tag(0x30)
        .map_err(rustls::Error::InvalidCertificate)?;
    let _pubkey = spki
        .expect_tag(0x03)
        .map_err(rustls::Error::InvalidCertificate)?;
    if !spki.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }

    let mut alg = DerReader(alg_body);
    let alg_oid = alg
        .expect_tag(0x06)
        .map_err(rustls::Error::InvalidCertificate)?;
    let key_allowed = if alg_oid == OID_EC_PUBLIC_KEY {
        match alg.expect_tag(0x06) {
            Ok(curve_oid) => {
                alg.is_empty() && (curve_oid == OID_SECP256R1 || curve_oid == OID_SECP384R1)
            }
            Err(_) => false,
        }
    } else if alg_oid == OID_ED25519 {
        alg.is_empty()
    } else {
        false
    };
    if !key_allowed {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: alg_oid.to_vec(),
                supported_algorithms: vec![
                    rustls::pki_types::AlgorithmIdentifier::from_slice(OID_EC_PUBLIC_KEY),
                    rustls::pki_types::AlgorithmIdentifier::from_slice(OID_ED25519),
                ],
            },
        ));
    }

    // Validity duration <= 14 days (W3C WebTransport §6.9).
    if not_after.saturating_sub(not_before) > MAX_PINNED_CERT_VALIDITY_SECS {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(WtCertPolicyError(
                "certificate validity exceeds 14 days",
            )))),
        ));
    }

    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    if now_secs < not_before {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidYet,
        ));
    }
    if now_secs > not_after {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
    }

    Ok(())
}

/// WebTransport `serverCertificateHashes` verifier (W3C WebTransport §6.9):
/// accepts a leaf certificate whose SHA-256 DER digest matches one of the
/// caller-supplied hashes AND satisfies the X.509v3, validity window (<= 14
/// days, currently valid), and non-RSA key algorithm constraints.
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
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let mut matched = false;
        for expected in &self.hashes {
            matched |= constant_time_eq_32(&actual, expected);
        }
        if !matched {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        validate_pinned_x509v3_cert(end_entity.as_ref(), now)?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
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
        self.supported_algs
            .supported_schemes()
            .into_iter()
            .filter(|scheme| {
                matches!(
                    scheme,
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256
                        | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
                        | rustls::SignatureScheme::ED25519
                )
            })
            .collect()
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

struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Per-`WtProxySession` token bucket for upstream-initiated stream opens,
/// isolated from the client IP's shared TCP open budget.
struct UpstreamStreamRateLimiter {
    max_per_minute: u64,
    state: Mutex<TokenBucketState>,
}

impl UpstreamStreamRateLimiter {
    fn new(max_per_minute: u64) -> Self {
        let capacity = if max_per_minute == u64::MAX {
            0.0
        } else {
            max_per_minute as f64
        };
        Self {
            max_per_minute,
            state: Mutex::new(TokenBucketState {
                tokens: capacity,
                last_refill: Instant::now(),
            }),
        }
    }

    fn allow(&self) -> bool {
        if self.max_per_minute == u64::MAX {
            return true;
        }
        if self.max_per_minute == 0 {
            return false;
        }
        let capacity = self.max_per_minute as f64;
        let refill_per_sec = capacity / 60.0;
        let now = Instant::now();
        let mut state = self.state.lock();
        let elapsed = now
            .saturating_duration_since(state.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            state.tokens = (state.tokens + elapsed * refill_per_sec).min(capacity);
            state.last_refill = now;
        }
        if state.tokens >= 1.0 {
            state.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct WtProxySession {
    pub id: u32,
    endpoint: quinn::Endpoint,
    pub session: Session,
    pub stream_slots: Arc<Semaphore>,
    upstream_open_limiter: UpstreamStreamRateLimiter,
    pub cancel: CancellationToken,
    _session_slot: OwnedSemaphorePermit,
}

impl WtProxySession {
    fn new(
        id: u32,
        connected: ConnectedWtProxy,
        max_streams: u32,
        max_upstream_opens_per_minute: u64,
        session_slot: OwnedSemaphorePermit,
        parent_cancel: &CancellationToken,
    ) -> Self {
        Self {
            id,
            endpoint: connected.endpoint,
            session: connected.session,
            stream_slots: Arc::new(Semaphore::new(max_streams as usize)),
            upstream_open_limiter: UpstreamStreamRateLimiter::new(max_upstream_opens_per_minute),
            cancel: parent_cancel.child_token(),
            _session_slot: session_slot,
        }
    }

    /// Per-session upstream stream-open rate check (called only after a
    /// `stream_slots` semaphore permit has been acquired).
    pub fn allow_upstream_stream_open(&self) -> bool {
        self.upstream_open_limiter.allow()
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
    max_upstream_opens_per_minute: u64,
    next_id: AtomicU32,
    cancel: CancellationToken,
}

impl WtProxyRegistry {
    pub fn new(
        options: &WispServerOptions,
        allow_cert_hashes: bool,
        max_sessions: u32,
        max_streams: u32,
        cancel: CancellationToken,
    ) -> Result<Self, WtProxyError> {
        Ok(Self {
            connector: Arc::new(WtProxyConnector::from_options(options, allow_cert_hashes)?),
            sessions: DashMap::new(),
            session_slots: Arc::new(Semaphore::new(max_sessions as usize)),
            max_streams,
            max_upstream_opens_per_minute: options.max_tcp_stream_opens_per_connection_per_minute,
            next_id: AtomicU32::new(1),
            cancel,
        })
    }

    pub async fn open(
        &self,
        url: &str,
        cert_hashes: &[[u8; 32]],
        had_cert_hashes: bool,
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
            result = self.connector.connect(url, cert_hashes, had_cert_hashes) => result?,
        };
        let id = self.allocate_id()?;
        let session = Arc::new(WtProxySession::new(
            id,
            connected,
            self.max_streams,
            self.max_upstream_opens_per_minute,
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
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::time::SystemTime;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn build_synthetic_cert(
        version: Option<u8>,
        not_before_utc: &[u8],
        not_after_utc: &[u8],
        spki_alg_body: &[u8],
    ) -> CertificateDer<'static> {
        let mut tbs = Vec::new();
        if let Some(v) = version {
            tbs.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[v])));
        }
        tbs.extend_from_slice(&der_tlv(0x02, &[0x01])); // serialNumber
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // signature
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // issuer
        let mut validity = Vec::new();
        validity.extend_from_slice(&der_tlv(0x17, not_before_utc));
        validity.extend_from_slice(&der_tlv(0x17, not_after_utc));
        tbs.extend_from_slice(&der_tlv(0x30, &validity));
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // subject
        let mut spki = Vec::new();
        spki.extend_from_slice(&der_tlv(0x30, spki_alg_body));
        spki.extend_from_slice(&der_tlv(0x03, &[0x00, 0x04])); // subjectPublicKey
        tbs.extend_from_slice(&der_tlv(0x30, &spki));

        let mut cert = Vec::new();
        cert.extend_from_slice(&der_tlv(0x30, &tbs));
        cert.extend_from_slice(&der_tlv(0x30, &[]));
        cert.extend_from_slice(&der_tlv(0x03, &[0x00]));
        CertificateDer::from(der_tlv(0x30, &cert))
    }

    fn generate_short_lived_cert(
        alg: &'static rcgen::SignatureAlgorithm,
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> CertificateDer<'static> {
        let mut params =
            rcgen::CertificateParams::new(vec!["pod-1.upstream.example".to_owned()]).unwrap();
        params.not_before = not_before.into();
        params.not_after = not_after.into();
        let key_pair = rcgen::KeyPair::generate_for(alg).expect("key pair");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        cert.der().clone()
    }

    #[test]
    fn validates_secure_upstream_url_with_and_without_query() {
        let parsed = validate_upstream_url("https://proxy.example/wisp-wt/token", 255).unwrap();
        assert_eq!(parsed.host, "proxy.example");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.url.path(), "/wisp-wt/token");
        assert_eq!(parsed.url.query(), None);

        let with_query = validate_upstream_url(
            "https://pod-1.upstream.example:443/connect?ticket=abc&v=2",
            255,
        )
        .unwrap();
        assert_eq!(with_query.host, "pod-1.upstream.example");
        assert_eq!(with_query.port, 443);
        assert_eq!(with_query.url.path(), "/connect");
        assert_eq!(with_query.url.query(), Some("ticket=abc&v=2"));

        // IPv6 literals have their URL brackets stripped for Quinn / rustls ServerName.
        let ipv6 = validate_upstream_url("https://[::1]:4433/connect?k=v", 255).unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 4433);
        assert!(ServerName::try_from(ipv6.host.as_str()).is_ok());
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
        let now_sys = SystemTime::now();
        let der = generate_short_lived_cert(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            now_sys - Duration::from_secs(3600),
            now_sys + Duration::from_secs(7 * 86_400),
        );
        let digest: [u8; 32] = Sha256::digest(der.as_ref()).into();
        let server_name = ServerName::try_from("pod-1.upstream.example").unwrap();
        let now = UnixTime::now();

        let exact = PinnedCertHashVerifier::new(vec![digest]);
        assert!(exact
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_ok());
        assert!(!exact.supported_verify_schemes().is_empty());
        assert!(exact.supported_verify_schemes().iter().all(|s| matches!(
            s,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256
                | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
                | rustls::SignatureScheme::ED25519
        )));

        let multi = PinnedCertHashVerifier::new(vec![[0u8; 32], digest, [0xffu8; 32]]);
        assert!(multi
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_ok());

        let mut wrong = digest;
        wrong[0] ^= 0x01;
        let mismatch = PinnedCertHashVerifier::new(vec![wrong]);
        assert!(matches!(
            mismatch.verify_server_cert(&der, &[], &server_name, &[], now),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));

        let empty = PinnedCertHashVerifier::new(vec![]);
        assert!(empty
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .is_err());

        // Ed25519 and ECDSA P-384 within 14 days are also accepted.
        for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P384_SHA384] {
            let der = generate_short_lived_cert(
                alg,
                now_sys - Duration::from_secs(60),
                now_sys + Duration::from_secs(14 * 86_400 - 60),
            );
            let digest: [u8; 32] = Sha256::digest(der.as_ref()).into();
            let verifier = PinnedCertHashVerifier::new(vec![digest]);
            assert!(verifier
                .verify_server_cert(&der, &[], &server_name, &[], now)
                .is_ok());
        }
    }

    #[test]
    fn pinned_cert_hash_verifier_enforces_webtransport_cert_constraints() {
        let now_sys = SystemTime::now();
        let now = UnixTime::now();
        let server_name = ServerName::try_from("pod-1.upstream.example").unwrap();

        // 1. Expired certificate -> CertificateError::Expired
        let expired = generate_short_lived_cert(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            now_sys - Duration::from_secs(5 * 86_400),
            now_sys - Duration::from_secs(60),
        );
        let expired_digest: [u8; 32] = Sha256::digest(expired.as_ref()).into();
        let err = PinnedCertHashVerifier::new(vec![expired_digest])
            .verify_server_cert(&expired, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(matches!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)
        ));

        // 2. Not yet valid certificate -> CertificateError::NotValidYet
        let future = generate_short_lived_cert(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            now_sys + Duration::from_secs(3600),
            now_sys + Duration::from_secs(5 * 86_400),
        );
        let future_digest: [u8; 32] = Sha256::digest(future.as_ref()).into();
        let err = PinnedCertHashVerifier::new(vec![future_digest])
            .verify_server_cert(&future, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(matches!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet)
        ));

        // 3. Validity > 14 days -> rejected
        let too_long = generate_short_lived_cert(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            now_sys - Duration::from_secs(60),
            now_sys + Duration::from_secs(14 * 86_400 + 60),
        );
        let too_long_digest: [u8; 32] = Sha256::digest(too_long.as_ref()).into();
        assert!(PinnedCertHashVerifier::new(vec![too_long_digest])
            .verify_server_cert(&too_long, &[], &server_name, &[], now)
            .is_err());

        // 4. RSA SPKI (1.2.840.113549.1.1.1) -> rejected
        let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut rsa_alg = der_tlv(0x06, &rsa_oid);
        rsa_alg.extend_from_slice(&der_tlv(0x05, &[])); // NULL params
        let rsa_cert = build_synthetic_cert(Some(2), b"260101000000Z", b"260110000000Z", &rsa_alg);
        let rsa_digest: [u8; 32] = Sha256::digest(rsa_cert.as_ref()).into();
        let fixed_now = UnixTime::since_unix_epoch(Duration::from_secs(
            (days_from_civil(2026, 1, 5) * 86_400) as u64,
        ));
        let err = PinnedCertHashVerifier::new(vec![rsa_digest])
            .verify_server_cert(&rsa_cert, &[], &server_name, &[], fixed_now)
            .unwrap_err();
        assert!(matches!(
            err,
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            )
        ));

        // 5. X.509v1 (missing version) and X.509v2 (version == 1) -> rejected
        let mut ec_p256_alg = der_tlv(0x06, OID_EC_PUBLIC_KEY);
        ec_p256_alg.extend_from_slice(&der_tlv(0x06, OID_SECP256R1));
        for bad_ver in [None, Some(0), Some(1)] {
            let bad_cert =
                build_synthetic_cert(bad_ver, b"260101000000Z", b"260110000000Z", &ec_p256_alg);
            let bad_digest: [u8; 32] = Sha256::digest(bad_cert.as_ref()).into();
            assert!(
                PinnedCertHashVerifier::new(vec![bad_digest])
                    .verify_server_cert(&bad_cert, &[], &server_name, &[], fixed_now)
                    .is_err(),
                "version {bad_ver:?} should be rejected"
            );
        }

        // Control: synthetic X.509v3 ECDSA P-256 valid for 9 days passes.
        let good_cert =
            build_synthetic_cert(Some(2), b"260101000000Z", b"260110000000Z", &ec_p256_alg);
        let good_digest: [u8; 32] = Sha256::digest(good_cert.as_ref()).into();
        assert!(PinnedCertHashVerifier::new(vec![good_digest])
            .verify_server_cert(&good_cert, &[], &server_name, &[], fixed_now)
            .is_ok());
    }

    #[test]
    fn upstream_stream_rate_limiter_enforces_per_session_budget() {
        let limiter = UpstreamStreamRateLimiter::new(3);
        assert!(limiter.allow());
        assert!(limiter.allow());
        assert!(limiter.allow());
        assert!(!limiter.allow());

        let unlimited = UpstreamStreamRateLimiter::new(u64::MAX);
        for _ in 0..100 {
            assert!(unlimited.allow());
        }

        let denied = UpstreamStreamRateLimiter::new(0);
        assert!(!denied.allow());
    }
}
