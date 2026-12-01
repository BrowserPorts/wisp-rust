use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use wisp_iphash::hash_client_ip_keyed;

/// Environment variable that turns destination hostnames back on in reports.
pub const HOSTNAMES_ENV: &str = "WISP_REPORT_HOSTNAMES";

/// Longest origin a report carries. An Origin header can be megabytes long
/// and ends up in logs and in the report consumers.
pub const MAX_REPORT_ORIGIN_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCategory {
    RateLimit,
    Security,
    ProxyControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ReportErrorType {
    IpHashBanned = 0,
    OriginBlocked = 1,
    ClientBlocked = 2,
    ConnectionRateLimited = 3,
    ConnectionLimit = 4,
    HostPolicyBlocked = 5,
    ProxyHopLimitExceeded = 6,
    ProxyControlSwitch = 7,
}

pub const REPORT_ERROR_TYPE_COUNT: usize = 8;

#[derive(Debug, Clone, Copy)]
pub struct ReportDefinition {
    pub report_code: &'static str,
    pub category: ReportCategory,
    pub explanation: &'static str,
}

impl ReportErrorType {
    /// The snake_case name this type serializes to, for callers that want the
    /// kind without going through JSON.
    pub fn kind(self) -> &'static str {
        use ReportErrorType::*;
        match self {
            IpHashBanned => "ip_hash_banned",
            OriginBlocked => "origin_blocked",
            ClientBlocked => "client_blocked",
            ConnectionRateLimited => "connection_rate_limited",
            ConnectionLimit => "connection_limit",
            HostPolicyBlocked => "host_policy_blocked",
            ProxyHopLimitExceeded => "proxy_hop_limit_exceeded",
            ProxyControlSwitch => "proxy_control_switch",
        }
    }

    pub fn definition(self) -> ReportDefinition {
        use ReportCategory::*;
        use ReportErrorType::*;
        match self {
            IpHashBanned => ReportDefinition {
                report_code: "WISP_IP_HASH_BANNED",
                category: Security,
                explanation:
                    "The client IP hash is banned, so the Wisp connection was rejected before proxy access was granted.",
            },
            OriginBlocked => ReportDefinition {
                report_code: "WISP_ORIGIN_BLOCKED",
                category: Security,
                explanation:
                    "The browser Origin header did not satisfy the configured Wisp origin policy.",
            },
            ClientBlocked => ReportDefinition {
                report_code: "WISP_CLIENT_BLOCKED",
                category: Security,
                explanation:
                    "The client IP did not satisfy the configured Wisp client allow or deny policy.",
            },
            ConnectionRateLimited => ReportDefinition {
                report_code: "WISP_CONNECTION_RATE_LIMITED",
                category: RateLimit,
                explanation: "The client exceeded the configured connection start rate limit.",
            },
            ConnectionLimit => ReportDefinition {
                report_code: "WISP_CONNECTION_LIMIT",
                category: RateLimit,
                explanation:
                    "The client or server exceeded the configured active Wisp connection limit.",
            },
            HostPolicyBlocked => ReportDefinition {
                report_code: "WISP_HOST_POLICY_BLOCKED",
                category: Security,
                explanation:
                    "The destination host, IP, domain, or port was blocked by configured Wisp policy.",
            },
            ProxyHopLimitExceeded => ReportDefinition {
                report_code: "WISP_PROXY_HOP_LIMIT_EXCEEDED",
                category: RateLimit,
                explanation: "The client exceeded the configured proxy hop limit.",
            },
            ProxyControlSwitch => ReportDefinition {
                report_code: "WISP_PROXY_CONTROL_SWITCH",
                category: ProxyControl,
                explanation:
                    "The client requested a proxy-control state change through the Wisp proxy-control extension.",
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Ws,
    Wt,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Ws => "ws",
            Transport::Wt => "wt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamType {
    Tcp,
    Udp,
    Webtransport,
}

impl StreamType {
    pub fn as_str(self) -> &'static str {
        match self {
            StreamType::Tcp => "tcp",
            StreamType::Udp => "udp",
            StreamType::Webtransport => "webtransport",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolCode {
    pub transport_close_code: Option<i32>,
    pub wisp_close_code: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionContext {
    pub client_ip: Option<String>,
    pub client_ip_hash: Option<String>,
    pub transport: Option<Transport>,
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ReportInput {
    pub context: Option<ConnectionContext>,
    pub transport: Option<Transport>,
    pub origin: Option<String>,
    pub ip_hash: Option<String>,
    pub transport_close_code: Option<i32>,
    pub wisp_close_code: Option<i32>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub stream_type: Option<StreamType>,
    pub proxy_request_type: Option<String>,
    pub provider: Option<String>,
    pub limit_type: Option<String>,
    pub amount: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub error_type: ReportErrorType,
    pub report_code: &'static str,
    pub category: ReportCategory,
    pub protocol_code: ProtocolCode,
    pub explanation: &'static str,
    pub ip_hash: Option<String>,
    pub transport: Option<Transport>,
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_type: Option<StreamType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_request_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    pub occurred_at: i64,
}

/// Whether reports may carry destination hostnames. Off unless
/// `WISP_REPORT_HOSTNAMES` is `1` or `true`: a hostname next to an IP hash
/// links one client to the sites it visited.
pub(crate) fn hostnames_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var(HOSTNAMES_ENV)
            .is_ok_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "True"))
    })
}

pub(crate) fn gate_hostname(hostname: Option<String>, enabled: bool) -> Option<String> {
    hostname.filter(|_| enabled)
}

fn truncate_origin(mut origin: String) -> String {
    if origin.len() > MAX_REPORT_ORIGIN_BYTES {
        let mut end = MAX_REPORT_ORIGIN_BYTES;
        while !origin.is_char_boundary(end) {
            end -= 1;
        }
        origin.truncate(end);
    }
    origin
}

pub(crate) fn resolve_ip_hash(input: &mut ReportInput) -> Option<String> {
    if let Some(h) = input.ip_hash.take() {
        return Some(h);
    }
    if let Some(ctx) = input.context.as_ref() {
        if let Some(h) = ctx.client_ip_hash.clone() {
            return Some(h);
        }
        return hash_client_ip_keyed(ctx.client_ip.as_deref());
    }
    None
}

pub(crate) fn create_report_with_hash(
    error_type: ReportErrorType,
    mut input: ReportInput,
    ip_hash: Option<String>,
) -> Report {
    let def = error_type.definition();
    let ctx = input.context.take();
    let transport = input
        .transport
        .or_else(|| ctx.as_ref().and_then(|c| c.transport));
    let origin = input
        .origin
        .or_else(|| ctx.and_then(|c| c.origin))
        .map(truncate_origin);
    Report {
        error_type,
        report_code: def.report_code,
        category: def.category,
        protocol_code: ProtocolCode {
            transport_close_code: input.transport_close_code,
            wisp_close_code: input.wisp_close_code,
        },
        explanation: def.explanation,
        ip_hash,
        transport,
        origin,
        hostname: gate_hostname(input.hostname, hostnames_enabled()),
        port: input.port,
        stream_type: input.stream_type,
        proxy_request_type: input.proxy_request_type,
        provider: input.provider,
        limit_type: input.limit_type,
        amount: input.amount,
        occurred_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
    }
}

pub fn create_report(error_type: ReportErrorType, mut input: ReportInput) -> Report {
    let ip_hash = resolve_ip_hash(&mut input);
    create_report_with_hash(error_type, input, ip_hash)
}

impl Report {
    /// The optional fields this report carries as `(name, value)` pairs, in a
    /// fixed order.
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::new();
        if let Some(transport) = self.transport {
            fields.push(("transport", transport.as_str().to_owned()));
        }
        if let Some(origin) = &self.origin {
            fields.push(("origin", origin.clone()));
        }
        if let Some(hostname) = &self.hostname {
            fields.push(("hostname", hostname.clone()));
        }
        if let Some(port) = self.port {
            fields.push(("port", port.to_string()));
        }
        if let Some(stream_type) = self.stream_type {
            fields.push(("stream_type", stream_type.as_str().to_owned()));
        }
        if let Some(provider) = &self.provider {
            fields.push(("provider", provider.clone()));
        }
        if let Some(request) = &self.proxy_request_type {
            fields.push(("proxy_request_type", request.clone()));
        }
        if let Some(limit_type) = &self.limit_type {
            fields.push(("limit_type", limit_type.clone()));
        }
        if let Some(amount) = self.amount {
            fields.push(("amount", amount.to_string()));
        }
        if let Some(code) = self.protocol_code.transport_close_code {
            fields.push(("transport_close_code", code.to_string()));
        }
        if let Some(code) = self.protocol_code.wisp_close_code {
            fields.push(("wisp_close_code", code.to_string()));
        }
        fields
    }

    /// One-line `key=value` summary of the optional fields this report
    /// carries, or `None` when it carries none. Kept for compatibility with
    /// consumers that already parse it; new code should read the fields.
    pub fn detail(&self) -> Option<String> {
        let mut out = String::new();
        if let Some(transport) = self.transport {
            push_detail_str(&mut out, "transport", transport.as_str());
        }
        if let Some(origin) = &self.origin {
            push_detail_str(&mut out, "origin", origin);
        }
        if let Some(hostname) = &self.hostname {
            push_detail_str(&mut out, "hostname", hostname);
        }
        if let Some(port) = self.port {
            push_detail_disp(&mut out, "port", &port);
        }
        if let Some(stream_type) = self.stream_type {
            push_detail_str(&mut out, "stream_type", stream_type.as_str());
        }
        if let Some(provider) = &self.provider {
            push_detail_str(&mut out, "provider", provider);
        }
        if let Some(request) = &self.proxy_request_type {
            push_detail_str(&mut out, "proxy_request_type", request);
        }
        if let Some(limit_type) = &self.limit_type {
            push_detail_str(&mut out, "limit_type", limit_type);
        }
        if let Some(amount) = self.amount {
            push_detail_disp(&mut out, "amount", &amount);
        }
        if let Some(code) = self.protocol_code.transport_close_code {
            push_detail_disp(&mut out, "transport_close_code", &code);
        }
        if let Some(code) = self.protocol_code.wisp_close_code {
            push_detail_disp(&mut out, "wisp_close_code", &code);
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

fn push_detail_str(out: &mut String, name: &str, value: &str) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(name);
    out.push('=');
    push_escaped(out, value);
}

fn push_detail_disp(out: &mut String, name: &str, value: &dyn std::fmt::Display) {
    if !out.is_empty() {
        out.push(' ');
    }
    let _ = write!(out, "{name}={value}");
}

fn push_escaped(out: &mut String, value: &str) {
    if !value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        out.push_str(value);
        return;
    }
    for c in value.chars() {
        if c.is_whitespace() || c.is_control() {
            let mut buf = [0_u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                let _ = write!(out, "%{byte:02X}");
            }
        } else {
            out.push(c);
        }
    }
}
