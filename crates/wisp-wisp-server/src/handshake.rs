use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use wisp_config::WispVersion;
use wisp_ip::{Negotiated, ServerInfo};
use wisp_wisp::{
    close_reason, encode_close, encode_continue, encode_info, extension_id,
    parse_extensions_capped, parse_packet, ExtensionEntry, WispPacket,
    DEFAULT_MAX_EXTENSION_ENTRIES,
};

use crate::context::{ServerContext, ServerError, ServerOptions};
use crate::egress::{EgressSender, WispMessage};

const WISP_MAJOR_VERSION: u8 = 2;
const PROXY_CONTROL_VERSION: u8 = 1;
const PROXY_CONTROL_PAYLOAD: &[u8] = br#"{"version":1}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedVersion {
    V1,
    V2,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct NegotiatedExtensions {
    pub(crate) udp: bool,
    pub(crate) proxy_control: bool,
    pub(crate) stream_open_confirmation: bool,
    pub(crate) tcp_half_close: bool,
    /// Set when both INFO packets carry an IP_TUNNEL entry with the magic
    /// and the client's version lies in the server's range.
    pub(crate) ip_tunnel: Option<Negotiated>,
}

pub(crate) fn resolve_wisp_version(
    configured: WispVersion,
    client_advertises_v2: bool,
) -> ResolvedVersion {
    match configured {
        WispVersion::V1 => ResolvedVersion::V1,
        WispVersion::V2 => ResolvedVersion::V2,
        WispVersion::Auto => {
            if client_advertises_v2 {
                ResolvedVersion::V2
            } else {
                ResolvedVersion::V1
            }
        }
    }
}

/// Server INFO advertisement. `proxy_control_active` is the post-derivation
/// flag from `serve_connection` — it reflects "controller is wired AND
/// deployer opted in" so the advertised set never overstates what the
/// server can actually execute.
pub(crate) fn build_server_info(
    opts: &ServerOptions,
    proxy_control_active: bool,
    tunnel_info: Option<&ServerInfo>,
) -> Bytes {
    let mut exts = Vec::with_capacity(5);
    exts.push(ExtensionEntry {
        id: extension_id::STREAM_OPEN_CONFIRMATION,
        payload: Bytes::new(),
    });
    exts.push(ExtensionEntry {
        id: extension_id::TCP_HALF_CLOSE,
        payload: Bytes::new(),
    });
    if opts.allow_udp_streams {
        exts.push(ExtensionEntry {
            id: extension_id::UDP,
            payload: Bytes::new(),
        });
    }
    if proxy_control_active {
        exts.push(ExtensionEntry {
            id: extension_id::WISP_PROXY_CONTROL,
            payload: Bytes::from_static(PROXY_CONTROL_PAYLOAD),
        });
    }
    if let Some(info) = tunnel_info {
        exts.push(ExtensionEntry {
            id: extension_id::IP_TUNNEL,
            payload: Bytes::from(info.encode()),
        });
    }
    encode_info(2, 0, &exts)
}

pub(crate) fn intersect_extensions(
    opts: &ServerOptions,
    proxy_control_active: bool,
    tunnel_info: Option<&ServerInfo>,
    client_exts: Vec<ExtensionEntry>,
) -> NegotiatedExtensions {
    let mut neg = NegotiatedExtensions::default();
    for ext in client_exts {
        match ext.id {
            extension_id::UDP if opts.allow_udp_streams => neg.udp = true,
            extension_id::STREAM_OPEN_CONFIRMATION => neg.stream_open_confirmation = true,
            extension_id::TCP_HALF_CLOSE if ext.payload.is_empty() => neg.tcp_half_close = true,
            extension_id::WISP_PROXY_CONTROL
                if proxy_control_active
                    && proxy_control_payload_compatible(
                        &ext.payload,
                        opts.proxy_control_ext_payload_max_bytes,
                    ) =>
            {
                neg.proxy_control = true;
            }
            extension_id::IP_TUNNEL => {
                neg.ip_tunnel = tunnel_info.and_then(|info| wisp_ip::negotiate(info, &ext.payload));
            }
            _ => {}
        }
    }
    neg
}

fn proxy_control_payload_compatible(payload: &[u8], max_bytes: usize) -> bool {
    if payload.is_empty() {
        return true;
    }
    if payload.len() > max_bytes {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(version) = val.get("version") else {
        return false;
    };
    let parsed = if let Some(n) = version.as_u64() {
        Some(n)
    } else if let Some(s) = version.as_str() {
        s.parse::<u64>().ok()
    } else if let Some(f) = version.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f <= u64::MAX as f64 {
            Some(f as u64)
        } else {
            None
        }
    } else {
        None
    };
    matches!(parsed, Some(v) if v == PROXY_CONTROL_VERSION as u64)
}

pub(crate) async fn run_handshake<Rx, RxErr>(
    incoming: &mut Rx,
    ctx: &ServerContext,
    egress: &EgressSender,
    proxy_control_active: bool,
    resolved_version: ResolvedVersion,
    tunnel_info: Option<&ServerInfo>,
) -> Result<Option<NegotiatedExtensions>, ServerError>
where
    Rx: Stream<Item = Result<WispMessage, RxErr>> + Unpin + Send,
    RxErr: std::fmt::Display + Send,
{
    match resolved_version {
        ResolvedVersion::V2 => {
            let server_info =
                build_server_info(&ctx.server_options, proxy_control_active, tunnel_info);
            if egress.send(WispMessage::Binary(server_info)).await.is_err() {
                return Err(ServerError::ClientClosed);
            }

            let handshake_timeout =
                Duration::from_millis(ctx.server_options.handshake_timeout_ms.max(1));
            let client_info = tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(None),
                result = tokio::time::timeout(handshake_timeout, incoming.next()) => match result {
                    Err(_) => return Err(ServerError::BadHandshake),
                    Ok(Some(Ok(WispMessage::Binary(b)))) => b,
                    Ok(Some(Ok(WispMessage::Text(_)))) => return Err(ServerError::BadHandshake),
                    Ok(Some(Err(e))) => return Err(ServerError::transport(e)),
                    Ok(None) => return Err(ServerError::ClientClosed),
                },
            };
            if client_info.len() as u64 > ctx.server_options.max_binary_frame_bytes as u64 {
                return Err(ServerError::BadHandshake);
            }
            let parsed = parse_packet(client_info)?;
            let neg = match parsed {
                WispPacket::Info(info)
                    if info.stream_id == 0 && info.major == WISP_MAJOR_VERSION =>
                {
                    intersect_extensions(
                        &ctx.server_options,
                        proxy_control_active,
                        tunnel_info,
                        parse_extensions_capped(info.extensions, DEFAULT_MAX_EXTENSION_ENTRIES)?,
                    )
                }
                WispPacket::Info(_) => {
                    if egress
                        .send(WispMessage::Binary(encode_close(
                            0,
                            close_reason::INVALID_INFO,
                        )))
                        .await
                        .is_err()
                    {
                        return Err(ServerError::ClientClosed);
                    }
                    return Err(ServerError::BadHandshake);
                }
                _ => return Err(ServerError::BadHandshake),
            };

            if egress
                .send(WispMessage::Binary(encode_continue(
                    0,
                    ctx.server_options.buffer_size,
                )))
                .await
                .is_err()
            {
                return Err(ServerError::ClientClosed);
            }
            Ok(Some(neg))
        }
        ResolvedVersion::V1 => {
            tracing::debug!(
                client_ip = %ctx.client_ip,
                "wisp handshake resolved to v1 (no Sec-WebSocket-Protocol)"
            );
            if egress
                .send(WispMessage::Binary(encode_continue(
                    0,
                    ctx.server_options.buffer_size,
                )))
                .await
                .is_err()
            {
                return Err(ServerError::ClientClosed);
            }
            Ok(Some(NegotiatedExtensions::default()))
        }
    }
}

#[cfg(test)]
mod proxy_control_compat_tests {
    use super::*;
    use serde_json::json;

    fn payload(v: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    const TEST_MAX: usize = 256;

    #[test]
    fn empty_payload_accepted_for_legacy_clients() {
        assert!(proxy_control_payload_compatible(&[], TEST_MAX));
    }

    #[test]
    fn numeric_version_matches() {
        assert!(proxy_control_payload_compatible(
            &payload(json!({"version": PROXY_CONTROL_VERSION})),
            TEST_MAX
        ));
    }

    #[test]
    fn string_version_matches() {
        assert!(proxy_control_payload_compatible(
            &payload(json!({"version": PROXY_CONTROL_VERSION.to_string()})),
            TEST_MAX
        ));
    }

    #[test]
    fn integer_float_version_matches() {
        assert!(proxy_control_payload_compatible(
            &payload(json!({"version": PROXY_CONTROL_VERSION as f64})),
            TEST_MAX
        ));
    }

    #[test]
    fn fractional_float_version_rejected() {
        assert!(!proxy_control_payload_compatible(
            &payload(json!({"version": 1.5})),
            TEST_MAX
        ));
    }

    #[test]
    fn unknown_version_rejected() {
        assert!(!proxy_control_payload_compatible(
            &payload(json!({"version": 9999})),
            TEST_MAX
        ));
    }

    #[test]
    fn oversized_payload_rejected_without_parsing() {
        let mut huge = String::from("{\"version\":1,\"pad\":\"");
        huge.push_str(&"x".repeat(TEST_MAX));
        huge.push_str("\"}");
        assert!(!proxy_control_payload_compatible(huge.as_bytes(), TEST_MAX));
    }

    #[test]
    fn non_json_payload_rejected() {
        assert!(!proxy_control_payload_compatible(b"not json", TEST_MAX));
    }

    #[test]
    fn missing_version_field_rejected() {
        assert!(!proxy_control_payload_compatible(
            &payload(json!({})),
            TEST_MAX
        ));
    }
}
