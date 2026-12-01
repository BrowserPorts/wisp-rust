//! Shared listener context, pre-upgrade security/rate-limit admission, and
//! `ServerContext` builder shared across all WebSocket server frontends (H2,
//! H3 WebSocket, and plain HTTP/1.1 WebSocket).

use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, StatusCode};
use tokio_util::sync::CancellationToken;
use wisp_config::{
    endpoint_matches, endpoint_path_token, token_principal, ClientIpPolicy, WispAuthRegistry,
    WispAuthTokenPolicy, WispServerOptions, WispVersion, WispWtServerOptions,
    WISP_BASE_LIMIT_PROFILE,
};
use wisp_dos::{
    is_connection_start_allowed, is_ip_budget_allowed, ConnectionGuard, ConnectionLimiter,
    DosGuard, MINUTE_MS,
};
use wisp_iphash::{hash_client_ip_keyed, IpHashBans};
use wisp_origin::{is_origin_allowed, origin_from_headers, origin_headers_valid, OriginPolicy};
use wisp_proxy::HostPolicy;
use wisp_reports::{emit_report, ConnectionContext, ReportErrorType, ReportInput, Transport};
use wisp_tun::TunnelService;

use crate::context::{ServerContext, ServerOptions};
use crate::proxy_control::ProxyControllerTemplate;

/// Token resolutions an IP may attempt per connection start it is allowed.
pub const TOKEN_ATTEMPTS_PER_START: u64 = 4;

/// Shared per-listener state across HTTP/2, HTTP/3 WS, and HTTP/1.1 WS.
/// Pre-compiles `HostPolicy`, `OriginPolicy`, and `ClientIpPolicy` once for
/// the base options so accepted connections reuse compiled matchers via `Arc`.
#[derive(Clone)]
pub struct WsServeContext {
    pub options: Arc<WispServerOptions>,
    pub server_options: Arc<ServerOptions>,
    pub proxy_control_enabled: bool,
    pub auth_registry: WispAuthRegistry,
    pub proxy_template: Option<Arc<ProxyControllerTemplate>>,
    pub dos: Arc<DosGuard>,
    pub connection_limiter: Arc<ConnectionLimiter>,
    pub ip_bans: Arc<IpHashBans>,
    pub shutdown: CancellationToken,
    pub tunnels: Option<Arc<TunnelService>>,
    base_policy: Arc<HostPolicy>,
    base_origin: Arc<OriginPolicy>,
    base_client_ip: Arc<ClientIpPolicy>,
}

impl WsServeContext {
    pub fn with_template_and_auth(
        options: Arc<WispServerOptions>,
        proxy_control_enabled: bool,
        proxy_template: Option<Arc<ProxyControllerTemplate>>,
        auth_registry: WispAuthRegistry,
        dos: Arc<DosGuard>,
        connection_limiter: Arc<ConnectionLimiter>,
    ) -> Self {
        let server_options = Arc::new(ServerOptions::from_wisp(&options, proxy_control_enabled));
        let base_policy = Arc::new(HostPolicy::from_options(&options));
        let base_origin = Arc::new(OriginPolicy::from_options(&options));
        let base_client_ip = Arc::new(ClientIpPolicy::from_options(&options));
        Self {
            options,
            server_options,
            proxy_control_enabled,
            auth_registry,
            proxy_template,
            dos,
            connection_limiter,
            ip_bans: Arc::new(IpHashBans::new()),
            shutdown: CancellationToken::new(),
            tunnels: None,
            base_policy,
            base_origin,
            base_client_ip,
        }
    }

    pub fn with_tunnels(mut self, tunnels: Option<Arc<TunnelService>>) -> Self {
        self.tunnels = tunnels;
        self
    }

    pub fn with_ip_bans(mut self, ip_bans: Arc<IpHashBans>) -> Self {
        self.ip_bans = ip_bans;
        self
    }

    pub fn with_shutdown_token(mut self, shutdown: CancellationToken) -> Self {
        self.shutdown = shutdown;
        self
    }

    pub fn from_wisp_wt_with_template_and_auth(
        cfg: &WispWtServerOptions,
        proxy_template: Option<Arc<ProxyControllerTemplate>>,
        auth_registry: WispAuthRegistry,
        dos: Arc<DosGuard>,
        connection_limiter: Arc<ConnectionLimiter>,
    ) -> Self {
        let mut base = cfg.base.clone();
        if let Some(ep) = &cfg.websocket.endpoint {
            base.endpoint = ep.clone();
        }
        let proxy_control_enabled = cfg
            .websocket
            .proxy_control_enabled
            .unwrap_or(cfg.proxy_control_enabled);
        Self::with_template_and_auth(
            Arc::new(base),
            proxy_control_enabled,
            proxy_template,
            auth_registry,
            dos,
            connection_limiter,
        )
    }

    /// Options for a connection that presents no token: the live `__base`
    /// profile, or the startup options.
    pub fn base_options(&self) -> Arc<WispServerOptions> {
        self.auth_registry
            .profile(WISP_BASE_LIMIT_PROFILE)
            .map(Arc::new)
            .unwrap_or_else(|| self.options.clone())
    }

    /// Spends one token resolution from the client IP's budget, or `true`
    /// without spending anything when `path` carries no token.
    pub fn token_attempt_allowed(
        &self,
        client_ip: &str,
        path: &str,
        base: &WispServerOptions,
    ) -> bool {
        if endpoint_path_token(path, &self.options.endpoint).is_none() {
            return true;
        }
        is_ip_budget_allowed(
            client_ip,
            "auth:token_attempt",
            base.max_connection_starts_per_ip_per_minute
                .saturating_mul(TOKEN_ATTEMPTS_PER_START),
            MINUTE_MS,
            &self.dos,
        )
    }

    pub async fn context_for_path(&self, path: &str) -> Option<WsConnectionView> {
        self.view_for_path(path, None).await
    }

    pub async fn view_for_path(
        &self,
        path: &str,
        base: Option<Arc<WispServerOptions>>,
    ) -> Option<WsConnectionView> {
        let principal = endpoint_path_token(path, &self.options.endpoint).map(token_principal);
        let (options, auth_policy) =
            if let Some(token) = endpoint_path_token(path, &self.options.endpoint) {
                if !self.options.auth.token_path {
                    return None;
                }
                let resolved = tokio::time::timeout(
                    Duration::from_millis(self.options.auth.resolver_timeout_ms),
                    self.auth_registry.resolve(token.to_owned(), &self.options),
                )
                .await
                .ok()??;
                (Arc::new(resolved.options), resolved.policy)
            } else if endpoint_matches(path, &self.options.endpoint) {
                if self.options.auth.required {
                    return None;
                }
                let base = base.unwrap_or_else(|| self.base_options());
                (base, WispAuthTokenPolicy::default())
            } else {
                return None;
            };
        let server_options = if Arc::ptr_eq(&options, &self.options) {
            self.server_options.clone()
        } else {
            Arc::new(ServerOptions::from_wisp(
                &options,
                self.proxy_control_enabled,
            ))
        };
        Some(WsConnectionView {
            options,
            server_options,
            auth_policy,
            principal,
        })
    }

    pub fn path_is_endpoint_scope(&self, path: &str) -> bool {
        endpoint_matches(path, &self.options.endpoint)
            || endpoint_path_token(path, &self.options.endpoint).is_some()
    }

    /// Build [`ServerContext`] for one admitted client connection, reusing the
    /// listener's precompiled [`HostPolicy`] when base options apply.
    pub fn build_server_context(
        &self,
        client_ip: String,
        client_hash: Option<String>,
        view: &WsConnectionView,
        client_advertises_v2: bool,
    ) -> ServerContext {
        let proxy_controller = self.proxy_template.as_ref().map(|t| {
            t.spawn(
                view.server_options.proxy_control_limits(),
                view.auth_policy.allowed_proxy_providers.clone(),
            )
        });
        let policy = if Arc::ptr_eq(&view.options, &self.options) {
            self.base_policy.clone()
        } else {
            Arc::new(HostPolicy::from_options(&view.options))
        };
        ServerContext::new_with_policy(
            client_ip,
            client_hash,
            view.options.clone(),
            view.server_options.clone(),
            proxy_controller,
            client_advertises_v2,
            policy,
            self.dos.clone(),
        )
        .with_cancel(self.shutdown.child_token())
        .with_tunnels(self.tunnels.clone())
        .with_principal(view.principal.clone())
    }

    /// Validate Origin headers against base policy before resolving tokens or
    /// trusting per-token overrides.
    pub fn check_origin(
        &self,
        headers: &HeaderMap,
        reported_ip: Option<&str>,
        base: &Arc<WispServerOptions>,
        transport: Transport,
    ) -> Result<Option<String>, OriginDeny> {
        if !origin_headers_valid(headers) {
            emit_admission_report(
                ReportErrorType::OriginBlocked,
                reported_ip,
                None,
                None,
                transport,
                403,
                None,
            );
            return Err(OriginDeny {
                origin: None,
                send_policy_headers: false,
            });
        }
        let origin = origin_from_headers(headers).map(str::to_owned);
        let allowed = if Arc::ptr_eq(base, &self.options) {
            self.base_origin.is_allowed(origin.as_deref())
        } else {
            is_origin_allowed(origin.as_deref(), base)
        };
        if !allowed {
            emit_admission_report(
                ReportErrorType::OriginBlocked,
                reported_ip,
                None,
                origin.as_deref(),
                transport,
                403,
                None,
            );
            return Err(OriginDeny {
                origin,
                send_policy_headers: true,
            });
        }
        Ok(origin)
    }

    /// Enforce client IP allow/block policy, IP hash bans, token attempt
    /// budget, token auth profile resolution + overrides, connection-start rate,
    /// and connection concurrency cap.
    pub async fn admit_upgrade(
        &self,
        client_ip: &str,
        path: &str,
        origin: Option<&str>,
        base: &Arc<WispServerOptions>,
        transport: Transport,
    ) -> Result<AdmittedUpgrade, StatusCode> {
        let ip_allowed = if Arc::ptr_eq(base, &self.options) {
            self.base_client_ip.is_client_ip_allowed(client_ip)
        } else {
            wisp_config::is_client_ip_allowed(client_ip, base)
        };
        if !ip_allowed {
            emit_admission_report(
                ReportErrorType::ClientBlocked,
                Some(client_ip),
                None,
                origin,
                transport,
                403,
                None,
            );
            return Err(StatusCode::FORBIDDEN);
        }
        let client_hash = hash_client_ip_keyed(Some(client_ip));
        if self.ip_bans.is_banned(client_hash.as_deref()) {
            emit_admission_report(
                ReportErrorType::IpHashBanned,
                Some(client_ip),
                client_hash.as_deref(),
                origin,
                transport,
                403,
                None,
            );
            return Err(StatusCode::FORBIDDEN);
        }
        if !self.token_attempt_allowed(client_ip, path, base) {
            emit_admission_report(
                ReportErrorType::ConnectionRateLimited,
                Some(client_ip),
                None,
                origin,
                transport,
                429,
                Some("token_attempt"),
            );
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let Some(view) = self.view_for_path(path, Some(base.clone())).await else {
            return Err(StatusCode::NOT_FOUND);
        };
        if !Arc::ptr_eq(&view.options, base)
            && (!is_origin_allowed(origin, &view.options)
                || !wisp_config::is_client_ip_allowed(client_ip, &view.options))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if !is_connection_start_allowed(client_ip, &view.options, &self.dos) {
            emit_admission_report(
                ReportErrorType::ConnectionRateLimited,
                Some(client_ip),
                None,
                origin,
                transport,
                429,
                Some("connection_start"),
            );
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let Some(conn_guard) = self.connection_limiter.try_acquire(
            client_ip,
            view.options.max_connections,
            view.options.max_connections_per_ip,
        ) else {
            emit_admission_report(
                ReportErrorType::ConnectionLimit,
                Some(client_ip),
                None,
                origin,
                transport,
                429,
                Some("max_connections"),
            );
            return Err(StatusCode::TOO_MANY_REQUESTS);
        };
        Ok(AdmittedUpgrade {
            view,
            client_hash,
            conn_guard,
        })
    }
}

#[derive(Clone)]
pub struct WsConnectionView {
    pub options: Arc<WispServerOptions>,
    pub server_options: Arc<ServerOptions>,
    pub auth_policy: WispAuthTokenPolicy,
    /// Digest of the connection's token for IP tunnel resume tokens.
    pub principal: Option<String>,
}

pub struct OriginDeny {
    pub origin: Option<String>,
    pub send_policy_headers: bool,
}

pub struct AdmittedUpgrade {
    pub view: WsConnectionView,
    pub client_hash: Option<String>,
    pub conn_guard: ConnectionGuard,
}

/// Whether the client advertised the `wisp-v2` WebSocket subprotocol.
pub fn header_advertises_wisp_v2(headers: &HeaderMap) -> bool {
    headers.get_all("sec-websocket-protocol").iter().any(|v| {
        v.to_str()
            .map(|s| {
                s.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("wisp-v2"))
            })
            .unwrap_or(false)
    })
}

/// Whether the upgrade response should echo `Sec-WebSocket-Protocol: wisp-v2`.
pub fn should_echo_wisp_v2(client_advertises_v2: bool, view: &WsConnectionView) -> bool {
    client_advertises_v2 && !matches!(view.server_options.wisp_version, WispVersion::V1)
}

fn emit_admission_report(
    kind: ReportErrorType,
    client_ip: Option<&str>,
    client_ip_hash: Option<&str>,
    origin: Option<&str>,
    transport: Transport,
    close_code: i32,
    limit_type: Option<&str>,
) {
    emit_report(
        kind,
        ReportInput {
            context: Some(ConnectionContext {
                client_ip: client_ip.map(str::to_owned),
                client_ip_hash: client_ip_hash.map(str::to_owned),
                transport: Some(transport),
                origin: origin.map(str::to_owned),
            }),
            origin: origin.map(str::to_owned),
            transport_close_code: Some(close_code),
            limit_type: limit_type.map(str::to_owned),
            ..Default::default()
        },
    );
}
