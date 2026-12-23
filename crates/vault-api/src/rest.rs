//! Axum HTTP/REST transport adapter calling `vault_service::VaultService`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use time::OffsetDateTime;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use vault_core::types::DEFAULT_MAX_PAYLOAD_BYTES;
use vault_core::{
    AuditQuery, AuthMethod, AuthRequest, Authenticator, CipherAlgorithm, CoreError, KeyState,
    KeyUsageFlags, Pagination, PolicyRule, RekeyStatus, RotationPolicy, SealMigrationTarget,
    SealState, SecretBytes, SubjectType,
};
use vault_crypto::{decode_rest, encode_hex_32, encode_rest};
use vault_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    ImportKeyRequest, ValidatePolicyRequest,
    GenerateDataKeyRequest, InitRequest, RekeyInitRequest, RekeyUpdateRequest, RequestContext,
    RewrapRequest, SealStatusResponse, UpdateKeySpecPolicyRequest, VaultService,
};
use tower::limit::ConcurrencyLimitLayer;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{error_code, to_error_body, to_http_response, ErrorBody};
use crate::rate_limit::{RateLimitConfig, RateLimiter, RateTier};
use crate::tls::PeerIdentities;

const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY: usize = 1024;
const MAX_REQUEST_ID_LEN: usize = 128;
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// REST transport hardening, metrics, rate-limiting, and CORS configuration.
#[derive(Debug, Clone)]
pub struct RestConfig {
    pub trusted_proxies: crate::TrustedProxies,
    pub cors_allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub max_concurrency: usize,
    pub metrics_enabled: bool,
    pub rate_limit: RateLimitConfig,
    /// Namespace for the Vault/OpenBao Transit compatibility layer.
    /// `None` disables the `/v1/transit/*` routes.
    pub transit_namespace: Option<String>,
}

impl Default for RestConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Default::default(),
            cors_allowed_origins: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            metrics_enabled: false,
            rate_limit: RateLimitConfig::default(),
            transit_namespace: None,
        }
    }
}

#[derive(Clone)]
struct AppState {
    trusted_proxies: crate::TrustedProxies,
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
    rate_limiter: Arc<RateLimiter>,
    transit_namespace: Option<String>,
}

/// Structured JSON extractor returning a sanitized `INVALID_INPUT` JSON envelope on failure.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let message = match rejection {
                    JsonRejection::MissingJsonContentType(_) => {
                        "expected 'Content-Type: application/json'"
                    }
                    JsonRejection::JsonSyntaxError(_) => "malformed JSON request body",
                    JsonRejection::JsonDataError(_) => "invalid JSON request body",
                    JsonRejection::BytesRejection(_) => "failed to read request body",
                    _ => "invalid JSON request body",
                };
                Err(to_http_response(CoreError::InvalidInput(message.into())))
            }
        }
    }
}

/// Structured path extractor returning a sanitized `INVALID_INPUT` JSON envelope on failure.
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(PathRejection::FailedToDeserializePathParams(_)) => Err(to_http_response(
                CoreError::InvalidInput("invalid path parameter".into()),
            )),
            Err(_) => Err(to_http_response(CoreError::InvalidInput(
                "invalid path parameter".into(),
            ))),
        }
    }
}

/// Zeroizing wrapper for base64-encoded secrets serialized into REST responses.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SecretBase64(String);

impl SecretBase64 {
    fn from_secret(secret: &SecretBytes) -> Self {
        Self(STANDARD.encode(secret.as_bytes()))
    }
}

impl Serialize for SecretBase64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Zeroizing wrapper for UTF-8 secret tokens serialized into REST responses.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SecretTokenString(String);

impl SecretTokenString {
    fn from_secret(secret: &SecretBytes) -> Result<Self, CoreError> {
        let s = std::str::from_utf8(secret.as_bytes())
            .map_err(|_| CoreError::Internal("generated token is not valid UTF-8".into()))?;
        Ok(Self(s.to_owned()))
    }
}

impl Serialize for SecretTokenString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

fn default_true() -> bool {
    true
}

fn default_max_payload_bytes() -> u32 {
    u32::try_from(DEFAULT_MAX_PAYLOAD_BYTES).unwrap_or(u32::MAX)
}

fn decode_std_base64_secret(encoded: &str, field: &str) -> Result<SecretBytes, CoreError> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(encoded)
            .map_err(|_| CoreError::InvalidInput(format!("invalid base64 in {field}")))?,
    );
    Ok(SecretBytes::from_slice(bytes.as_slice()))
}

fn decode_std_base64_opt(encoded: Option<&str>, field: &str) -> Result<Option<Vec<u8>>, CoreError> {
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| CoreError::InvalidInput(format!("invalid base64 in {field}")))?;
    Ok(Some(bytes))
}

fn encode_direct(algorithm: CipherAlgorithm, bytes: &[u8]) -> String {
    if algorithm == CipherAlgorithm::FpeFf1 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        encode_rest(bytes)
    }
}

fn decode_direct(s: &str, version: Option<u32>) -> Result<Vec<u8>, CoreError> {
    if version.is_some() && (2..=64).contains(&s.len()) && !s.contains(':') && s.as_bytes().iter().all(u8::is_ascii_graphic) {
        return Ok(s.as_bytes().to_vec());
    }
    decode_rest_ciphertext_safe(s, "ciphertext")
}

fn decode_rest_ciphertext_safe(s: &str, field: &str) -> Result<Vec<u8>, CoreError> {
    decode_rest(s).map_err(|_| {
        CoreError::InvalidInput(format!(
            "invalid {field}: expected '{}<base64url-no-pad>'",
            vault_core::brand::CIPHERTEXT_PREFIX
        ))
    })
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<SecretBytes>, CoreError> {
    let Some(raw_val) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let header_str = raw_val
        .to_str()
        .map_err(|_| CoreError::Unauthenticated)?;
    let Some((scheme, token)) = header_str.split_once(' ') else {
        return Err(CoreError::Unauthenticated);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(CoreError::Unauthenticated);
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(CoreError::Unauthenticated);
    }
    Ok(Some(SecretBytes::from_slice(token.as_bytes())))
}

fn extract_request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_REQUEST_ID_LEN
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .map_or_else(|| Uuid::now_v7().to_string(), str::to_owned)
}

fn infer_auth_method_hint(
    has_auth_header: bool,
    has_mtls: bool,
    bearer_bytes: Option<&[u8]>,
) -> Option<AuthMethod> {
    if let Some(bytes) = bearer_bytes {
        if bytes.starts_with(vault_core::brand::TOKEN_PREFIX.as_bytes()) {
            Some(AuthMethod::ScopedToken)
        } else if bytes.iter().filter(|&&b| b == b'.').count() == 2 {
            Some(AuthMethod::OidcJwt)
        } else {
            Some(AuthMethod::ScopedToken)
        }
    } else if has_auth_header {
        None
    } else if has_mtls {
        Some(AuthMethod::Mtls)
    } else {
        None
    }
}

async fn record_auth_failure_best_effort(
    state: &AppState,
    method_hint: Option<AuthMethod>,
    request_id: String,
    client_addr: Option<String>,
    err: &CoreError,
) {
    if let Err(audit_err) = state
        .service
        .record_auth_failure(method_hint, request_id, client_addr, error_code(err))
        .await
    {
        tracing::warn!(error = %audit_err, "failed to record auth failure audit event");
    }
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&PeerIdentities>,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
) -> Result<RequestContext, CoreError> {
    let request_id = extract_request_id(headers);
    let client_addr = connect_info.map(|c| client_ip(state, headers, c.0).to_string());
    let has_auth_header = headers.contains_key(AUTHORIZATION);
    let has_mtls = peer.is_some_and(|p| {
        !p.san_uris.is_empty() || !p.dns_names.is_empty() || p.common_name.is_some()
    });

    let bearer_token = match extract_bearer_token(headers) {
        Ok(tok) => tok,
        Err(err) => {
            let hint = infer_auth_method_hint(has_auth_header, has_mtls, None);
            record_auth_failure_best_effort(state, hint, request_id, client_addr, &err).await;
            return Err(err);
        }
    };
    let method_hint = infer_auth_method_hint(
        has_auth_header,
        has_mtls,
        bearer_token.as_ref().map(SecretBytes::as_bytes),
    );

    let mut auth_req = AuthRequest {
        bearer_token,
        ..Default::default()
    };
    if let Some(peer) = peer {
        peer.apply_to_auth_request(&mut auth_req);
    }
    let principal = match state.authenticator.authenticate(&auth_req).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            let err = CoreError::Unauthenticated;
            record_auth_failure_best_effort(state, method_hint, request_id, client_addr, &err)
                .await;
            return Err(err);
        }
        Err(err) => {
            record_auth_failure_best_effort(state, method_hint, request_id, client_addr, &err)
                .await;
            return Err(err);
        }
    };

    Ok(RequestContext {
        principal,
        request_id,
        client_addr,
    })
}

fn finish(state: &AppState, op: &'static str, started: Instant, resp: Response) -> Response {
    let status = resp.status();
    let outcome = if status.is_success() {
        "ok"
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        "denied"
    } else {
        "error"
    };
    state
        .service
        .metrics()
        .record_request(op, outcome, started.elapsed().as_secs_f64());
    resp
}

async fn rate_limit_general(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_rate_limit(&state, RateTier::General, req, next).await
}

async fn rate_limit_unseal(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    enforce_rate_limit(&state, RateTier::Unseal, req, next).await
}

fn client_ip(state: &AppState, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    state.trusted_proxies.resolve(
        peer.ip(),
        headers.get_all("x-forwarded-for").iter().map(|v| v.as_bytes()),
    )
}

async fn enforce_rate_limit(
    state: &AppState,
    tier: RateTier,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| client_ip(state, req.headers(), c.0))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if let Err(retry_after_secs) = state.rate_limiter.check(ip, tier) {
        state.service.metrics().record_rate_limited(tier.as_label());
        return to_http_response(CoreError::RateLimited { retry_after_secs });
    }
    next.run(req).await
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let mut origins: Vec<HeaderValue> = Vec::with_capacity(allowed_origins.len());
    for raw in allowed_origins {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" {
            tracing::warn!(
                "ignoring wildcard '*' in cors_allowed_origins; explicit origin allowlist is required"
            );
            continue;
        }
        match HeaderValue::from_str(trimmed) {
            Ok(val) => origins.push(val),
            Err(_) => {
                tracing::warn!("ignoring invalid CORS origin entry");
            }
        }
    }

    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("x-request-id"),
        ])
        .allow_credentials(false)
}

/// Builds the Axum [`Router`] exposing every REST route in Spec Section 10 plus K8s probes and `/metrics`.
pub fn build_router(
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
    config: RestConfig,
) -> Router {
    let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit.clone()));
    let state = AppState {
        trusted_proxies: config.trusted_proxies,
        service,
        authenticator,
        rate_limiter,
        transit_namespace: config.transit_namespace.clone(),
    };
    let cors = build_cors_layer(&config.cors_allowed_origins);

    let middleware = ServiceBuilder::new()
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        .layer(ConcurrencyLimitLayer::new(config.max_concurrency))
        .layer(cors);

    let mut probe_routes = Router::new()
        .route("/v1/sys/health", get(sys_health))
        .route("/v1/sys/health/live", get(sys_health_live))
        .route("/v1/sys/health/ready", get(sys_health_ready));
    if config.metrics_enabled {
        probe_routes = probe_routes.route("/metrics", get(sys_metrics));
    }

    let unseal_routes = Router::new()
        .route("/v1/sys/init", post(sys_init))
        .route("/v1/sys/unseal", post(sys_unseal))
        .route("/v1/sys/unseal/auto", post(sys_unseal_auto))
        .route("/v1/sys/seal/migrate", post(sys_seal_migrate))
        .route("/v1/sys/rekey/update", post(sys_rekey_update))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_unseal,
        ));

    let general_routes = Router::new()
        // System plane
        .route("/v1/auth/self", get(auth_self))
        .route("/v1/sys/seal-status", get(sys_seal_status))
        .route("/v1/sys/audit-pubkey", get(sys_audit_pubkey))
        .route("/v1/sys/seal", post(sys_seal))
        .route("/v1/sys/rekey/init", post(sys_rekey_init))
        .route("/v1/sys/rekey/status", get(sys_rekey_status))
        .route("/v1/sys/rekey", delete(sys_rekey_cancel))
        // Namespaces
        .route("/v1/namespaces", post(create_namespace).get(list_namespaces))
        .route("/v1/namespaces/{ns}", get(get_namespace))
        // Key specs
        .route(
            "/v1/namespaces/{ns}/keys",
            post(create_key_spec).get(list_key_specs),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}",
            get(get_key_spec).patch(update_key_spec_policy),
        )
        .route(
            "/v1/namespaces/{ns}/keys/import-token",
            post(create_import_token),
        )
        .route("/v1/namespaces/{ns}/keys/import", post(import_key_spec))
        .route(
            "/v1/namespaces/{ns}/keys/{key}/versions",
            get(list_key_versions),
        )
        .route("/v1/namespaces/{ns}/keys/{key}/rotate", post(rotate_key_spec))
        .route(
            "/v1/namespaces/{ns}/keys/{key}/delete",
            post(schedule_key_deletion),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/cancel-delete",
            post(cancel_key_deletion),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/purge-versions",
            post(purge_old_versions),
        )
        // Policies & bindings
        .route(
            "/v1/namespaces/{ns}/policies",
            post(create_policy).get(list_policies),
        )
        .route(
            "/v1/namespaces/{ns}/policies/validate",
            post(validate_policy),
        )
        .route(
            "/v1/namespaces/{ns}/policies/{name}",
            get(get_policy).put(update_policy).delete(delete_policy),
        )
        .route(
            "/v1/namespaces/{ns}/policies/{name}/bindings",
            post(bind_policy).get(list_policy_bindings),
        )
        .route(
            "/v1/namespaces/{ns}/policies/{name}/bindings/{id}",
            delete(unbind_policy),
        )
        // Tokens
        .route(
            "/v1/namespaces/{ns}/tokens",
            post(create_token).get(list_tokens),
        )
        .route("/v1/namespaces/{ns}/tokens/{id}", delete(revoke_token))
        // Audit logs
        .route("/v1/namespaces/{ns}/audit", get(query_audit))
        // Data plane
        .route("/v1/namespaces/{ns}/keys/{key}/encrypt", post(encrypt))
        .route("/v1/namespaces/{ns}/keys/{key}/decrypt", post(decrypt))
        .route("/v1/namespaces/{ns}/keys/{key}/rewrap", post(rewrap))
        .route(
            "/v1/namespaces/{ns}/keys/{key}/batch-encrypt",
            post(batch_encrypt),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/batch-decrypt",
            post(batch_decrypt),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/batch-rewrap",
            post(batch_rewrap),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/datakey",
            post(generate_data_key),
        )
        .route(
            "/v1/namespaces/{ns}/keys/{key}/datakey/decrypt",
            post(decrypt_data_key),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_general,
        ));

    let transit_routes = if config.transit_namespace.is_some() {
        Router::new()
            .route("/v1/transit/encrypt/{name}", post(transit_encrypt))
            .route("/v1/transit/decrypt/{name}", post(transit_decrypt))
            .route("/v1/transit/rewrap/{name}", post(transit_rewrap))
            .route(
                "/v1/transit/datakey/plaintext/{name}",
                post(transit_datakey),
            )
            .route(
                "/v1/transit/keys/{name}",
                post(transit_create_key).get(transit_read_key),
            )
            .route("/v1/transit/keys/{name}/rotate", post(transit_rotate_key))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                rate_limit_general,
            ))
    } else {
        Router::new()
    };

    Router::new()
        .merge(probe_routes)
        .merge(unseal_routes)
        .merge(general_routes)
        .merge(transit_routes)
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(middleware)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// System Plane Handlers
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct HealthBody {
    status: String,
    seal_state: vault_core::SealState,
    initialized: bool,
    sealed: bool,
}

async fn sys_health(State(state): State<AppState>) -> Response {
    let health = state.service.health().await;
    let status = if health.sealed {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(HealthBody {
            status: health.status,
            seal_state: health.seal_state,
            initialized: health.initialized,
            sealed: health.sealed,
        }),
    )
        .into_response()
}

#[derive(Serialize)]
struct LiveBody {
    status: &'static str,
}

async fn sys_health_live() -> Response {
    (StatusCode::OK, Json(LiveBody { status: "alive" })).into_response()
}

async fn sys_health_ready(State(state): State<AppState>) -> Response {
    let health = state.service.health().await;
    let ready = health.seal_state == SealState::Unsealed;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthBody {
            status: if ready { "ready" } else { "not_ready" }.into(),
            seal_state: health.seal_state,
            initialized: health.initialized,
            sealed: health.sealed,
        }),
    )
        .into_response()
}

async fn sys_metrics(State(state): State<AppState>) -> Response {
    let health = state.service.health().await;
    let body = state.service.metrics().render_prometheus(health.seal_state);
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE))],
        body,
    )
        .into_response()
}

#[derive(Serialize)]
struct SealStatusBody {
    state: SealState,
    seal_type: String,
    threshold: Option<u8>,
    shares: Option<u8>,
    progress: u8,
    generation: u32,
    auto_unseal_enabled: bool,
}

fn into_seal_status_body(s: SealStatusResponse) -> SealStatusBody {
    SealStatusBody {
        state: s.state,
        seal_type: s.seal_type,
        threshold: s.threshold,
        shares: s.shares,
        progress: s.progress,
        generation: s.generation,
        auto_unseal_enabled: s.auto_unseal_enabled,
    }
}

fn parse_seal_migration_target(raw: &str) -> Result<SealMigrationTarget, CoreError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(SealMigrationTarget::Auto),
        "shamir" => Ok(SealMigrationTarget::Shamir),
        _ => Err(CoreError::InvalidInput(
            "invalid seal migration target: expected 'auto' or 'shamir'".into(),
        )),
    }
}

async fn sys_seal_status(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let s = state.service.seal_status().await;
    let resp = (StatusCode::OK, Json(into_seal_status_body(s))).into_response();
    finish(&state, "seal_status", started, resp)
}

#[derive(Serialize)]
struct AuditPubkeyBody {
    algorithm: &'static str,
    public_key: String,
    public_key_hex: String,
}

async fn sys_audit_pubkey(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let resp = match state.service.audit_pubkey().await {
        Some(pk) => (
            StatusCode::OK,
            Json(AuditPubkeyBody {
                algorithm: "ed25519",
                public_key: STANDARD.encode(pk),
                public_key_hex: encode_hex_32(&pk),
            }),
        )
            .into_response(),
        None => {
            let health = state.service.health().await;
            let err = if !health.initialized {
                CoreError::Uninitialized
            } else {
                CoreError::Sealed
            };
            to_http_response(err)
        }
    };
    finish(&state, "audit_pubkey", started, resp)
}

#[derive(Deserialize)]
struct InitBody {
    threshold: u8,
    shares: u8,
}

#[derive(Serialize)]
struct SealMetadataBody {
    seal_type: String,
    threshold: u8,
    shares: u8,
    generation: u32,
    #[serde(with = "vault_core::timestamp")]
    created_at: OffsetDateTime,
}

#[derive(Serialize)]
struct InitResponseBody {
    shares: Vec<SecretBase64>,
    bootstrap_token: SecretTokenString,
    default_namespace_id: Uuid,
    system_admin_policy_id: Uuid,
    metadata: SealMetadataBody,
    auto_unseal_warning: Option<String>,
}

async fn sys_init(State(state): State<AppState>, ApiJson(body): ApiJson<InitBody>) -> Response {
    let started = Instant::now();
    let resp = match state
        .service
        .init(InitRequest {
            threshold: body.threshold,
            shares: body.shares,
        })
        .await
    {
        Ok(r) => r,
        Err(err) => return finish(&state, "init", started, to_http_response(err)),
    };
    let bootstrap_token = match SecretTokenString::from_secret(&resp.bootstrap_token) {
        Ok(t) => t,
        Err(err) => return finish(&state, "init", started, to_http_response(err)),
    };
    let shares = resp.shares.iter().map(SecretBase64::from_secret).collect();
    let http_resp = (
        StatusCode::OK,
        Json(InitResponseBody {
            shares,
            bootstrap_token,
            default_namespace_id: resp.default_namespace_id,
            system_admin_policy_id: resp.system_admin_policy_id,
            metadata: SealMetadataBody {
                seal_type: resp.metadata.seal_type,
                threshold: resp.metadata.threshold,
                shares: resp.metadata.shares,
                generation: resp.metadata.generation,
                created_at: resp.metadata.created_at,
            },
            auto_unseal_warning: resp.auto_unseal_warning,
        }),
    )
        .into_response();
    finish(&state, "init", started, http_resp)
}

#[derive(Deserialize)]
struct UnsealBody {
    share: String,
}

async fn sys_unseal(State(state): State<AppState>, ApiJson(body): ApiJson<UnsealBody>) -> Response {
    let started = Instant::now();
    let share = match decode_std_base64_secret(&body.share, "share") {
        Ok(s) => s,
        Err(err) => return finish(&state, "unseal", started, to_http_response(err)),
    };
    let resp = match state.service.unseal(share).await {
        Ok(progress) => (StatusCode::OK, Json(progress)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "unseal", started, resp)
}

async fn sys_unseal_auto(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let resp = match state.service.auto_unseal().await {
        Ok(status) => (StatusCode::OK, Json(into_seal_status_body(status))).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "auto_unseal", started, resp)
}

// Intentionally omit Debug so raw Shamir shares are never formatted.
#[derive(Deserialize)]
struct MigrateSealBody {
    target: String,
    shares: Vec<String>,
}

async fn sys_seal_migrate(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(mut body): ApiJson<MigrateSealBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            for s in &mut body.shares {
                s.zeroize();
            }
            return finish(&state, "seal_migrate", started, to_http_response(err));
        }
    };
    let target = match parse_seal_migration_target(&body.target) {
        Ok(t) => t,
        Err(err) => {
            for s in &mut body.shares {
                s.zeroize();
            }
            return finish(&state, "seal_migrate", started, to_http_response(err));
        }
    };
    let mut shares = Vec::with_capacity(body.shares.len());
    let mut decode_err = None;
    for mut encoded in body.shares.drain(..) {
        if decode_err.is_none() {
            match decode_std_base64_secret(&encoded, "shares") {
                Ok(s) => shares.push(s),
                Err(err) => decode_err = Some(err),
            }
        }
        encoded.zeroize();
    }
    if let Some(err) = decode_err {
        return finish(&state, "seal_migrate", started, to_http_response(err));
    }
    let resp = match state.service.migrate_seal(&ctx, target, shares).await {
        Ok(status) => (StatusCode::OK, Json(into_seal_status_body(status))).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "seal_migrate", started, resp)
}

#[derive(Serialize)]
struct SealBody {
    sealed: bool,
    audit_warning: Option<String>,
}

async fn auth_self(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let result = authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    ).await;
    match result {
        Ok(ctx) => ([(axum::http::header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
            "id": ctx.principal.id,
            "auth_method": ctx.principal.auth_method,
            "namespace_scope": ctx.principal.namespace_scope,
        }))).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn sys_seal(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "seal", started, to_http_response(err)),
    };
    let resp = match state.service.seal(&ctx).await {
        Ok(resp) => (
            StatusCode::OK,
            Json(SealBody {
                sealed: resp.sealed,
                audit_warning: resp.audit_warning,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "seal", started, resp)
}

#[derive(Deserialize)]
struct RekeyInitBody {
    new_shares: u8,
    new_threshold: u8,
}

#[derive(Serialize)]
struct RekeyInitResponseBody {
    nonce: SecretTokenString,
    status: RekeyStatus,
}

async fn sys_rekey_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<RekeyInitBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "rekey_init", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .rekey_init(
            &ctx,
            RekeyInitRequest {
                new_shares: body.new_shares,
                new_threshold: body.new_threshold,
            },
        )
        .await
    {
        Ok(r) => (
            StatusCode::OK,
            Json(RekeyInitResponseBody {
                nonce: SecretTokenString(r.nonce),
                status: r.status,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "rekey_init", started, resp)
}

async fn sys_rekey_status(State(state): State<AppState>) -> Response {
    let started = Instant::now();
    let status = state.service.rekey_status().await;
    finish(&state, "rekey_status", started, (StatusCode::OK, Json(status)).into_response())
}

#[derive(Deserialize)]
struct RekeyUpdateBody {
    nonce: String,
    share: String,
}

#[derive(Serialize)]
struct RekeyUpdateResponseBody {
    complete: bool,
    status: RekeyStatus,
    shares: Option<Vec<SecretBase64>>,
    audit_warning: Option<String>,
}

async fn sys_rekey_update(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<RekeyUpdateBody>,
) -> Response {
    let started = Instant::now();
    let share = match decode_std_base64_secret(&body.share, "share") {
        Ok(s) => s,
        Err(err) => return finish(&state, "rekey_update", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: body.nonce,
            share,
        })
        .await
    {
        Ok(r) => (
            StatusCode::OK,
            Json(RekeyUpdateResponseBody {
                complete: r.complete,
                status: r.status,
                shares: r
                    .shares
                    .map(|list| list.iter().map(SecretBase64::from_secret).collect()),
                audit_warning: r.audit_warning,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "rekey_update", started, resp)
}

async fn sys_rekey_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "rekey_cancel", started, to_http_response(err)),
    };
    let resp = match state.service.rekey_cancel(&ctx).await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "rekey_cancel", started, resp)
}

// ---------------------------------------------------------------------------
// Control Plane: Namespaces
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateNamespaceBody {
    name: String,
}

async fn create_namespace(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<CreateNamespaceBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "namespace_create", started, to_http_response(err)),
    };
    let resp = match state.service.create_namespace(&ctx, body.name).await {
        Ok(ns) => (StatusCode::CREATED, Json(ns)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "namespace_create", started, resp)
}

async fn list_namespaces(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "namespace_list", started, to_http_response(err)),
    };
    let pagination = match parse_pagination(&params) {
        Ok(p) => p,
        Err(err) => return finish(&state, "namespace_list", started, to_http_response(err)),
    };
    let resp = match state.service.list_namespaces_paged(&ctx, pagination).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "namespace_list", started, resp)
}

async fn get_namespace(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "namespace_get", started, to_http_response(err)),
    };
    let resp = match state.service.get_namespace(&ctx, ns).await {
        Ok(found) => (StatusCode::OK, Json(found)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "namespace_get", started, resp)
}

// ---------------------------------------------------------------------------
// Control Plane: Key Specs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateKeySpecBody {
    name: String,
    #[serde(default)]
    algorithm: CipherAlgorithm,
    ff1_format: Option<String>,
    allowed_ops: Option<u8>,
    #[serde(default)]
    require_aad: bool,
    #[serde(default = "default_max_payload_bytes")]
    max_payload_bytes: u32,
    #[serde(default)]
    rotation_policy: RotationPolicy,
}

async fn create_key_spec(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<CreateKeySpecBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_create", started, to_http_response(err)),
    };
    let allowed_ops = match body.allowed_ops {
        Some(bits) => match KeyUsageFlags::from_bits(bits) {
            Some(flags) => flags,
            None => {
                return finish(
                    &state,
                    "key_create",
                    started,
                    to_http_response(CoreError::InvalidInput("invalid allowed_ops flags".into())),
                );
            }
        },
        None if body.algorithm == CipherAlgorithm::FpeFf1 => KeyUsageFlags::DIRECT,
        None => KeyUsageFlags::ALL,
    };
    let resp = match state
        .service
        .create_key_spec(
            &ctx,
            CreateKeySpecRequest {
                namespace: ns,
                name: body.name,
                algorithm: body.algorithm,
                ff1_format: body.ff1_format,
                allowed_ops,
                require_aad: body.require_aad,
                max_payload_bytes: body.max_payload_bytes,
                rotation_policy: body.rotation_policy,
            },
        )
        .await
    {
        Ok(spec) => (StatusCode::CREATED, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_create", started, resp)
}

#[derive(Deserialize)]
struct CreateImportTokenBody {
    name: String,
}

async fn create_import_token(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<CreateImportTokenBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            return finish(&state, "key_import_token", started, to_http_response(err));
        }
    };
    let resp = match state.service.create_import_token(&ctx, ns, body.name).await {
        Ok(token) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "token_id": token.token_id.to_string(),
                "namespace_id": token.namespace_id.to_string(),
                "wrapping_key": STANDARD.encode(&token.wrapping_key),
                "expires_at": token
                    .expires_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default(),
            })),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_import_token", started, resp)
}

#[derive(Deserialize)]
struct ImportKeyBody {
    name: String,
    #[serde(default)]
    algorithm: CipherAlgorithm,
    token_id: Uuid,
    wrapped_dek: String,
    allowed_ops: Option<u8>,
    #[serde(default)]
    require_aad: bool,
    #[serde(default = "default_max_payload_bytes")]
    max_payload_bytes: u32,
    #[serde(default)]
    rotation_policy: RotationPolicy,
}

async fn import_key_spec(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<ImportKeyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_import", started, to_http_response(err)),
    };
    let wrapped_dek = match STANDARD.decode(body.wrapped_dek.trim()) {
        Ok(bytes) => bytes,
        Err(_) => {
            return finish(
                &state,
                "key_import",
                started,
                to_http_response(CoreError::InvalidInput(
                    "wrapped_dek must be base64".into(),
                )),
            );
        }
    };
    let allowed_ops = match body.allowed_ops {
        Some(bits) => match KeyUsageFlags::from_bits(bits) {
            Some(flags) => flags,
            None => {
                return finish(
                    &state,
                    "key_import",
                    started,
                    to_http_response(CoreError::InvalidInput("invalid allowed_ops flags".into())),
                );
            }
        },
        None => KeyUsageFlags::ALL,
    };
    let resp = match state
        .service
        .import_key_spec(
            &ctx,
            ImportKeyRequest {
                namespace: ns,
                name: body.name,
                algorithm: body.algorithm,
                token_id: body.token_id,
                wrapped_dek,
                allowed_ops,
                require_aad: body.require_aad,
                max_payload_bytes: body.max_payload_bytes,
                rotation_policy: body.rotation_policy,
            },
        )
        .await
    {
        Ok(spec) => (StatusCode::CREATED, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_import", started, resp)
}

async fn list_key_specs(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_list", started, to_http_response(err)),
    };
    let pagination = match parse_pagination(&params) {
        Ok(p) => p,
        Err(err) => return finish(&state, "key_list", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .list_key_specs_paged(&ctx, ns, pagination)
        .await
    {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_list", started, resp)
}

async fn get_key_spec(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_get", started, to_http_response(err)),
    };
    let resp = match state.service.get_key_spec(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_get", started, resp)
}

async fn list_key_versions(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_list_versions", started, to_http_response(err)),
    };
    let resp = match state.service.list_key_versions(&ctx, ns, key).await {
        Ok(versions) => (StatusCode::OK, Json(versions)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_list_versions", started, resp)
}

#[derive(Deserialize)]
struct UpdateKeySpecPolicyBody {
    allowed_ops: Option<u8>,
    min_decryption_version: Option<u32>,
    require_aad: Option<bool>,
    max_payload_bytes: Option<u32>,
    rotation_policy: Option<RotationPolicy>,
    state: Option<KeyState>,
}

async fn update_key_spec_policy(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<UpdateKeySpecPolicyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_update_policy", started, to_http_response(err)),
    };
    let allowed_ops = match body.allowed_ops {
        Some(bits) => match KeyUsageFlags::from_bits(bits) {
            Some(flags) => Some(flags),
            None => {
                return finish(
                    &state,
                    "key_update_policy",
                    started,
                    to_http_response(CoreError::InvalidInput("invalid allowed_ops flags".into())),
                );
            }
        },
        None => None,
    };
    let resp = match state
        .service
        .update_key_spec_policy(
            &ctx,
            UpdateKeySpecPolicyRequest {
                namespace: ns,
                name: key,
                allowed_ops,
                min_decryption_version: body.min_decryption_version,
                require_aad: body.require_aad,
                max_payload_bytes: body.max_payload_bytes,
                rotation_policy: body.rotation_policy,
                state: body.state,
            },
        )
        .await
    {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_update_policy", started, resp)
}

async fn rotate_key_spec(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_rotate", started, to_http_response(err)),
    };
    let resp = match state.service.rotate_key_spec(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_rotate", started, resp)
}

#[derive(Default, Deserialize)]
struct ScheduleDeleteBody {
    grace_period_secs: Option<u64>,
}

async fn schedule_key_deletion(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body_bytes: Bytes,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            return finish(
                &state,
                "key_schedule_delete",
                started,
                to_http_response(err),
            );
        }
    };
    let body: ScheduleDeleteBody = if body_bytes.is_empty() {
        ScheduleDeleteBody::default()
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return finish(
                    &state,
                    "key_schedule_delete",
                    started,
                    to_http_response(CoreError::InvalidInput("invalid JSON body".into())),
                );
            }
        }
    };
    let resp = match state
        .service
        .schedule_key_deletion(&ctx, ns, key, body.grace_period_secs)
        .await
    {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_schedule_delete", started, resp)
}

async fn cancel_key_deletion(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_cancel_delete", started, to_http_response(err)),
    };
    let resp = match state.service.cancel_key_deletion(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_cancel_delete", started, resp)
}

#[derive(Serialize)]
struct PurgeVersionsBody {
    purged_versions: u64,
}

async fn purge_old_versions(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "key_purge_versions", started, to_http_response(err)),
    };
    let resp = match state.service.purge_old_versions(&ctx, ns, key).await {
        Ok(purged_versions) => (StatusCode::OK, Json(PurgeVersionsBody { purged_versions }))
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "key_purge_versions", started, resp)
}

// ---------------------------------------------------------------------------
// Control Plane: Policies & Bindings
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreatePolicyBody {
    name: String,
    rules: Vec<PolicyRule>,
}

#[derive(Deserialize)]
struct UpdatePolicyBody {
    rules: Vec<PolicyRule>,
}

async fn create_policy(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<CreatePolicyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_create", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .create_policy(
            &ctx,
            CreatePolicyRequest {
                namespace: ns,
                name: body.name,
                rules: body.rules,
            },
        )
        .await
    {
        Ok(policy) => (StatusCode::CREATED, Json(policy)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_create", started, resp)
}

#[derive(Deserialize)]
struct ValidatePolicyBody {
    name: Option<String>,
    rules: Vec<PolicyRule>,
}

#[derive(Serialize)]
struct ValidatePolicyResponse {
    name: Option<String>,
    valid: bool,
    rule_count: usize,
}

async fn validate_policy(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<ValidatePolicyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_validate", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .validate_policy(
            &ctx,
            ValidatePolicyRequest {
                namespace: ns,
                name: body.name,
                rules: body.rules,
            },
        )
        .await
    {
        Ok(validation) => (
            StatusCode::OK,
            Json(ValidatePolicyResponse {
                name: validation.name,
                valid: validation.valid,
                rule_count: validation.rule_count,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_validate", started, resp)
}

async fn update_policy(
    State(state): State<AppState>,
    ApiPath((ns, name)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<UpdatePolicyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_update", started, to_http_response(err)),
    };
    let resp = match state.service.update_policy(&ctx, ns, name, body.rules).await {
        Ok(policy) => (StatusCode::OK, Json(policy)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_update", started, resp)
}

async fn list_policies(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_list", started, to_http_response(err)),
    };
    let pagination = match parse_pagination(&params) {
        Ok(p) => p,
        Err(err) => return finish(&state, "policy_list", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .list_policies_paged(&ctx, ns, pagination)
        .await
    {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_list", started, resp)
}

async fn get_policy(
    State(state): State<AppState>,
    ApiPath((ns, name)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_get", started, to_http_response(err)),
    };
    let resp = match state.service.get_policy(&ctx, ns, name).await {
        Ok(policy) => (StatusCode::OK, Json(policy)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_get", started, resp)
}

async fn delete_policy(
    State(state): State<AppState>,
    ApiPath((ns, name)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_delete", started, to_http_response(err)),
    };
    let resp = match state.service.delete_policy(&ctx, ns, name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_delete", started, resp)
}

#[derive(Deserialize)]
struct BindPolicyBody {
    subject_type: SubjectType,
    subject_id: String,
}

async fn bind_policy(
    State(state): State<AppState>,
    ApiPath((ns, name)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<BindPolicyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_bind", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .bind_policy(
            &ctx,
            BindPolicyRequest {
                namespace: ns,
                policy_name: name,
                subject_type: body.subject_type,
                subject_id: body.subject_id,
            },
        )
        .await
    {
        Ok(binding) => (StatusCode::CREATED, Json(binding)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_bind", started, resp)
}

async fn list_policy_bindings(
    State(state): State<AppState>,
    ApiPath((ns, name)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            return finish(
                &state,
                "policy_list_bindings",
                started,
                to_http_response(err),
            );
        }
    };
    let resp = match state.service.list_policy_bindings(&ctx, ns, name).await {
        Ok(bindings) => (StatusCode::OK, Json(bindings)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_list_bindings", started, resp)
}

async fn unbind_policy(
    State(state): State<AppState>,
    ApiPath((ns, _policy_name, id)): ApiPath<(String, String, Uuid)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "policy_unbind", started, to_http_response(err)),
    };
    let resp = match state.service.unbind_policy(&ctx, ns, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "policy_unbind", started, resp)
}

// ---------------------------------------------------------------------------
// Control Plane: Tokens & Audit Logs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateTokenBody {
    name: String,
    policy_ids: Vec<Uuid>,
    ttl_secs: u64,
}

#[derive(Serialize)]
struct CreateTokenResponseBody {
    token: SecretTokenString,
    metadata: vault_core::ServiceTokenMetadata,
}

async fn create_token(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<CreateTokenBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "token_create", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .create_token(
            &ctx,
            CreateTokenRequest {
                namespace: ns,
                name: body.name,
                policy_ids: body.policy_ids,
                ttl_secs: body.ttl_secs,
            },
        )
        .await
    {
        Ok(r) => r,
        Err(err) => return finish(&state, "token_create", started, to_http_response(err)),
    };
    let token = match SecretTokenString::from_secret(&resp.token) {
        Ok(t) => t,
        Err(err) => return finish(&state, "token_create", started, to_http_response(err)),
    };
    let http_resp = (
        StatusCode::CREATED,
        Json(CreateTokenResponseBody {
            token,
            metadata: resp.metadata,
        }),
    )
        .into_response();
    finish(&state, "token_create", started, http_resp)
}

async fn list_tokens(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "token_list", started, to_http_response(err)),
    };
    let pagination = match parse_pagination(&params) {
        Ok(p) => p,
        Err(err) => return finish(&state, "token_list", started, to_http_response(err)),
    };
    let resp = match state.service.list_tokens_paged(&ctx, ns, pagination).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "token_list", started, resp)
}

#[derive(Serialize)]
struct RevokeTokenBody {
    revoked: bool,
}

async fn revoke_token(
    State(state): State<AppState>,
    ApiPath((ns, id)): ApiPath<(String, Uuid)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "token_revoke", started, to_http_response(err)),
    };
    let resp = match state.service.revoke_token(&ctx, ns, id).await {
        Ok(revoked) => (StatusCode::OK, Json(RevokeTokenBody { revoked })).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "token_revoke", started, resp)
}

fn parse_optional_ts(params: &HashMap<String, String>, key: &str) -> Result<Option<OffsetDateTime>, CoreError> {
    let Some(raw) = params.get(key) else {
        return Ok(None);
    };
    vault_core::timestamp::parse(raw)
        .map(Some)
        .map_err(|_| CoreError::InvalidInput(format!("invalid RFC3339 timestamp in {key}")))
}

fn parse_u64_param(params: &HashMap<String, String>, key: &str) -> Result<u64, CoreError> {
    let Some(raw) = params.get(key) else {
        return Ok(0);
    };
    raw.parse::<u64>()
        .map_err(|_| CoreError::InvalidInput(format!("invalid integer in {key}")))
}

fn parse_pagination(params: &HashMap<String, String>) -> Result<Pagination, CoreError> {
    Ok(Pagination {
        offset: parse_u64_param(params, "offset")?,
        limit: parse_u64_param(params, "limit")?,
    })
}

async fn query_audit(
    State(state): State<AppState>,
    ApiPath(ns): ApiPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "audit_query", started, to_http_response(err)),
    };
    let from = match parse_optional_ts(&params, "from") {
        Ok(v) => v,
        Err(err) => return finish(&state, "audit_query", started, to_http_response(err)),
    };
    let to = match parse_optional_ts(&params, "to") {
        Ok(v) => v,
        Err(err) => return finish(&state, "audit_query", started, to_http_response(err)),
    };
    let offset = match parse_u64_param(&params, "offset") {
        Ok(v) => v,
        Err(err) => return finish(&state, "audit_query", started, to_http_response(err)),
    };
    let limit = match parse_u64_param(&params, "limit") {
        Ok(v) => v,
        Err(err) => return finish(&state, "audit_query", started, to_http_response(err)),
    };
    let query = AuditQuery {
        namespace_id: None,
        action: params.get("action").cloned(),
        key_spec: params.get("key_spec").cloned(),
        from,
        to,
        offset,
        limit,
    };
    let resp = match state.service.query_audit(&ctx, Some(ns), query).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "audit_query", started, resp)
}

// ---------------------------------------------------------------------------
// Data Plane Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EncryptBody {
    plaintext: String,
    aad: Option<String>,
}

#[derive(Serialize)]
struct EncryptBodyResponse {
    ciphertext: String,
    key_version: u32,
}

async fn encrypt(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<EncryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "encrypt", started, to_http_response(err)),
    };
    let plaintext = match decode_std_base64_secret(&body.plaintext, "plaintext") {
        Ok(p) => p,
        Err(err) => return finish(&state, "encrypt", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return finish(&state, "encrypt", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .encrypt(
            &ctx,
            EncryptRequest {
                namespace: ns,
                key_spec: key,
                plaintext,
                aad,
            },
        )
        .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(EncryptBodyResponse {
                ciphertext: encode_direct(resp.algorithm, &resp.ciphertext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "encrypt", started, resp)
}

#[derive(Deserialize)]
struct DecryptBody {
    ciphertext: String,
    aad: Option<String>,
    key_version: Option<u32>,
}

#[derive(Serialize)]
struct DecryptBodyResponse {
    plaintext: SecretBase64,
    key_version: u32,
}

async fn decrypt(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<DecryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "decrypt", started, to_http_response(err)),
    };
    let ciphertext = match decode_direct(&body.ciphertext, body.key_version) {
        Ok(c) => c,
        Err(err) => return finish(&state, "decrypt", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return finish(&state, "decrypt", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .decrypt(
            &ctx,
            DecryptRequest {
                namespace: ns,
                key_spec: key,
                ciphertext,
                aad,
                key_version: body.key_version,
            },
        )
        .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(DecryptBodyResponse {
                plaintext: SecretBase64::from_secret(&resp.plaintext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "decrypt", started, resp)
}

#[derive(Deserialize)]
struct RewrapBody {
    ciphertext: String,
    aad: Option<String>,
    key_version: Option<u32>,
}

#[derive(Serialize)]
struct RewrapBodyResponse {
    ciphertext: String,
    key_version: u32,
}

async fn rewrap(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<RewrapBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "rewrap", started, to_http_response(err)),
    };
    let ciphertext = match decode_direct(&body.ciphertext, body.key_version) {
        Ok(c) => c,
        Err(err) => return finish(&state, "rewrap", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return finish(&state, "rewrap", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .rewrap(
            &ctx,
            RewrapRequest {
                namespace: ns,
                key_spec: key,
                ciphertext,
                aad,
                key_version: body.key_version,
            },
        )
        .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(RewrapBodyResponse {
                ciphertext: encode_direct(resp.algorithm, &resp.ciphertext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "rewrap", started, resp)
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum BatchItemResult<T> {
    Ok(T),
    Error(ErrorBody),
}

#[derive(Serialize)]
struct BatchResponseBody<T> {
    results: Vec<BatchItemResult<T>>,
}

#[derive(Deserialize)]
struct BatchEncryptBody {
    items: Vec<EncryptBody>,
}

async fn batch_encrypt(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<BatchEncryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "batch_encrypt", started, to_http_response(err)),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return finish(
            &state,
            "batch_encrypt",
            started,
            to_http_response(CoreError::BatchTooLarge {
                max: max_batch,
                actual: body.items.len(),
            }),
        );
    }

    let mut pre_errors: Vec<Option<ErrorBody>> = Vec::with_capacity(body.items.len());
    let mut valid_items: Vec<BatchEncryptItem> = Vec::with_capacity(body.items.len());
    for item in body.items {
        let parsed = decode_std_base64_secret(&item.plaintext, "plaintext").and_then(|plaintext| {
            let aad = decode_std_base64_opt(item.aad.as_deref(), "aad")?;
            Ok(BatchEncryptItem { plaintext, aad })
        });
        match parsed {
            Ok(valid) => {
                pre_errors.push(None);
                valid_items.push(valid);
            }
            Err(err) => pre_errors.push(Some(to_error_body(&err))),
        }
    }

    let svc_results = match state.service.batch_encrypt(&ctx, ns, key, valid_items).await {
        Ok(r) => r,
        Err(err) => return finish(&state, "batch_encrypt", started, to_http_response(err)),
    };
    let mut svc_iter = svc_results.into_iter();
    let results = pre_errors
        .into_iter()
        .map(|slot| match slot {
            Some(err_body) => BatchItemResult::Error(err_body),
            None => match svc_iter.next() {
                Some(Ok(ok)) => BatchItemResult::Ok(EncryptBodyResponse {
                    ciphertext: encode_direct(ok.algorithm, &ok.ciphertext),
                    key_version: ok.key_version,
                }),
                Some(Err(err)) => BatchItemResult::Error(to_error_body(&err)),
                None => BatchItemResult::Error(to_error_body(&CoreError::Internal(
                    "batch response length mismatch".into(),
                ))),
            },
        })
        .collect();

    finish(
        &state,
        "batch_encrypt",
        started,
        (StatusCode::OK, Json(BatchResponseBody { results })).into_response(),
    )
}

#[derive(Deserialize)]
struct BatchDecryptBody {
    items: Vec<DecryptBody>,
}

async fn batch_decrypt(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<BatchDecryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "batch_decrypt", started, to_http_response(err)),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return finish(
            &state,
            "batch_decrypt",
            started,
            to_http_response(CoreError::BatchTooLarge {
                max: max_batch,
                actual: body.items.len(),
            }),
        );
    }

    let mut pre_errors: Vec<Option<ErrorBody>> = Vec::with_capacity(body.items.len());
    let mut valid_items: Vec<BatchDecryptItem> = Vec::with_capacity(body.items.len());
    for item in body.items {
        let parsed = decode_direct(&item.ciphertext, item.key_version).and_then(
            |ciphertext| {
                let aad = decode_std_base64_opt(item.aad.as_deref(), "aad")?;
                Ok(BatchDecryptItem {
                    ciphertext,
                    aad,
                    key_version: item.key_version,
                })
            },
        );
        match parsed {
            Ok(valid) => {
                pre_errors.push(None);
                valid_items.push(valid);
            }
            Err(err) => pre_errors.push(Some(to_error_body(&err))),
        }
    }

    let svc_results = match state.service.batch_decrypt(&ctx, ns, key, valid_items).await {
        Ok(r) => r,
        Err(err) => return finish(&state, "batch_decrypt", started, to_http_response(err)),
    };
    let mut svc_iter = svc_results.into_iter();
    let results = pre_errors
        .into_iter()
        .map(|slot| match slot {
            Some(err_body) => BatchItemResult::Error(err_body),
            None => match svc_iter.next() {
                Some(Ok(ok)) => BatchItemResult::Ok(DecryptBodyResponse {
                    plaintext: SecretBase64::from_secret(&ok.plaintext),
                    key_version: ok.key_version,
                }),
                Some(Err(err)) => BatchItemResult::Error(to_error_body(&err)),
                None => BatchItemResult::Error(to_error_body(&CoreError::Internal(
                    "batch response length mismatch".into(),
                ))),
            },
        })
        .collect();

    finish(
        &state,
        "batch_decrypt",
        started,
        (StatusCode::OK, Json(BatchResponseBody { results })).into_response(),
    )
}

#[derive(Deserialize)]
struct BatchRewrapBody {
    items: Vec<RewrapBody>,
}

async fn batch_rewrap(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<BatchRewrapBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "batch_rewrap", started, to_http_response(err)),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return finish(
            &state,
            "batch_rewrap",
            started,
            to_http_response(CoreError::BatchTooLarge {
                max: max_batch,
                actual: body.items.len(),
            }),
        );
    }

    let mut pre_errors: Vec<Option<ErrorBody>> = Vec::with_capacity(body.items.len());
    let mut valid_items: Vec<BatchRewrapItem> = Vec::with_capacity(body.items.len());
    for item in body.items {
        let parsed = decode_direct(&item.ciphertext, item.key_version).and_then(
            |ciphertext| {
                let aad = decode_std_base64_opt(item.aad.as_deref(), "aad")?;
                Ok(BatchRewrapItem {
                    ciphertext,
                    aad,
                    key_version: item.key_version,
                })
            },
        );
        match parsed {
            Ok(valid) => {
                pre_errors.push(None);
                valid_items.push(valid);
            }
            Err(err) => pre_errors.push(Some(to_error_body(&err))),
        }
    }

    let svc_results = match state.service.batch_rewrap(&ctx, ns, key, valid_items).await {
        Ok(r) => r,
        Err(err) => return finish(&state, "batch_rewrap", started, to_http_response(err)),
    };
    let mut svc_iter = svc_results.into_iter();
    let results = pre_errors
        .into_iter()
        .map(|slot| match slot {
            Some(err_body) => BatchItemResult::Error(err_body),
            None => match svc_iter.next() {
                Some(Ok(ok)) => BatchItemResult::Ok(RewrapBodyResponse {
                    ciphertext: encode_direct(ok.algorithm, &ok.ciphertext),
                    key_version: ok.key_version,
                }),
                Some(Err(err)) => BatchItemResult::Error(to_error_body(&err)),
                None => BatchItemResult::Error(to_error_body(&CoreError::Internal(
                    "batch response length mismatch".into(),
                ))),
            },
        })
        .collect();

    finish(
        &state,
        "batch_rewrap",
        started,
        (StatusCode::OK, Json(BatchResponseBody { results })).into_response(),
    )
}

#[derive(Deserialize)]
struct GenerateDataKeyBody {
    key_bits: Option<u32>,
    aad: Option<String>,
    #[serde(default = "default_true")]
    return_plaintext: bool,
}

#[derive(Serialize)]
struct GenerateDataKeyBodyResponse {
    plaintext_key: Option<SecretBase64>,
    wrapped_key: String,
    key_version: u32,
}

async fn generate_data_key(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<GenerateDataKeyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "generate_data_key", started, to_http_response(err)),
    };
    if let Some(bits) = body.key_bits {
        if bits != 256 {
            return finish(
                &state,
                "generate_data_key",
                started,
                to_http_response(CoreError::InvalidInput(
                    "only 256-bit data keys are supported".into(),
                )),
            );
        }
    }
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return finish(&state, "generate_data_key", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .generate_data_key(
            &ctx,
            GenerateDataKeyRequest {
                namespace: ns,
                key_spec: key,
                aad,
                return_plaintext: body.return_plaintext,
            },
        )
        .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(GenerateDataKeyBodyResponse {
                plaintext_key: resp.plaintext.as_ref().map(SecretBase64::from_secret),
                wrapped_key: encode_rest(&resp.wrapped_key),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "generate_data_key", started, resp)
}

#[derive(Deserialize)]
struct DecryptDataKeyBody {
    wrapped_key: String,
    aad: Option<String>,
    key_version: Option<u32>,
}

#[derive(Serialize)]
struct DecryptDataKeyBodyResponse {
    plaintext_key: SecretBase64,
    key_version: u32,
}

async fn decrypt_data_key(
    State(state): State<AppState>,
    ApiPath((ns, key)): ApiPath<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<DecryptDataKeyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return finish(&state, "decrypt_data_key", started, to_http_response(err)),
    };
    let wrapped_key = match decode_rest_ciphertext_safe(&body.wrapped_key, "wrapped_key") {
        Ok(k) => k,
        Err(err) => return finish(&state, "decrypt_data_key", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return finish(&state, "decrypt_data_key", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .decrypt_data_key(
            &ctx,
            DecryptDataKeyRequest {
                namespace: ns,
                key_spec: key,
                wrapped_key,
                aad,
                key_version: body.key_version,
            },
        )
        .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(DecryptDataKeyBodyResponse {
                plaintext_key: SecretBase64::from_secret(&resp.plaintext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    };
    finish(&state, "decrypt_data_key", started, resp)
}

// ---------------------------------------------------------------------------
// Vault/OpenBao Transit compatibility layer (spec 2026-12-20-sdk-transit)
// ---------------------------------------------------------------------------

const VAULT_CT_PREFIX: &str = "vault:v1:";

fn transit_ns(state: &AppState) -> String {
    state.transit_namespace.clone().unwrap_or_default()
}

fn to_vault_ct(native: String) -> String {
    match native.strip_prefix(vault_core::brand::CIPHERTEXT_PREFIX) {
        Some(rest) => format!("{VAULT_CT_PREFIX}{rest}"),
        None => native,
    }
}

fn from_vault_ct(s: &str) -> Result<Vec<u8>, CoreError> {
    let rest = s.strip_prefix(VAULT_CT_PREFIX).ok_or_else(|| {
        CoreError::InvalidInput(format!("ciphertext must start with '{VAULT_CT_PREFIX}'"))
    })?;
    decode_rest_ciphertext_safe(
        &format!("{}{rest}", vault_core::brand::CIPHERTEXT_PREFIX),
        "ciphertext",
    )
}

fn transit_data(value: serde_json::Value) -> Response {
    (StatusCode::OK, Json(serde_json::json!({ "data": value }))).into_response()
}

#[derive(Deserialize)]
struct TransitEncryptBody {
    plaintext: String,
    context: Option<String>,
    #[allow(dead_code)]
    key_version: Option<u32>,
}

#[derive(Deserialize)]
struct TransitDecryptBody {
    ciphertext: String,
    context: Option<String>,
    key_version: Option<u32>,
}

#[derive(Deserialize)]
struct TransitCreateKeyBody {
    #[serde(rename = "type")]
    key_type: Option<String>,
}

async fn transit_auth(
    state: &AppState,
    headers: &HeaderMap,
    peer: &Option<Extension<PeerIdentities>>,
    connect_info: &Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<RequestContext, CoreError> {
    authenticate(
        state,
        headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
}

async fn transit_encrypt(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<TransitEncryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_encrypt", started, to_http_response(err)),
    };
    let plaintext = match decode_std_base64_secret(&body.plaintext, "plaintext") {
        Ok(p) => p,
        Err(err) => return finish(&state, "transit_encrypt", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.context.as_deref(), "context") {
        Ok(a) => a,
        Err(err) => return finish(&state, "transit_encrypt", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .encrypt(
            &ctx,
            EncryptRequest {
                namespace: transit_ns(&state),
                key_spec: name,
                plaintext,
                aad,
            },
        )
        .await
    {
        Ok(r) => transit_data(serde_json::json!({
            "ciphertext": to_vault_ct(encode_direct(r.algorithm, &r.ciphertext)),
            "key_version": r.key_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_encrypt", started, resp)
}

async fn transit_decrypt(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<TransitDecryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_decrypt", started, to_http_response(err)),
    };
    let ciphertext = match from_vault_ct(&body.ciphertext) {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_decrypt", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.context.as_deref(), "context") {
        Ok(a) => a,
        Err(err) => return finish(&state, "transit_decrypt", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .decrypt(
            &ctx,
            DecryptRequest {
                namespace: transit_ns(&state),
                key_spec: name,
                ciphertext,
                aad,
                key_version: body.key_version,
            },
        )
        .await
    {
        Ok(r) => transit_data(serde_json::json!({
            "plaintext": SecretBase64::from_secret(&r.plaintext),
            "key_version": r.key_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_decrypt", started, resp)
}

async fn transit_rewrap(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<TransitDecryptBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_rewrap", started, to_http_response(err)),
    };
    let ciphertext = match from_vault_ct(&body.ciphertext) {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_rewrap", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.context.as_deref(), "context") {
        Ok(a) => a,
        Err(err) => return finish(&state, "transit_rewrap", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .rewrap(
            &ctx,
            RewrapRequest {
                namespace: transit_ns(&state),
                key_spec: name,
                ciphertext,
                aad,
                key_version: body.key_version,
            },
        )
        .await
    {
        Ok(r) => transit_data(serde_json::json!({
            "ciphertext": to_vault_ct(encode_direct(r.algorithm, &r.ciphertext)),
            "key_version": r.key_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_rewrap", started, resp)
}

#[derive(Deserialize, Default)]
struct TransitDatakeyBody {
    context: Option<String>,
}

async fn transit_datakey(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<TransitDatakeyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_datakey", started, to_http_response(err)),
    };
    let aad = match decode_std_base64_opt(body.context.as_deref(), "context") {
        Ok(a) => a,
        Err(err) => return finish(&state, "transit_datakey", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .generate_data_key(
            &ctx,
            GenerateDataKeyRequest {
                namespace: transit_ns(&state),
                key_spec: name,
                aad,
                return_plaintext: true,
            },
        )
        .await
    {
        Ok(r) => transit_data(serde_json::json!({
            "plaintext": r.plaintext.as_ref().map(SecretBase64::from_secret),
            "ciphertext": to_vault_ct(encode_rest(&r.wrapped_key)),
            "key_version": r.key_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_datakey", started, resp)
}

async fn transit_create_key(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    ApiJson(body): ApiJson<TransitCreateKeyBody>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_key_create", started, to_http_response(err)),
    };
    if let Some(t) = &body.key_type {
        if t != "aes256-gcm96" {
            return finish(
                &state,
                "transit_key_create",
                started,
                to_http_response(CoreError::InvalidInput(format!(
                    "unsupported transit key type '{t}': only aes256-gcm96"
                ))),
            );
        }
    }
    let resp = match state
        .service
        .create_key_spec(
            &ctx,
            CreateKeySpecRequest {
                namespace: transit_ns(&state),
                name: name.clone(),
                algorithm: CipherAlgorithm::HkdfAes256Gcm,
                ff1_format: None,
                allowed_ops: KeyUsageFlags::ALL,
                require_aad: false,
                max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES as u32,
                rotation_policy: RotationPolicy {
                    auto_rotate: false,
                    interval_secs: None,
                    next_rotation_at: None,
                },
            },
        )
        .await
    {
        Ok(spec) => transit_data(serde_json::json!({
            "name": spec.name,
            "type": "aes256-gcm96",
            "latest_version": spec.current_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_key_create", started, resp)
}

async fn transit_read_key(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_key_read", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .get_key_spec(&ctx, transit_ns(&state), name)
        .await
    {
        Ok(spec) => transit_data(serde_json::json!({
            "name": spec.name,
            "type": "aes256-gcm96",
            "latest_version": spec.current_version,
            "min_decryption_version": spec.min_decryption_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_key_read", started, resp)
}

async fn transit_rotate_key(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let started = Instant::now();
    let ctx = match transit_auth(&state, &headers, &peer, &connect_info).await {
        Ok(c) => c,
        Err(err) => return finish(&state, "transit_key_rotate", started, to_http_response(err)),
    };
    let resp = match state
        .service
        .rotate_key_spec(&ctx, transit_ns(&state), name)
        .await
    {
        Ok(spec) => transit_data(serde_json::json!({
            "name": spec.name,
            "latest_version": spec.current_version,
        })),
        Err(err) => to_http_response(err),
    };
    finish(&state, "transit_key_rotate", started, resp)
}
