//! Axum HTTP/REST transport adapter calling `strongbox_service::VaultService`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use strongbox_core::types::DEFAULT_MAX_PAYLOAD_BYTES;
use strongbox_core::{
    AuditQuery, AuthRequest, Authenticator, CipherAlgorithm, CoreError, KeyState, KeyUsageFlags,
    PolicyRule, RotationPolicy, SecretBytes, SubjectType,
};
use strongbox_crypto::{decode_rest, encode_hex_32, encode_rest};
use strongbox_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    GenerateDataKeyRequest, InitRequest, RequestContext, RewrapRequest, UpdateKeySpecPolicyRequest,
    VaultService,
};
use tower::limit::ConcurrencyLimitLayer;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{to_error_body, to_http_response, ErrorBody};
use crate::tls::PeerIdentities;

const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY: usize = 1024;
const MAX_REQUEST_ID_LEN: usize = 128;

/// REST transport hardening and CORS configuration.
#[derive(Debug, Clone)]
pub struct RestConfig {
    pub cors_allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub max_concurrency: usize,
}

impl Default for RestConfig {
    fn default() -> Self {
        Self {
            cors_allowed_origins: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        }
    }
}

#[derive(Clone)]
struct AppState {
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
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

fn decode_rest_ciphertext_safe(s: &str, field: &str) -> Result<Vec<u8>, CoreError> {
    decode_rest(s).map_err(|_| {
        CoreError::InvalidInput(format!(
            "invalid {field}: expected 'sbx:v1:<base64url-no-pad>'"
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

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&PeerIdentities>,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
) -> Result<RequestContext, CoreError> {
    let mut auth_req = AuthRequest {
        bearer_token: extract_bearer_token(headers)?,
        ..Default::default()
    };
    if let Some(peer) = peer {
        peer.apply_to_auth_request(&mut auth_req);
    }
    let principal = state
        .authenticator
        .authenticate(&auth_req)
        .await?
        .ok_or(CoreError::Unauthenticated)?;

    Ok(RequestContext {
        principal,
        request_id: extract_request_id(headers),
        client_addr: connect_info.map(|c| c.0.to_string()),
    })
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

/// Builds the Axum [`Router`] exposing every REST route in Spec Section 10.
pub fn build_router(
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
    config: RestConfig,
) -> Router {
    let state = AppState {
        service,
        authenticator,
    };
    let cors = build_cors_layer(&config.cors_allowed_origins);

    let middleware = ServiceBuilder::new()
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        .layer(ConcurrencyLimitLayer::new(config.max_concurrency))
        .layer(cors);

    Router::new()
        // System plane
        .route("/v1/sys/health", get(sys_health))
        .route("/v1/sys/seal-status", get(sys_seal_status))
        .route("/v1/sys/audit-pubkey", get(sys_audit_pubkey))
        .route("/v1/sys/init", post(sys_init))
        .route("/v1/sys/unseal", post(sys_unseal))
        .route("/v1/sys/seal", post(sys_seal))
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
            "/v1/namespaces/{ns}/policies/{name}",
            get(get_policy).delete(delete_policy),
        )
        .route(
            "/v1/namespaces/{ns}/policies/{name}/bindings",
            post(bind_policy),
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
    seal_state: strongbox_core::SealState,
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
struct SealStatusBody {
    state: strongbox_core::SealState,
    seal_type: String,
    threshold: Option<u8>,
    shares: Option<u8>,
}

async fn sys_seal_status(State(state): State<AppState>) -> Response {
    let s = state.service.seal_status().await;
    (
        StatusCode::OK,
        Json(SealStatusBody {
            state: s.state,
            seal_type: s.seal_type,
            threshold: s.threshold,
            shares: s.shares,
        }),
    )
        .into_response()
}

#[derive(Serialize)]
struct AuditPubkeyBody {
    algorithm: &'static str,
    public_key: String,
    public_key_hex: String,
}

async fn sys_audit_pubkey(State(state): State<AppState>) -> Response {
    match state.service.audit_pubkey().await {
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
    }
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
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct InitResponseBody {
    shares: Vec<SecretBase64>,
    bootstrap_token: SecretTokenString,
    default_namespace_id: Uuid,
    system_admin_policy_id: Uuid,
    metadata: SealMetadataBody,
}

async fn sys_init(State(state): State<AppState>, Json(body): Json<InitBody>) -> Response {
    let resp = match state
        .service
        .init(InitRequest {
            threshold: body.threshold,
            shares: body.shares,
        })
        .await
    {
        Ok(r) => r,
        Err(err) => return to_http_response(err),
    };
    let bootstrap_token = match SecretTokenString::from_secret(&resp.bootstrap_token) {
        Ok(t) => t,
        Err(err) => return to_http_response(err),
    };
    let shares = resp.shares.iter().map(SecretBase64::from_secret).collect();
    (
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
                created_at: resp.metadata.created_at,
            },
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct UnsealBody {
    share: String,
}

async fn sys_unseal(State(state): State<AppState>, Json(body): Json<UnsealBody>) -> Response {
    let share = match decode_std_base64_secret(&body.share, "share") {
        Ok(s) => s,
        Err(err) => return to_http_response(err),
    };
    match state.service.unseal(share).await {
        Ok(progress) => (StatusCode::OK, Json(progress)).into_response(),
        Err(err) => to_http_response(err),
    }
}

#[derive(Serialize)]
struct SealBody {
    sealed: bool,
    audit_warning: Option<String>,
}

async fn sys_seal(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.seal(&ctx).await {
        Ok(resp) => (
            StatusCode::OK,
            Json(SealBody {
                sealed: resp.sealed,
                audit_warning: resp.audit_warning,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    }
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
    Json(body): Json<CreateNamespaceBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.create_namespace(&ctx, body.name).await {
        Ok(ns) => (StatusCode::CREATED, Json(ns)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn list_namespaces(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.list_namespaces(&ctx).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn get_namespace(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.get_namespace(&ctx, ns).await {
        Ok(found) => (StatusCode::OK, Json(found)).into_response(),
        Err(err) => to_http_response(err),
    }
}

// ---------------------------------------------------------------------------
// Control Plane: Key Specs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateKeySpecBody {
    name: String,
    #[serde(default)]
    algorithm: CipherAlgorithm,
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
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<CreateKeySpecBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let allowed_ops = match body.allowed_ops {
        Some(bits) => match KeyUsageFlags::from_bits(bits) {
            Some(flags) => flags,
            None => {
                return to_http_response(CoreError::InvalidInput(
                    "invalid allowed_ops flags".into(),
                ));
            }
        },
        None => KeyUsageFlags::ALL,
    };
    match state
        .service
        .create_key_spec(
            &ctx,
            CreateKeySpecRequest {
                namespace: ns,
                name: body.name,
                algorithm: body.algorithm,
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
    }
}

async fn list_key_specs(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.list_key_specs(&ctx, ns).await {
        Ok(specs) => (StatusCode::OK, Json(specs)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn get_key_spec(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.get_key_spec(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<UpdateKeySpecPolicyBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let allowed_ops = match body.allowed_ops {
        Some(bits) => match KeyUsageFlags::from_bits(bits) {
            Some(flags) => Some(flags),
            None => {
                return to_http_response(CoreError::InvalidInput(
                    "invalid allowed_ops flags".into(),
                ));
            }
        },
        None => None,
    };
    match state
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
    }
}

async fn rotate_key_spec(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.rotate_key_spec(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    }
}

#[derive(Default, Deserialize)]
struct ScheduleDeleteBody {
    grace_period_secs: Option<u64>,
}

async fn schedule_key_deletion(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    body_bytes: Bytes,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let body: ScheduleDeleteBody = if body_bytes.is_empty() {
        ScheduleDeleteBody::default()
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return to_http_response(CoreError::InvalidInput("invalid JSON body".into()));
            }
        }
    };
    match state
        .service
        .schedule_key_deletion(&ctx, ns, key, body.grace_period_secs)
        .await
    {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn cancel_key_deletion(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.cancel_key_deletion(&ctx, ns, key).await {
        Ok(spec) => (StatusCode::OK, Json(spec)).into_response(),
        Err(err) => to_http_response(err),
    }
}

#[derive(Serialize)]
struct PurgeVersionsBody {
    purged_versions: u64,
}

async fn purge_old_versions(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.purge_old_versions(&ctx, ns, key).await {
        Ok(purged_versions) => (StatusCode::OK, Json(PurgeVersionsBody { purged_versions }))
            .into_response(),
        Err(err) => to_http_response(err),
    }
}

// ---------------------------------------------------------------------------
// Control Plane: Policies & Bindings
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreatePolicyBody {
    name: String,
    rules: Vec<PolicyRule>,
}

async fn create_policy(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<CreatePolicyBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state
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
    }
}

async fn list_policies(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.list_policies(&ctx, ns).await {
        Ok(policies) => (StatusCode::OK, Json(policies)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn get_policy(
    State(state): State<AppState>,
    Path((ns, name)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.get_policy(&ctx, ns, name).await {
        Ok(policy) => (StatusCode::OK, Json(policy)).into_response(),
        Err(err) => to_http_response(err),
    }
}

async fn delete_policy(
    State(state): State<AppState>,
    Path((ns, name)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.delete_policy(&ctx, ns, name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => to_http_response(err),
    }
}

#[derive(Deserialize)]
struct BindPolicyBody {
    subject_type: SubjectType,
    subject_id: String,
}

async fn bind_policy(
    State(state): State<AppState>,
    Path((ns, name)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BindPolicyBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state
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
    }
}

async fn unbind_policy(
    State(state): State<AppState>,
    Path((ns, _policy_name, id)): Path<(String, String, Uuid)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.unbind_policy(&ctx, ns, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => to_http_response(err),
    }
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
    metadata: strongbox_core::ServiceTokenMetadata,
}

async fn create_token(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<CreateTokenBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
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
        Err(err) => return to_http_response(err),
    };
    let token = match SecretTokenString::from_secret(&resp.token) {
        Ok(t) => t,
        Err(err) => return to_http_response(err),
    };
    (
        StatusCode::CREATED,
        Json(CreateTokenResponseBody {
            token,
            metadata: resp.metadata,
        }),
    )
        .into_response()
}

async fn list_tokens(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.list_tokens(&ctx, ns).await {
        Ok(tokens) => (StatusCode::OK, Json(tokens)).into_response(),
        Err(err) => to_http_response(err),
    }
}

#[derive(Serialize)]
struct RevokeTokenBody {
    revoked: bool,
}

async fn revoke_token(
    State(state): State<AppState>,
    Path((ns, id)): Path<(String, Uuid)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    match state.service.revoke_token(&ctx, ns, id).await {
        Ok(revoked) => (StatusCode::OK, Json(RevokeTokenBody { revoked })).into_response(),
        Err(err) => to_http_response(err),
    }
}

fn parse_optional_ts(params: &HashMap<String, String>, key: &str) -> Result<Option<DateTime<Utc>>, CoreError> {
    let Some(raw) = params.get(key) else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(|_| CoreError::InvalidInput(format!("invalid RFC3339 timestamp in {key}")))
}

fn parse_u64_param(params: &HashMap<String, String>, key: &str) -> Result<u64, CoreError> {
    let Some(raw) = params.get(key) else {
        return Ok(0);
    };
    raw.parse::<u64>()
        .map_err(|_| CoreError::InvalidInput(format!("invalid integer in {key}")))
}

async fn query_audit(
    State(state): State<AppState>,
    Path(ns): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let from = match parse_optional_ts(&params, "from") {
        Ok(v) => v,
        Err(err) => return to_http_response(err),
    };
    let to = match parse_optional_ts(&params, "to") {
        Ok(v) => v,
        Err(err) => return to_http_response(err),
    };
    let offset = match parse_u64_param(&params, "offset") {
        Ok(v) => v,
        Err(err) => return to_http_response(err),
    };
    let limit = match parse_u64_param(&params, "limit") {
        Ok(v) => v,
        Err(err) => return to_http_response(err),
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
    match state.service.query_audit(&ctx, Some(ns), query).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(err) => to_http_response(err),
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<EncryptBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let plaintext = match decode_std_base64_secret(&body.plaintext, "plaintext") {
        Ok(p) => p,
        Err(err) => return to_http_response(err),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return to_http_response(err),
    };
    match state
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
                ciphertext: encode_rest(&resp.ciphertext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<DecryptBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let ciphertext = match decode_rest_ciphertext_safe(&body.ciphertext, "ciphertext") {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return to_http_response(err),
    };
    match state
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
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<RewrapBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let ciphertext = match decode_rest_ciphertext_safe(&body.ciphertext, "ciphertext") {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return to_http_response(err),
    };
    match state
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
                ciphertext: encode_rest(&resp.ciphertext),
                key_version: resp.key_version,
            }),
        )
            .into_response(),
        Err(err) => to_http_response(err),
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BatchEncryptBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return to_http_response(CoreError::BatchTooLarge {
            max: max_batch,
            actual: body.items.len(),
        });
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
        Err(err) => return to_http_response(err),
    };
    let mut svc_iter = svc_results.into_iter();
    let results = pre_errors
        .into_iter()
        .map(|slot| match slot {
            Some(err_body) => BatchItemResult::Error(err_body),
            None => match svc_iter.next() {
                Some(Ok(ok)) => BatchItemResult::Ok(EncryptBodyResponse {
                    ciphertext: encode_rest(&ok.ciphertext),
                    key_version: ok.key_version,
                }),
                Some(Err(err)) => BatchItemResult::Error(to_error_body(&err)),
                None => BatchItemResult::Error(to_error_body(&CoreError::Internal(
                    "batch response length mismatch".into(),
                ))),
            },
        })
        .collect();

    (StatusCode::OK, Json(BatchResponseBody { results })).into_response()
}

#[derive(Deserialize)]
struct BatchDecryptBody {
    items: Vec<DecryptBody>,
}

async fn batch_decrypt(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BatchDecryptBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return to_http_response(CoreError::BatchTooLarge {
            max: max_batch,
            actual: body.items.len(),
        });
    }

    let mut pre_errors: Vec<Option<ErrorBody>> = Vec::with_capacity(body.items.len());
    let mut valid_items: Vec<BatchDecryptItem> = Vec::with_capacity(body.items.len());
    for item in body.items {
        let parsed = decode_rest_ciphertext_safe(&item.ciphertext, "ciphertext").and_then(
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
        Err(err) => return to_http_response(err),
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

    (StatusCode::OK, Json(BatchResponseBody { results })).into_response()
}

#[derive(Deserialize)]
struct BatchRewrapBody {
    items: Vec<RewrapBody>,
}

async fn batch_rewrap(
    State(state): State<AppState>,
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<BatchRewrapBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };

    let max_batch = state.service.config().max_batch_size;
    if body.items.len() > max_batch {
        return to_http_response(CoreError::BatchTooLarge {
            max: max_batch,
            actual: body.items.len(),
        });
    }

    let mut pre_errors: Vec<Option<ErrorBody>> = Vec::with_capacity(body.items.len());
    let mut valid_items: Vec<BatchRewrapItem> = Vec::with_capacity(body.items.len());
    for item in body.items {
        let parsed = decode_rest_ciphertext_safe(&item.ciphertext, "ciphertext").and_then(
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
        Err(err) => return to_http_response(err),
    };
    let mut svc_iter = svc_results.into_iter();
    let results = pre_errors
        .into_iter()
        .map(|slot| match slot {
            Some(err_body) => BatchItemResult::Error(err_body),
            None => match svc_iter.next() {
                Some(Ok(ok)) => BatchItemResult::Ok(RewrapBodyResponse {
                    ciphertext: encode_rest(&ok.ciphertext),
                    key_version: ok.key_version,
                }),
                Some(Err(err)) => BatchItemResult::Error(to_error_body(&err)),
                None => BatchItemResult::Error(to_error_body(&CoreError::Internal(
                    "batch response length mismatch".into(),
                ))),
            },
        })
        .collect();

    (StatusCode::OK, Json(BatchResponseBody { results })).into_response()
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<GenerateDataKeyBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    if let Some(bits) = body.key_bits {
        if bits != 256 {
            return to_http_response(CoreError::InvalidInput(
                "only 256-bit data keys are supported".into(),
            ));
        }
    }
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return to_http_response(err),
    };
    match state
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
    }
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
    Path((ns, key)): Path<(String, String)>,
    headers: HeaderMap,
    peer: Option<Extension<PeerIdentities>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<DecryptDataKeyBody>,
) -> Response {
    let ctx = match authenticate(
        &state,
        &headers,
        peer.as_ref().map(|e| &e.0),
        connect_info.as_ref().map(|e| &e.0),
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return to_http_response(err),
    };
    let wrapped_key = match decode_rest_ciphertext_safe(&body.wrapped_key, "wrapped_key") {
        Ok(k) => k,
        Err(err) => return to_http_response(err),
    };
    let aad = match decode_std_base64_opt(body.aad.as_deref(), "aad") {
        Ok(a) => a,
        Err(err) => return to_http_response(err),
    };
    match state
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
    }
}
