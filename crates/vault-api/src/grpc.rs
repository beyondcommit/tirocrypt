//! Tonic gRPC transport adapter calling `vault_service::VaultService`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use time::OffsetDateTime;
use prost_types::Timestamp;
use vault_core::types::DEFAULT_MAX_PAYLOAD_BYTES;
use vault_core::{
    Action, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuthMethod, AuthRequest,
    Authenticator, ChainStatus, CipherAlgorithm, CoreError, Effect, KeySpec, KeyState,
    KeyUsageFlags, KeyVersionMetadata, Namespace, Pagination, Policy, PolicyBinding, PolicyRule,
    RekeyStatus, RotationPolicy, SealMigrationTarget, SealState, SecretBytes,
    ServiceTokenMetadata, SubjectType, VersionState,
};
use vault_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    GenerateDataKeyRequest, InitRequest, RekeyInitRequest, RekeyUpdateRequest, RequestContext,
    RewrapRequest, SealStatusResponse, UpdateKeySpecPolicyRequest, ValidatePolicyRequest,
    VaultService,
};
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{error_code, to_error_body, to_tonic_status};
use crate::proto::vault_service_server::VaultService as TonicVaultService;
use crate::proto::{self, batch_decrypt_result, batch_encrypt_result, batch_rewrap_result};
use crate::rate_limit::{RateLimitConfig, RateLimiter, RateTier};
use crate::tls::extract_peer_identities;

const MAX_REQUEST_ID_LEN: usize = 128;

/// Tonic gRPC service delegating every RPC to [`VaultService`].
pub struct GrpcVaultService {
    trusted_proxies: crate::TrustedProxies,
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
    rate_limiter: Arc<RateLimiter>,
}

impl GrpcVaultService {
    pub fn with_trusted_proxies(mut self, proxies: crate::TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    fn client_ip<T>(&self, req: &tonic::Request<T>) -> Option<IpAddr> {
        req.remote_addr().map(|addr| self.trusted_proxies.resolve(
            addr.ip(),
            req.metadata().get_all("x-forwarded-for").iter().map(|v| v.as_encoded_bytes()),
        ))
    }

    /// Constructs a new gRPC adapter backed by `service` and `authenticator` with default rate limiting.
    pub fn new(service: Arc<VaultService>, authenticator: Arc<dyn Authenticator>) -> Self {
        Self::with_rate_limiter(
            service,
            authenticator,
            Arc::new(RateLimiter::new(RateLimitConfig::default())),
        )
    }

    /// Constructs a new gRPC adapter with an explicit [`RateLimiter`].
    pub fn with_rate_limiter(
        service: Arc<VaultService>,
        authenticator: Arc<dyn Authenticator>,
        rate_limiter: Arc<RateLimiter>,
    ) -> Self {
        Self {
            service,
            authenticator,
            rate_limiter,
            trusted_proxies: Default::default(),
        }
    }

    #[allow(clippy::result_large_err)]
    fn check_rate_limit(
        &self,
        remote_addr: Option<IpAddr>,
        tier: RateTier,
    ) -> Result<(), Status> {
        let ip = remote_addr
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        if let Err(retry_after_secs) = self.rate_limiter.check(ip, tier) {
            self.service.metrics().record_rate_limited(tier.as_label());
            return Err(to_tonic_status(CoreError::RateLimited { retry_after_secs }));
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn finish<T>(
        &self,
        op: &'static str,
        started: Instant,
        res: Result<Response<T>, Status>,
    ) -> Result<Response<T>, Status> {
        let outcome = match &res {
            Ok(_) => "ok",
            Err(status)
                if matches!(status.code(), Code::Unauthenticated | Code::PermissionDenied) =>
            {
                "denied"
            }
            Err(_) => "error",
        };
        self.service
            .metrics()
            .record_request(op, outcome, started.elapsed().as_secs_f64());
        res
    }

    async fn record_auth_failure_best_effort(
        &self,
        method_hint: Option<AuthMethod>,
        request_id: String,
        client_addr: Option<String>,
        err: &CoreError,
    ) {
        if let Err(audit_err) = self
            .service
            .record_auth_failure(method_hint, request_id, client_addr, error_code(err))
            .await
        {
            tracing::warn!(error = %audit_err, "failed to record auth failure audit event");
        }
    }

    #[allow(clippy::result_large_err)]
    async fn authenticate<T>(&self, req: &Request<T>) -> Result<RequestContext, Status> {
        let request_id = extract_request_id(req);
        let client_addr = self.client_ip(req).map(|ip| ip.to_string());
        let has_auth_header = req.metadata().get("authorization").is_some();
        let has_mtls = req.peer_certs().is_some_and(|certs| !certs.is_empty());

        let bearer_token = match extract_bearer_token(req) {
            Ok(tok) => tok,
            Err(err) => {
                let hint = infer_auth_method_hint(has_auth_header, has_mtls, None);
                self.record_auth_failure_best_effort(hint, request_id, client_addr, &err)
                    .await;
                return Err(to_tonic_status(err));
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
        if let Some(certs) = req.peer_certs() {
            let identities = extract_peer_identities(certs.as_slice());
            identities.apply_to_auth_request(&mut auth_req);
        }
        let principal = match self.authenticator.authenticate(&auth_req).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                let err = CoreError::Unauthenticated;
                self.record_auth_failure_best_effort(method_hint, request_id, client_addr, &err)
                    .await;
                return Err(to_tonic_status(err));
            }
            Err(err) => {
                self.record_auth_failure_best_effort(method_hint, request_id, client_addr, &err)
                    .await;
                return Err(to_tonic_status(err));
            }
        };

        Ok(RequestContext {
            principal,
            request_id,
            client_addr,
        })
    }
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

fn extract_bearer_token<T>(req: &Request<T>) -> Result<Option<SecretBytes>, CoreError> {
    let Some(raw) = req.metadata().get("authorization") else {
        return Ok(None);
    };
    let s = raw.to_str().map_err(|_| CoreError::Unauthenticated)?;
    let Some((scheme, token)) = s.split_once(' ') else {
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

fn extract_request_id<T>(req: &Request<T>) -> String {
    req.metadata()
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

fn to_proto_ts(dt: OffsetDateTime) -> Timestamp {
    Timestamp {
        seconds: dt.unix_timestamp(),
        nanos: dt.nanosecond() as i32,
    }
}

fn from_proto_ts(ts: Timestamp, field: &str) -> Result<OffsetDateTime, CoreError> {
    let nanos = u32::try_from(ts.nanos)
        .map_err(|_| CoreError::InvalidInput(format!("invalid nanos in {field}")))?;
    OffsetDateTime::from_unix_timestamp(ts.seconds)
        .and_then(|dt| dt.replace_nanosecond(nanos))
        .map_err(|_| CoreError::InvalidInput(format!("invalid timestamp in {field}")))
}

fn parse_uuid_field(raw: &str, field: &str) -> Result<Uuid, CoreError> {
    Uuid::parse_str(raw).map_err(|_| CoreError::InvalidInput(format!("invalid UUID in {field}")))
}

fn to_u8_field(val: u32, field: &str) -> Result<u8, CoreError> {
    u8::try_from(val)
        .map_err(|_| CoreError::InvalidInput(format!("{field} must fit in 0..=255")))
}

fn to_proto_error(err: &CoreError) -> proto::ErrorDetail {
    let body = to_error_body(err);
    proto::ErrorDetail {
        code: body.code.to_string(),
        message: body.message,
    }
}

fn to_proto_seal_state(s: SealState) -> i32 {
    match s {
        SealState::Uninitialized => proto::SealState::Uninitialized as i32,
        SealState::Sealed => proto::SealState::Sealed as i32,
        SealState::Unsealed => proto::SealState::Unsealed as i32,
    }
}

fn to_proto_seal_status(s: SealStatusResponse) -> proto::SealStatusResponse {
    proto::SealStatusResponse {
        state: to_proto_seal_state(s.state),
        seal_type: s.seal_type,
        threshold: s.threshold.map(u32::from),
        shares: s.shares.map(u32::from),
        progress: u32::from(s.progress),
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

fn to_proto_algorithm(a: CipherAlgorithm) -> i32 {
    match a {
        CipherAlgorithm::HkdfAes256Gcm => proto::CipherAlgorithm::HkdfAes256Gcm as i32,
        CipherAlgorithm::Aes256GcmSiv => proto::CipherAlgorithm::Aes256GcmSiv as i32,
        CipherAlgorithm::FpeFf1 => proto::CipherAlgorithm::FpeFf1 as i32,
        CipherAlgorithm::XChaCha20Poly1305 => proto::CipherAlgorithm::Xchacha20Poly1305 as i32,
    }
}

fn from_proto_algorithm(val: i32) -> Result<CipherAlgorithm, CoreError> {
    match proto::CipherAlgorithm::try_from(val) {
        Ok(proto::CipherAlgorithm::Unspecified)
        | Ok(proto::CipherAlgorithm::HkdfAes256Gcm) => Ok(CipherAlgorithm::HkdfAes256Gcm),
        Ok(proto::CipherAlgorithm::Aes256GcmSiv) => Ok(CipherAlgorithm::Aes256GcmSiv),
        Ok(proto::CipherAlgorithm::FpeFf1) => Ok(CipherAlgorithm::FpeFf1),
        Ok(proto::CipherAlgorithm::Xchacha20Poly1305) => Ok(CipherAlgorithm::XChaCha20Poly1305),
        Err(_) => Err(CoreError::InvalidInput("unknown cipher algorithm".into())),
    }
}

fn from_proto_key_state(val: i32) -> Result<KeyState, CoreError> {
    match proto::KeyStateKind::try_from(val) {
        Ok(proto::KeyStateKind::Active) => Ok(KeyState::Active),
        Ok(proto::KeyStateKind::DecryptOnly) => Ok(KeyState::DecryptOnly),
        Ok(proto::KeyStateKind::Disabled) => Ok(KeyState::Disabled),
        Ok(proto::KeyStateKind::PendingDeletion) => Err(CoreError::InvalidInput(
            "use ScheduleKeyDeletion to enter PendingDeletion".into(),
        )),
        Ok(proto::KeyStateKind::Unspecified) | Err(_) => {
            Err(CoreError::InvalidInput("invalid key state".into()))
        }
    }
}

fn to_proto_effect(e: Effect) -> i32 {
    match e {
        Effect::Allow => proto::Effect::Allow as i32,
        Effect::Deny => proto::Effect::Deny as i32,
    }
}

fn from_proto_effect(val: i32) -> Result<Effect, CoreError> {
    match proto::Effect::try_from(val) {
        Ok(proto::Effect::Allow) => Ok(Effect::Allow),
        Ok(proto::Effect::Deny) => Ok(Effect::Deny),
        Ok(proto::Effect::Unspecified) | Err(_) => {
            Err(CoreError::InvalidInput("invalid policy effect".into()))
        }
    }
}

fn to_proto_action(a: Action) -> i32 {
    match a {
        Action::Encrypt => proto::Action::Encrypt as i32,
        Action::Decrypt => proto::Action::Decrypt as i32,
        Action::Rewrap => proto::Action::Rewrap as i32,
        Action::GenerateDataKey => proto::Action::GenerateDataKey as i32,
        Action::DecryptDataKey => proto::Action::DecryptDataKey as i32,
        Action::RewrapDataKey => proto::Action::RewrapDataKey as i32,
        Action::KeyRead => proto::Action::KeyRead as i32,
        Action::KeyCreate => proto::Action::KeyCreate as i32,
        Action::KeyUpdate => proto::Action::KeyUpdate as i32,
        Action::KeyRotate => proto::Action::KeyRotate as i32,
        Action::KeyDelete => proto::Action::KeyDelete as i32,
        Action::PolicyAdmin => proto::Action::PolicyAdmin as i32,
        Action::TokenAdmin => proto::Action::TokenAdmin as i32,
        Action::AuditRead => proto::Action::AuditRead as i32,
        Action::NamespaceAdmin => proto::Action::NamespaceAdmin as i32,
        Action::SystemAdmin => proto::Action::SystemAdmin as i32,
    }
}

fn from_proto_action(val: i32) -> Result<Action, CoreError> {
    match proto::Action::try_from(val) {
        Ok(proto::Action::Encrypt) => Ok(Action::Encrypt),
        Ok(proto::Action::Decrypt) => Ok(Action::Decrypt),
        Ok(proto::Action::Rewrap) => Ok(Action::Rewrap),
        Ok(proto::Action::GenerateDataKey) => Ok(Action::GenerateDataKey),
        Ok(proto::Action::DecryptDataKey) => Ok(Action::DecryptDataKey),
        Ok(proto::Action::RewrapDataKey) => Ok(Action::RewrapDataKey),
        Ok(proto::Action::KeyRead) => Ok(Action::KeyRead),
        Ok(proto::Action::KeyCreate) => Ok(Action::KeyCreate),
        Ok(proto::Action::KeyUpdate) => Ok(Action::KeyUpdate),
        Ok(proto::Action::KeyRotate) => Ok(Action::KeyRotate),
        Ok(proto::Action::KeyDelete) => Ok(Action::KeyDelete),
        Ok(proto::Action::PolicyAdmin) => Ok(Action::PolicyAdmin),
        Ok(proto::Action::TokenAdmin) => Ok(Action::TokenAdmin),
        Ok(proto::Action::AuditRead) => Ok(Action::AuditRead),
        Ok(proto::Action::NamespaceAdmin) => Ok(Action::NamespaceAdmin),
        Ok(proto::Action::SystemAdmin) => Ok(Action::SystemAdmin),
        Ok(proto::Action::Unspecified) | Err(_) => {
            Err(CoreError::InvalidInput("invalid policy action".into()))
        }
    }
}

fn to_proto_subject_type(s: SubjectType) -> i32 {
    match s {
        SubjectType::Principal => proto::SubjectType::Principal as i32,
        SubjectType::Role => proto::SubjectType::Role as i32,
    }
}

fn from_proto_subject_type(val: i32) -> Result<SubjectType, CoreError> {
    match proto::SubjectType::try_from(val) {
        Ok(proto::SubjectType::Principal) => Ok(SubjectType::Principal),
        Ok(proto::SubjectType::Role) => Ok(SubjectType::Role),
        Ok(proto::SubjectType::Unspecified) | Err(_) => {
            Err(CoreError::InvalidInput("invalid subject_type".into()))
        }
    }
}

fn to_proto_auth_method(m: AuthMethod) -> i32 {
    match m {
        AuthMethod::ScopedToken => proto::AuthMethod::ScopedToken as i32,
        AuthMethod::OidcJwt => proto::AuthMethod::OidcJwt as i32,
        AuthMethod::Mtls => proto::AuthMethod::Mtls as i32,
    }
}

fn to_proto_audit_outcome(o: AuditOutcome) -> i32 {
    match o {
        AuditOutcome::Success => proto::AuditOutcome::Success as i32,
        AuditOutcome::Denied => proto::AuditOutcome::Denied as i32,
        AuditOutcome::Error => proto::AuditOutcome::Error as i32,
    }
}

fn to_proto_chain_status(c: ChainStatus) -> i32 {
    match c {
        ChainStatus::Signed => proto::ChainStatus::Signed as i32,
        ChainStatus::UnsealedPending => proto::ChainStatus::UnsealedPending as i32,
    }
}

fn to_proto_namespace(ns: Namespace) -> proto::Namespace {
    proto::Namespace {
        id: ns.id.to_string(),
        name: ns.name,
        created_at: Some(to_proto_ts(ns.created_at)),
        deleted_at: ns.deleted_at.map(to_proto_ts),
    }
}

fn to_proto_rotation_policy(p: RotationPolicy) -> proto::RotationPolicy {
    proto::RotationPolicy {
        auto_rotate: p.auto_rotate,
        interval_secs: p.interval_secs,
        next_rotation_at: p.next_rotation_at.map(to_proto_ts),
    }
}

fn from_proto_rotation_policy(p: Option<proto::RotationPolicy>) -> RotationPolicy {
    match p {
        Some(rp) => RotationPolicy {
            auto_rotate: rp.auto_rotate,
            interval_secs: rp.interval_secs,
            next_rotation_at: None,
        },
        None => RotationPolicy::default(),
    }
}

fn to_proto_key_spec(spec: KeySpec) -> proto::KeySpec {
    let (state, delete_after) = match spec.state {
        KeyState::Active => (proto::KeyStateKind::Active as i32, None),
        KeyState::DecryptOnly => (proto::KeyStateKind::DecryptOnly as i32, None),
        KeyState::Disabled => (proto::KeyStateKind::Disabled as i32, None),
        KeyState::PendingDeletion { delete_after } => (
            proto::KeyStateKind::PendingDeletion as i32,
            Some(to_proto_ts(delete_after)),
        ),
    };
    proto::KeySpec {
        id: spec.id.to_string(),
        namespace_id: spec.namespace_id.to_string(),
        name: spec.name,
        algorithm: to_proto_algorithm(spec.algorithm),
        ff1_format: match spec.algorithm_params {
            vault_core::AlgorithmParams::Ff1 { format } => Some(format),
            _ => None,
        },
        allowed_ops: u32::from(spec.allowed_ops.bits()),
        current_version: spec.current_version,
        min_decryption_version: spec.min_decryption_version,
        require_aad: spec.require_aad,
        max_payload_bytes: spec.max_payload_bytes,
        rotation_policy: Some(to_proto_rotation_policy(spec.rotation_policy)),
        state,
        delete_after,
        created_at: Some(to_proto_ts(spec.created_at)),
        updated_at: Some(to_proto_ts(spec.updated_at)),
    }
}

fn to_proto_policy(policy: Policy) -> proto::Policy {
    proto::Policy {
        id: policy.id.to_string(),
        namespace_id: policy.namespace_id.to_string(),
        name: policy.name,
        rules: policy
            .rules
            .into_iter()
            .map(|r| proto::PolicyRule {
                effect: to_proto_effect(r.effect),
                key_spec_pattern: r.key_spec_pattern,
                actions: r.actions.into_iter().map(to_proto_action).collect(),
                algorithms: r.algorithms.iter().map(|a| to_proto_algorithm(*a)).collect(),
            })
            .collect(),
        created_at: Some(to_proto_ts(policy.created_at)),
        updated_at: Some(to_proto_ts(policy.updated_at)),
    }
}

fn to_proto_binding(binding: PolicyBinding) -> proto::PolicyBinding {
    proto::PolicyBinding {
        id: binding.id.to_string(),
        namespace_id: binding.namespace_id.to_string(),
        policy_id: binding.policy_id.to_string(),
        subject_type: to_proto_subject_type(binding.subject_type),
        subject_id: binding.subject_id,
        created_at: Some(to_proto_ts(binding.created_at)),
    }
}

fn to_proto_token_metadata(meta: ServiceTokenMetadata) -> proto::ServiceTokenMetadata {
    proto::ServiceTokenMetadata {
        id: meta.id.to_string(),
        namespace_id: meta.namespace_id.to_string(),
        name: meta.name,
        policy_ids: meta.policy_ids.into_iter().map(|id| id.to_string()).collect(),
        created_by: meta.created_by,
        created_at: Some(to_proto_ts(meta.created_at)),
        expires_at: Some(to_proto_ts(meta.expires_at)),
        revoked_at: meta.revoked_at.map(to_proto_ts),
    }
}

fn to_proto_audit_event(ev: AuditEvent) -> proto::AuditEvent {
    proto::AuditEvent {
        event_id: ev.event_id.to_string(),
        node_id: ev.node_id,
        boot_id: ev.boot_id,
        seq: ev.seq,
        timestamp: Some(to_proto_ts(ev.timestamp)),
        request_id: ev.request_id,
        namespace_id: ev.namespace_id.map(|id| id.to_string()),
        principal_id: ev.principal_id,
        auth_method: ev.auth_method.map(to_proto_auth_method),
        action: ev.action,
        resource_key_spec: ev.resource_key_spec,
        resource_key_version: ev.resource_key_version,
        outcome: to_proto_audit_outcome(ev.outcome),
        error_code: ev.error_code,
        aad_sha256: ev.aad_sha256,
        client_addr: ev.client_addr,
        chain_status: to_proto_chain_status(ev.chain_status),
        prev_hash: ev.prev_hash,
        event_hash: ev.event_hash,
        signature: ev.signature,
    }
}

fn to_proto_audit_page(page: AuditPage) -> proto::AuditPage {
    proto::AuditPage {
        events: page.events.into_iter().map(to_proto_audit_event).collect(),
        total: page.total,
        offset: page.offset,
        limit: page.limit,
    }
}

fn to_proto_rekey_status(status: RekeyStatus) -> proto::RekeyStatusResponse {
    proto::RekeyStatusResponse {
        active: status.active,
        progress: u32::from(status.progress),
        required_threshold: u32::from(status.required_threshold),
        new_shares: u32::from(status.new_shares),
        new_threshold: u32::from(status.new_threshold),
        generation: status.generation,
    }
}

fn to_proto_version_state(state: VersionState) -> i32 {
    match state {
        VersionState::Active => proto::VersionState::Active as i32,
        VersionState::DecryptOnly => proto::VersionState::DecryptOnly as i32,
        VersionState::Destroyed => proto::VersionState::Destroyed as i32,
    }
}

fn to_proto_key_version_metadata(meta: KeyVersionMetadata) -> proto::KeyVersionMetadata {
    proto::KeyVersionMetadata {
        version: meta.version,
        state: to_proto_version_state(meta.state),
        created_at: Some(to_proto_ts(meta.created_at)),
    }
}

fn build_pagination(offset: Option<u64>, limit: Option<u64>) -> Pagination {
    Pagination {
        offset: offset.unwrap_or(0),
        limit: limit.unwrap_or(0),
    }
}

fn parse_policy_rules(rules: Vec<proto::PolicyRule>) -> Result<Vec<PolicyRule>, CoreError> {
    let mut parsed = Vec::with_capacity(rules.len());
    for rule in rules {
        let effect = from_proto_effect(rule.effect)?;
        let mut actions = Vec::with_capacity(rule.actions.len());
        for act in rule.actions {
            actions.push(from_proto_action(act)?);
        }
        let mut algorithms = Vec::with_capacity(rule.algorithms.len());
        for raw in rule.algorithms {
            // Unlike key specs (where Unspecified defaults), an
            // unspecified entry in a restriction list must not
            // silently become a concrete algorithm.
            if raw == proto::CipherAlgorithm::Unspecified as i32 {
                return Err(CoreError::InvalidInput(
                    "policy rule algorithm must not be unspecified".into(),
                ));
            }
            algorithms.push(from_proto_algorithm(raw)?);
        }
        parsed.push(PolicyRule {
            effect,
            key_spec_pattern: rule.key_spec_pattern,
            actions,
            algorithms,
        });
    }
    Ok(parsed)
}

fn parse_allowed_ops(raw: u32) -> Result<KeyUsageFlags, CoreError> {
    let bits = to_u8_field(raw, "allowed_ops")?;
    KeyUsageFlags::from_bits(bits)
        .ok_or_else(|| CoreError::InvalidInput("invalid allowed_ops flags".into()))
}

#[tonic::async_trait]
impl TonicVaultService for GrpcVaultService {
    // -----------------------------------------------------------------------
    // System Plane
    // -----------------------------------------------------------------------

    async fn health(
        &self,
        _request: Request<proto::HealthRequest>,
    ) -> Result<Response<proto::HealthResponse>, Status> {
        let h = self.service.health().await;
        Ok(Response::new(proto::HealthResponse {
            status: h.status,
            seal_state: to_proto_seal_state(h.seal_state),
            initialized: h.initialized,
            sealed: h.sealed,
        }))
    }

    async fn seal_status(
        &self,
        request: Request<proto::SealStatusRequest>,
    ) -> Result<Response<proto::SealStatusResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("seal_status", started, Err(status));
        }
        let s = self.service.seal_status().await;
        self.finish(
            "seal_status",
            started,
            Ok(Response::new(to_proto_seal_status(s))),
        )
    }

    async fn audit_pubkey(
        &self,
        request: Request<proto::AuditPubkeyRequest>,
    ) -> Result<Response<proto::AuditPubkeyResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("audit_pubkey", started, Err(status));
        }
        let res = match self.service.audit_pubkey().await {
            Some(pk) => Ok(Response::new(proto::AuditPubkeyResponse {
                public_key: pk.to_vec(),
                algorithm: "ed25519".into(),
            })),
            None => {
                let h = self.service.health().await;
                let err = if !h.initialized {
                    CoreError::Uninitialized
                } else {
                    CoreError::Sealed
                };
                Err(to_tonic_status(err))
            }
        };
        self.finish("audit_pubkey", started, res)
    }

    async fn init(
        &self,
        request: Request<proto::InitRequest>,
    ) -> Result<Response<proto::InitResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::Unseal) {
            return self.finish("init", started, Err(status));
        }
        let req = request.into_inner();
        let threshold = match to_u8_field(req.threshold, "threshold") {
            Ok(v) => v,
            Err(err) => return self.finish("init", started, Err(to_tonic_status(err))),
        };
        let shares = match to_u8_field(req.shares, "shares") {
            Ok(v) => v,
            Err(err) => return self.finish("init", started, Err(to_tonic_status(err))),
        };
        let resp = match self.service.init(InitRequest { threshold, shares }).await {
            Ok(r) => r,
            Err(err) => return self.finish("init", started, Err(to_tonic_status(err))),
        };
        let bootstrap_token = match std::str::from_utf8(resp.bootstrap_token.as_bytes()) {
            Ok(t) => t.to_owned(),
            Err(_) => {
                return self.finish(
                    "init",
                    started,
                    Err(to_tonic_status(CoreError::Internal(
                        "invalid bootstrap token".into(),
                    ))),
                );
            }
        };
        self.finish(
            "init",
            started,
            Ok(Response::new(proto::InitResponse {
                shares: resp.shares.iter().map(|s| s.as_bytes().to_vec()).collect(),
                bootstrap_token,
                default_namespace_id: resp.default_namespace_id.to_string(),
                system_admin_policy_id: resp.system_admin_policy_id.to_string(),
                metadata: Some(proto::SealMetadata {
                    seal_type: resp.metadata.seal_type,
                    threshold: u32::from(resp.metadata.threshold),
                    shares: u32::from(resp.metadata.shares),
                    created_at: Some(to_proto_ts(resp.metadata.created_at)),
                    generation: resp.metadata.generation,
                }),
                auto_unseal_warning: resp.auto_unseal_warning,
            })),
        )
    }

    async fn unseal(
        &self,
        request: Request<proto::UnsealRequest>,
    ) -> Result<Response<proto::UnsealResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::Unseal) {
            return self.finish("unseal", started, Err(status));
        }
        let share = SecretBytes::new(request.into_inner().share);
        let res = self
            .service
            .unseal(share)
            .await
            .map(|progress| {
                Response::new(proto::UnsealResponse {
                    sealed: progress.sealed,
                    threshold: u32::from(progress.threshold),
                    progress: u32::from(progress.progress),
                })
            })
            .map_err(to_tonic_status);
        self.finish("unseal", started, res)
    }

    async fn auto_unseal(
        &self,
        request: Request<proto::AutoUnsealRequest>,
    ) -> Result<Response<proto::SealStatusResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::Unseal) {
            return self.finish("auto_unseal", started, Err(status));
        }
        let res = self
            .service
            .auto_unseal()
            .await
            .map(|status| Response::new(to_proto_seal_status(status)))
            .map_err(to_tonic_status);
        self.finish("auto_unseal", started, res)
    }

    async fn seal(
        &self,
        request: Request<proto::SealRequest>,
    ) -> Result<Response<proto::SealResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("seal", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("seal", started, Err(status)),
        };
        let res = self
            .service
            .seal(&ctx)
            .await
            .map(|resp| {
                Response::new(proto::SealResponse {
                    sealed: resp.sealed,
                    audit_warning: resp.audit_warning,
                })
            })
            .map_err(to_tonic_status);
        self.finish("seal", started, res)
    }

    async fn migrate_seal(
        &self,
        request: Request<proto::MigrateSealRequest>,
    ) -> Result<Response<proto::SealStatusResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::Unseal) {
            let mut req = request.into_inner();
            for s in &mut req.shares {
                s.zeroize();
            }
            return self.finish("seal_migrate", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => {
                let mut req = request.into_inner();
                for s in &mut req.shares {
                    s.zeroize();
                }
                return self.finish("seal_migrate", started, Err(status));
            }
        };
        let mut req = request.into_inner();
        let target = match parse_seal_migration_target(&req.target) {
            Ok(t) => t,
            Err(err) => {
                for s in &mut req.shares {
                    s.zeroize();
                }
                return self.finish("seal_migrate", started, Err(to_tonic_status(err)));
            }
        };
        let shares = req.shares.drain(..).map(SecretBytes::new).collect();
        let res = self
            .service
            .migrate_seal(&ctx, target, shares)
            .await
            .map(|status| Response::new(to_proto_seal_status(status)))
            .map_err(to_tonic_status);
        self.finish("seal_migrate", started, res)
    }

    async fn rekey_init(
        &self,
        request: Request<proto::RekeyInitRequest>,
    ) -> Result<Response<proto::RekeyInitResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("rekey_init", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("rekey_init", started, Err(status)),
        };
        let req = request.into_inner();
        let new_shares = match to_u8_field(req.new_shares, "new_shares") {
            Ok(v) => v,
            Err(err) => return self.finish("rekey_init", started, Err(to_tonic_status(err))),
        };
        let new_threshold = match to_u8_field(req.new_threshold, "new_threshold") {
            Ok(v) => v,
            Err(err) => return self.finish("rekey_init", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .rekey_init(
                &ctx,
                RekeyInitRequest {
                    new_shares,
                    new_threshold,
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::RekeyInitResponse {
                    nonce: resp.nonce,
                    status: Some(to_proto_rekey_status(resp.status)),
                })
            })
            .map_err(to_tonic_status);
        self.finish("rekey_init", started, res)
    }

    async fn rekey_status(
        &self,
        request: Request<proto::RekeyStatusRequest>,
    ) -> Result<Response<proto::RekeyStatusResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("rekey_status", started, Err(status));
        }
        let status = self.service.rekey_status().await;
        self.finish(
            "rekey_status",
            started,
            Ok(Response::new(to_proto_rekey_status(status))),
        )
    }

    async fn rekey_update(
        &self,
        request: Request<proto::RekeyUpdateRequest>,
    ) -> Result<Response<proto::RekeyUpdateResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::Unseal) {
            return self.finish("rekey_update", started, Err(status));
        }
        let req = request.into_inner();
        let res = self
            .service
            .rekey_update(RekeyUpdateRequest {
                nonce: req.nonce,
                share: SecretBytes::new(req.share),
            })
            .await
            .map(|resp| {
                Response::new(proto::RekeyUpdateResponse {
                    complete: resp.complete,
                    status: Some(to_proto_rekey_status(resp.status)),
                    shares: resp
                        .shares
                        .unwrap_or_default()
                        .iter()
                        .map(|s| s.as_bytes().to_vec())
                        .collect(),
                    audit_warning: resp.audit_warning,
                })
            })
            .map_err(to_tonic_status);
        self.finish("rekey_update", started, res)
    }

    async fn rekey_cancel(
        &self,
        request: Request<proto::RekeyCancelRequest>,
    ) -> Result<Response<proto::RekeyStatusResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("rekey_cancel", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("rekey_cancel", started, Err(status)),
        };
        let res = self
            .service
            .rekey_cancel(&ctx)
            .await
            .map(|status| Response::new(to_proto_rekey_status(status)))
            .map_err(to_tonic_status);
        self.finish("rekey_cancel", started, res)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Namespaces
    // -----------------------------------------------------------------------

    async fn create_namespace(
        &self,
        request: Request<proto::CreateNamespaceRequest>,
    ) -> Result<Response<proto::Namespace>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("namespace_create", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("namespace_create", started, Err(status)),
        };
        let res = self
            .service
            .create_namespace(&ctx, request.into_inner().name)
            .await
            .map(|ns| Response::new(to_proto_namespace(ns)))
            .map_err(to_tonic_status);
        self.finish("namespace_create", started, res)
    }

    async fn list_namespaces(
        &self,
        request: Request<proto::ListNamespacesRequest>,
    ) -> Result<Response<proto::ListNamespacesResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("namespace_list", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("namespace_list", started, Err(status)),
        };
        let req = request.into_inner();
        let pagination = build_pagination(req.offset, req.limit);
        let res = self
            .service
            .list_namespaces_paged(&ctx, pagination)
            .await
            .map(|page| {
                Response::new(proto::ListNamespacesResponse {
                    namespaces: page.items.into_iter().map(to_proto_namespace).collect(),
                    total: page.total,
                    next_offset: page.next_offset,
                })
            })
            .map_err(to_tonic_status);
        self.finish("namespace_list", started, res)
    }

    async fn get_namespace(
        &self,
        request: Request<proto::GetNamespaceRequest>,
    ) -> Result<Response<proto::Namespace>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("namespace_get", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("namespace_get", started, Err(status)),
        };
        let res = self
            .service
            .get_namespace(&ctx, request.into_inner().name)
            .await
            .map(|ns| Response::new(to_proto_namespace(ns)))
            .map_err(to_tonic_status);
        self.finish("namespace_get", started, res)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Key Specs
    // -----------------------------------------------------------------------

    async fn create_key_spec(
        &self,
        request: Request<proto::CreateKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_create", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_create", started, Err(status)),
        };
        let req = request.into_inner();
        let algorithm = match from_proto_algorithm(req.algorithm) {
            Ok(a) => a,
            Err(err) => return self.finish("key_create", started, Err(to_tonic_status(err))),
        };
        let allowed_ops = match req.allowed_ops {
            Some(raw) => match parse_allowed_ops(raw) {
                Ok(flags) => flags,
                Err(err) => return self.finish("key_create", started, Err(to_tonic_status(err))),
            },
            None if algorithm == CipherAlgorithm::FpeFf1 => KeyUsageFlags::DIRECT,
            None => KeyUsageFlags::ALL,
        };
        let max_payload_bytes = req
            .max_payload_bytes
            .unwrap_or_else(|| u32::try_from(DEFAULT_MAX_PAYLOAD_BYTES).unwrap_or(u32::MAX));
        let res = self
            .service
            .create_key_spec(
                &ctx,
                CreateKeySpecRequest {
                    namespace: req.namespace,
                    name: req.name,
                    algorithm,
                    ff1_format: req.ff1_format,
                    allowed_ops,
                    require_aad: req.require_aad,
                    max_payload_bytes,
                    rotation_policy: from_proto_rotation_policy(req.rotation_policy),
                },
            )
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_create", started, res)
    }

    async fn list_key_specs(
        &self,
        request: Request<proto::ListKeySpecsRequest>,
    ) -> Result<Response<proto::ListKeySpecsResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_list", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_list", started, Err(status)),
        };
        let req = request.into_inner();
        let pagination = build_pagination(req.offset, req.limit);
        let res = self
            .service
            .list_key_specs_paged(&ctx, req.namespace, pagination)
            .await
            .map(|page| {
                Response::new(proto::ListKeySpecsResponse {
                    key_specs: page.items.into_iter().map(to_proto_key_spec).collect(),
                    total: page.total,
                    next_offset: page.next_offset,
                })
            })
            .map_err(to_tonic_status);
        self.finish("key_list", started, res)
    }

    async fn get_key_spec(
        &self,
        request: Request<proto::GetKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_get", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_get", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .get_key_spec(&ctx, req.namespace, req.name)
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_get", started, res)
    }

    async fn list_key_versions(
        &self,
        request: Request<proto::ListKeyVersionsRequest>,
    ) -> Result<Response<proto::ListKeyVersionsResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_list_versions", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_list_versions", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .list_key_versions(&ctx, req.namespace, req.name)
            .await
            .map(|versions| {
                Response::new(proto::ListKeyVersionsResponse {
                    versions: versions
                        .into_iter()
                        .map(to_proto_key_version_metadata)
                        .collect(),
                })
            })
            .map_err(to_tonic_status);
        self.finish("key_list_versions", started, res)
    }

    async fn update_key_spec_policy(
        &self,
        request: Request<proto::UpdateKeySpecPolicyRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_update_policy", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_update_policy", started, Err(status)),
        };
        let req = request.into_inner();
        let allowed_ops = match req.allowed_ops.map(parse_allowed_ops).transpose() {
            Ok(v) => v,
            Err(err) => {
                return self.finish("key_update_policy", started, Err(to_tonic_status(err)));
            }
        };
        let state = match req.state.map(from_proto_key_state).transpose() {
            Ok(v) => v,
            Err(err) => {
                return self.finish("key_update_policy", started, Err(to_tonic_status(err)));
            }
        };
        let res = self
            .service
            .update_key_spec_policy(
                &ctx,
                UpdateKeySpecPolicyRequest {
                    namespace: req.namespace,
                    name: req.name,
                    allowed_ops,
                    min_decryption_version: req.min_decryption_version,
                    require_aad: req.require_aad,
                    max_payload_bytes: req.max_payload_bytes,
                    rotation_policy: req
                        .rotation_policy
                        .map(|rp| from_proto_rotation_policy(Some(rp))),
                    state,
                },
            )
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_update_policy", started, res)
    }

    async fn rotate_key_spec(
        &self,
        request: Request<proto::RotateKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_rotate", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_rotate", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .rotate_key_spec(&ctx, req.namespace, req.name)
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_rotate", started, res)
    }

    async fn schedule_key_deletion(
        &self,
        request: Request<proto::ScheduleKeyDeletionRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_schedule_delete", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_schedule_delete", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .schedule_key_deletion(&ctx, req.namespace, req.name, req.grace_period_secs)
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_schedule_delete", started, res)
    }

    async fn cancel_key_deletion(
        &self,
        request: Request<proto::CancelKeyDeletionRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_cancel_delete", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_cancel_delete", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .cancel_key_deletion(&ctx, req.namespace, req.name)
            .await
            .map(|spec| Response::new(to_proto_key_spec(spec)))
            .map_err(to_tonic_status);
        self.finish("key_cancel_delete", started, res)
    }

    async fn purge_old_versions(
        &self,
        request: Request<proto::PurgeOldVersionsRequest>,
    ) -> Result<Response<proto::PurgeOldVersionsResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("key_purge_versions", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("key_purge_versions", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .purge_old_versions(&ctx, req.namespace, req.name)
            .await
            .map(|purged_versions| Response::new(proto::PurgeOldVersionsResponse { purged_versions }))
            .map_err(to_tonic_status);
        self.finish("key_purge_versions", started, res)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Policies & Bindings
    // -----------------------------------------------------------------------

    async fn create_policy(
        &self,
        request: Request<proto::CreatePolicyRequest>,
    ) -> Result<Response<proto::Policy>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_create", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_create", started, Err(status)),
        };
        let req = request.into_inner();
        let rules = match parse_policy_rules(req.rules) {
            Ok(r) => r,
            Err(err) => return self.finish("policy_create", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .create_policy(
                &ctx,
                CreatePolicyRequest {
                    namespace: req.namespace,
                    name: req.name,
                    rules,
                },
            )
            .await
            .map(|policy| Response::new(to_proto_policy(policy)))
            .map_err(to_tonic_status);
        self.finish("policy_create", started, res)
    }

    async fn validate_policy(
        &self,
        request: Request<proto::ValidatePolicyRequest>,
    ) -> Result<Response<proto::PolicyValidation>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_validate", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_validate", started, Err(status)),
        };
        let req = request.into_inner();
        let rules = match parse_policy_rules(req.rules) {
            Ok(r) => r,
            Err(err) => return self.finish("policy_validate", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .validate_policy(
                &ctx,
                ValidatePolicyRequest {
                    namespace: req.namespace,
                    name: req.name,
                    rules,
                },
            )
            .await
            .map(|validation| {
                Response::new(proto::PolicyValidation {
                    name: validation.name,
                    valid: validation.valid,
                    rule_count: validation.rule_count as u64,
                })
            })
            .map_err(to_tonic_status);
        self.finish("policy_validate", started, res)
    }

    async fn update_policy(
        &self,
        request: Request<proto::UpdatePolicyRequest>,
    ) -> Result<Response<proto::Policy>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_update", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_update", started, Err(status)),
        };
        let req = request.into_inner();
        let rules = match parse_policy_rules(req.rules) {
            Ok(r) => r,
            Err(err) => return self.finish("policy_update", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .update_policy(&ctx, req.namespace, req.name, rules)
            .await
            .map(|policy| Response::new(to_proto_policy(policy)))
            .map_err(to_tonic_status);
        self.finish("policy_update", started, res)
    }

    async fn list_policies(
        &self,
        request: Request<proto::ListPoliciesRequest>,
    ) -> Result<Response<proto::ListPoliciesResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_list", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_list", started, Err(status)),
        };
        let req = request.into_inner();
        let pagination = build_pagination(req.offset, req.limit);
        let res = self
            .service
            .list_policies_paged(&ctx, req.namespace, pagination)
            .await
            .map(|page| {
                Response::new(proto::ListPoliciesResponse {
                    policies: page.items.into_iter().map(to_proto_policy).collect(),
                    total: page.total,
                    next_offset: page.next_offset,
                })
            })
            .map_err(to_tonic_status);
        self.finish("policy_list", started, res)
    }

    async fn get_policy(
        &self,
        request: Request<proto::GetPolicyRequest>,
    ) -> Result<Response<proto::Policy>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_get", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_get", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .get_policy(&ctx, req.namespace, req.name)
            .await
            .map(|policy| Response::new(to_proto_policy(policy)))
            .map_err(to_tonic_status);
        self.finish("policy_get", started, res)
    }

    async fn delete_policy(
        &self,
        request: Request<proto::DeletePolicyRequest>,
    ) -> Result<Response<proto::DeletePolicyResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_delete", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_delete", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .delete_policy(&ctx, req.namespace, req.name)
            .await
            .map(|()| Response::new(proto::DeletePolicyResponse {}))
            .map_err(to_tonic_status);
        self.finish("policy_delete", started, res)
    }

    async fn bind_policy(
        &self,
        request: Request<proto::BindPolicyRequest>,
    ) -> Result<Response<proto::PolicyBinding>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_bind", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_bind", started, Err(status)),
        };
        let req = request.into_inner();
        let subject_type = match from_proto_subject_type(req.subject_type) {
            Ok(v) => v,
            Err(err) => return self.finish("policy_bind", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .bind_policy(
                &ctx,
                BindPolicyRequest {
                    namespace: req.namespace,
                    policy_name: req.policy_name,
                    subject_type,
                    subject_id: req.subject_id,
                },
            )
            .await
            .map(|binding| Response::new(to_proto_binding(binding)))
            .map_err(to_tonic_status);
        self.finish("policy_bind", started, res)
    }

    async fn list_policy_bindings(
        &self,
        request: Request<proto::ListPolicyBindingsRequest>,
    ) -> Result<Response<proto::ListPolicyBindingsResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_list_bindings", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_list_bindings", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .list_policy_bindings(&ctx, req.namespace, req.policy_name)
            .await
            .map(|bindings| {
                Response::new(proto::ListPolicyBindingsResponse {
                    bindings: bindings.into_iter().map(to_proto_binding).collect(),
                })
            })
            .map_err(to_tonic_status);
        self.finish("policy_list_bindings", started, res)
    }

    async fn unbind_policy(
        &self,
        request: Request<proto::UnbindPolicyRequest>,
    ) -> Result<Response<proto::UnbindPolicyResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("policy_unbind", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("policy_unbind", started, Err(status)),
        };
        let req = request.into_inner();
        let binding_id = match parse_uuid_field(&req.binding_id, "binding_id") {
            Ok(id) => id,
            Err(err) => return self.finish("policy_unbind", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .unbind_policy(&ctx, req.namespace, binding_id)
            .await
            .map(|()| Response::new(proto::UnbindPolicyResponse {}))
            .map_err(to_tonic_status);
        self.finish("policy_unbind", started, res)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Tokens & Audit Logs
    // -----------------------------------------------------------------------

    async fn create_token(
        &self,
        request: Request<proto::CreateTokenRequest>,
    ) -> Result<Response<proto::CreateTokenResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("token_create", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("token_create", started, Err(status)),
        };
        let req = request.into_inner();
        let mut policy_ids = Vec::with_capacity(req.policy_ids.len());
        for pid in &req.policy_ids {
            match parse_uuid_field(pid, "policy_ids") {
                Ok(id) => policy_ids.push(id),
                Err(err) => return self.finish("token_create", started, Err(to_tonic_status(err))),
            }
        }
        let resp = match self
            .service
            .create_token(
                &ctx,
                CreateTokenRequest {
                    namespace: req.namespace,
                    name: req.name,
                    policy_ids,
                    ttl_secs: req.ttl_secs,
                },
            )
            .await
        {
            Ok(r) => r,
            Err(err) => return self.finish("token_create", started, Err(to_tonic_status(err))),
        };
        let token = match std::str::from_utf8(resp.token.as_bytes()) {
            Ok(t) => t.to_owned(),
            Err(_) => {
                return self.finish(
                    "token_create",
                    started,
                    Err(to_tonic_status(CoreError::Internal(
                        "invalid generated token".into(),
                    ))),
                );
            }
        };
        self.finish(
            "token_create",
            started,
            Ok(Response::new(proto::CreateTokenResponse {
                token,
                metadata: Some(to_proto_token_metadata(resp.metadata)),
            })),
        )
    }

    async fn list_tokens(
        &self,
        request: Request<proto::ListTokensRequest>,
    ) -> Result<Response<proto::ListTokensResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("token_list", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("token_list", started, Err(status)),
        };
        let req = request.into_inner();
        let pagination = build_pagination(req.offset, req.limit);
        let res = self
            .service
            .list_tokens_paged(&ctx, req.namespace, pagination)
            .await
            .map(|page| {
                Response::new(proto::ListTokensResponse {
                    tokens: page.items.into_iter().map(to_proto_token_metadata).collect(),
                    total: page.total,
                    next_offset: page.next_offset,
                })
            })
            .map_err(to_tonic_status);
        self.finish("token_list", started, res)
    }

    async fn revoke_token(
        &self,
        request: Request<proto::RevokeTokenRequest>,
    ) -> Result<Response<proto::RevokeTokenResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("token_revoke", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("token_revoke", started, Err(status)),
        };
        let req = request.into_inner();
        let token_id = match parse_uuid_field(&req.token_id, "token_id") {
            Ok(id) => id,
            Err(err) => return self.finish("token_revoke", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .revoke_token(&ctx, req.namespace, token_id)
            .await
            .map(|revoked| Response::new(proto::RevokeTokenResponse { revoked }))
            .map_err(to_tonic_status);
        self.finish("token_revoke", started, res)
    }

    async fn query_audit(
        &self,
        request: Request<proto::QueryAuditRequest>,
    ) -> Result<Response<proto::AuditPage>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("audit_query", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("audit_query", started, Err(status)),
        };
        let req = request.into_inner();
        let from = match req.from.map(|ts| from_proto_ts(ts, "from")).transpose() {
            Ok(v) => v,
            Err(err) => return self.finish("audit_query", started, Err(to_tonic_status(err))),
        };
        let to = match req.to.map(|ts| from_proto_ts(ts, "to")).transpose() {
            Ok(v) => v,
            Err(err) => return self.finish("audit_query", started, Err(to_tonic_status(err))),
        };
        let res = self
            .service
            .query_audit(
                &ctx,
                req.namespace,
                AuditQuery {
                    namespace_id: None,
                    action: req.action,
                    key_spec: req.key_spec,
                    from,
                    to,
                    offset: req.offset,
                    limit: req.limit,
                },
            )
            .await
            .map(|page| Response::new(to_proto_audit_page(page)))
            .map_err(to_tonic_status);
        self.finish("audit_query", started, res)
    }

    // -----------------------------------------------------------------------
    // Data Plane
    // -----------------------------------------------------------------------

    async fn encrypt(
        &self,
        request: Request<proto::EncryptRequest>,
    ) -> Result<Response<proto::EncryptResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("encrypt", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("encrypt", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .encrypt(
                &ctx,
                EncryptRequest {
                    namespace: req.namespace,
                    key_spec: req.key_spec,
                    plaintext: SecretBytes::new(req.plaintext),
                    aad: req.aad,
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::EncryptResponse {
                    ciphertext: resp.ciphertext,
                    key_version: resp.key_version,
                })
            })
            .map_err(to_tonic_status);
        self.finish("encrypt", started, res)
    }

    async fn decrypt(
        &self,
        request: Request<proto::DecryptRequest>,
    ) -> Result<Response<proto::DecryptResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("decrypt", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("decrypt", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .decrypt(
                &ctx,
                DecryptRequest {
                    namespace: req.namespace,
                    key_spec: req.key_spec,
                    ciphertext: req.ciphertext,
                    aad: req.aad,
                    key_version: req.key_version,
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::DecryptResponse {
                    plaintext: resp.plaintext.as_bytes().to_vec(),
                    key_version: resp.key_version,
                })
            })
            .map_err(to_tonic_status);
        self.finish("decrypt", started, res)
    }

    async fn rewrap(
        &self,
        request: Request<proto::RewrapRequest>,
    ) -> Result<Response<proto::RewrapResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("rewrap", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("rewrap", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .rewrap(
                &ctx,
                RewrapRequest {
                    namespace: req.namespace,
                    key_spec: req.key_spec,
                    ciphertext: req.ciphertext,
                    aad: req.aad,
                    key_version: req.key_version,
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::RewrapResponse {
                    ciphertext: resp.ciphertext,
                    key_version: resp.key_version,
                })
            })
            .map_err(to_tonic_status);
        self.finish("rewrap", started, res)
    }

    async fn batch_encrypt(
        &self,
        request: Request<proto::BatchEncryptRequest>,
    ) -> Result<Response<proto::BatchEncryptResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("batch_encrypt", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("batch_encrypt", started, Err(status)),
        };
        let req = request.into_inner();
        let items = req
            .items
            .into_iter()
            .map(|i| BatchEncryptItem {
                plaintext: SecretBytes::new(i.plaintext),
                aad: i.aad,
            })
            .collect();
        let res = self
            .service
            .batch_encrypt(&ctx, req.namespace, req.key_spec, items)
            .await
            .map(|results| {
                Response::new(proto::BatchEncryptResponse {
                    results: results
                        .into_iter()
                        .map(|res| proto::BatchEncryptResult {
                            result: Some(match res {
                                Ok(ok) => batch_encrypt_result::Result::Ok(proto::EncryptResponse {
                                    ciphertext: ok.ciphertext,
                                    key_version: ok.key_version,
                                }),
                                Err(err) => batch_encrypt_result::Result::Error(to_proto_error(&err)),
                            }),
                        })
                        .collect(),
                })
            })
            .map_err(to_tonic_status);
        self.finish("batch_encrypt", started, res)
    }

    async fn batch_decrypt(
        &self,
        request: Request<proto::BatchDecryptRequest>,
    ) -> Result<Response<proto::BatchDecryptResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("batch_decrypt", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("batch_decrypt", started, Err(status)),
        };
        let req = request.into_inner();
        let items = req
            .items
            .into_iter()
            .map(|i| BatchDecryptItem {
                ciphertext: i.ciphertext,
                aad: i.aad,
                key_version: i.key_version,
            })
            .collect();
        let res = self
            .service
            .batch_decrypt(&ctx, req.namespace, req.key_spec, items)
            .await
            .map(|results| {
                Response::new(proto::BatchDecryptResponse {
                    results: results
                        .into_iter()
                        .map(|res| proto::BatchDecryptResult {
                            result: Some(match res {
                                Ok(ok) => batch_decrypt_result::Result::Ok(proto::DecryptResponse {
                                    plaintext: ok.plaintext.as_bytes().to_vec(),
                                    key_version: ok.key_version,
                                }),
                                Err(err) => batch_decrypt_result::Result::Error(to_proto_error(&err)),
                            }),
                        })
                        .collect(),
                })
            })
            .map_err(to_tonic_status);
        self.finish("batch_decrypt", started, res)
    }

    async fn batch_rewrap(
        &self,
        request: Request<proto::BatchRewrapRequest>,
    ) -> Result<Response<proto::BatchRewrapResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("batch_rewrap", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("batch_rewrap", started, Err(status)),
        };
        let req = request.into_inner();
        let items = req
            .items
            .into_iter()
            .map(|i| BatchRewrapItem {
                ciphertext: i.ciphertext,
                aad: i.aad,
                key_version: i.key_version,
            })
            .collect();
        let res = self
            .service
            .batch_rewrap(&ctx, req.namespace, req.key_spec, items)
            .await
            .map(|results| {
                Response::new(proto::BatchRewrapResponse {
                    results: results
                        .into_iter()
                        .map(|res| proto::BatchRewrapResult {
                            result: Some(match res {
                                Ok(ok) => batch_rewrap_result::Result::Ok(proto::RewrapResponse {
                                    ciphertext: ok.ciphertext,
                                    key_version: ok.key_version,
                                }),
                                Err(err) => batch_rewrap_result::Result::Error(to_proto_error(&err)),
                            }),
                        })
                        .collect(),
                })
            })
            .map_err(to_tonic_status);
        self.finish("batch_rewrap", started, res)
    }

    async fn generate_data_key(
        &self,
        request: Request<proto::GenerateDataKeyRequest>,
    ) -> Result<Response<proto::GenerateDataKeyResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("generate_data_key", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("generate_data_key", started, Err(status)),
        };
        let req = request.into_inner();
        if let Some(bits) = req.key_bits {
            if bits != 0 && bits != 256 {
                return self.finish(
                    "generate_data_key",
                    started,
                    Err(to_tonic_status(CoreError::InvalidInput(
                        "only 256-bit data keys are supported".into(),
                    ))),
                );
            }
        }
        let res = self
            .service
            .generate_data_key(
                &ctx,
                GenerateDataKeyRequest {
                    namespace: req.namespace,
                    key_spec: req.key_spec,
                    aad: req.aad,
                    return_plaintext: req.return_plaintext.unwrap_or(true),
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::GenerateDataKeyResponse {
                    plaintext_key: resp.plaintext.as_ref().map(|p| p.as_bytes().to_vec()),
                    wrapped_key: resp.wrapped_key,
                    key_version: resp.key_version,
                })
            })
            .map_err(to_tonic_status);
        self.finish("generate_data_key", started, res)
    }

    async fn decrypt_data_key(
        &self,
        request: Request<proto::DecryptDataKeyRequest>,
    ) -> Result<Response<proto::DecryptDataKeyResponse>, Status> {
        let started = Instant::now();
        if let Err(status) = self.check_rate_limit(self.client_ip(&request), RateTier::General) {
            return self.finish("decrypt_data_key", started, Err(status));
        }
        let ctx = match self.authenticate(&request).await {
            Ok(c) => c,
            Err(status) => return self.finish("decrypt_data_key", started, Err(status)),
        };
        let req = request.into_inner();
        let res = self
            .service
            .decrypt_data_key(
                &ctx,
                DecryptDataKeyRequest {
                    namespace: req.namespace,
                    key_spec: req.key_spec,
                    wrapped_key: req.wrapped_key,
                    aad: req.aad,
                    key_version: req.key_version,
                },
            )
            .await
            .map(|resp| {
                Response::new(proto::DecryptDataKeyResponse {
                    plaintext_key: resp.plaintext.as_bytes().to_vec(),
                    key_version: resp.key_version,
                })
            })
            .map_err(to_tonic_status);
        self.finish("decrypt_data_key", started, res)
    }
}
