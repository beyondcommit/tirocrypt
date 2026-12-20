//! Tonic gRPC transport adapter calling `strongbox_service::VaultService`.

use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use prost_types::Timestamp;
use strongbox_core::types::DEFAULT_MAX_PAYLOAD_BYTES;
use strongbox_core::{
    Action, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuthMethod, AuthRequest,
    Authenticator, ChainStatus, CipherAlgorithm, CoreError, Effect, KeySpec, KeyState,
    KeyUsageFlags, Namespace, Policy, PolicyBinding, PolicyRule, RotationPolicy, SealState,
    SecretBytes, ServiceTokenMetadata, SubjectType,
};
use strongbox_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    GenerateDataKeyRequest, InitRequest, RequestContext, RewrapRequest, UpdateKeySpecPolicyRequest,
    VaultService,
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::error::{to_error_body, to_tonic_status};
use crate::proto::vault_service_server::VaultService as GrpcVaultService;
use crate::proto::{self, batch_decrypt_result, batch_encrypt_result, batch_rewrap_result};
use crate::tls::extract_peer_identities;

const MAX_REQUEST_ID_LEN: usize = 128;

/// Tonic gRPC service delegating every RPC to [`VaultService`].
pub struct StrongboxGrpcService {
    service: Arc<VaultService>,
    authenticator: Arc<dyn Authenticator>,
}

impl StrongboxGrpcService {
    /// Constructs a new gRPC adapter backed by `service` and `authenticator`.
    pub fn new(service: Arc<VaultService>, authenticator: Arc<dyn Authenticator>) -> Self {
        Self {
            service,
            authenticator,
        }
    }

    #[allow(clippy::result_large_err)]
    async fn authenticate<T>(&self, req: &Request<T>) -> Result<RequestContext, Status> {
        let bearer_token = extract_bearer_token(req).map_err(to_tonic_status)?;
        let mut auth_req = AuthRequest {
            bearer_token,
            ..Default::default()
        };
        if let Some(certs) = req.peer_certs() {
            let identities = extract_peer_identities(certs.as_slice());
            identities.apply_to_auth_request(&mut auth_req);
        }
        let principal = self
            .authenticator
            .authenticate(&auth_req)
            .await
            .map_err(to_tonic_status)?
            .ok_or_else(|| to_tonic_status(CoreError::Unauthenticated))?;

        Ok(RequestContext {
            principal,
            request_id: extract_request_id(req),
            client_addr: req.remote_addr().map(|a| a.to_string()),
        })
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

fn to_proto_ts(dt: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    }
}

fn from_proto_ts(ts: Timestamp, field: &str) -> Result<DateTime<Utc>, CoreError> {
    let nanos = u32::try_from(ts.nanos)
        .map_err(|_| CoreError::InvalidInput(format!("invalid nanos in {field}")))?;
    Utc.timestamp_opt(ts.seconds, nanos)
        .single()
        .ok_or_else(|| CoreError::InvalidInput(format!("invalid timestamp in {field}")))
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

fn to_proto_algorithm(a: CipherAlgorithm) -> i32 {
    match a {
        CipherAlgorithm::HkdfAes256Gcm => proto::CipherAlgorithm::HkdfAes256Gcm as i32,
        CipherAlgorithm::Aes256GcmSiv => proto::CipherAlgorithm::Aes256GcmSiv as i32,
        CipherAlgorithm::XChaCha20Poly1305 => proto::CipherAlgorithm::Xchacha20Poly1305 as i32,
    }
}

fn from_proto_algorithm(val: i32) -> Result<CipherAlgorithm, CoreError> {
    match proto::CipherAlgorithm::try_from(val) {
        Ok(proto::CipherAlgorithm::Unspecified)
        | Ok(proto::CipherAlgorithm::HkdfAes256Gcm) => Ok(CipherAlgorithm::HkdfAes256Gcm),
        Ok(proto::CipherAlgorithm::Aes256GcmSiv) => Ok(CipherAlgorithm::Aes256GcmSiv),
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

fn parse_allowed_ops(raw: u32) -> Result<KeyUsageFlags, CoreError> {
    let bits = to_u8_field(raw, "allowed_ops")?;
    KeyUsageFlags::from_bits(bits)
        .ok_or_else(|| CoreError::InvalidInput("invalid allowed_ops flags".into()))
}

#[tonic::async_trait]
impl GrpcVaultService for StrongboxGrpcService {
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
        _request: Request<proto::SealStatusRequest>,
    ) -> Result<Response<proto::SealStatusResponse>, Status> {
        let s = self.service.seal_status().await;
        Ok(Response::new(proto::SealStatusResponse {
            state: to_proto_seal_state(s.state),
            seal_type: s.seal_type,
            threshold: s.threshold.map(u32::from),
            shares: s.shares.map(u32::from),
        }))
    }

    async fn audit_pubkey(
        &self,
        _request: Request<proto::AuditPubkeyRequest>,
    ) -> Result<Response<proto::AuditPubkeyResponse>, Status> {
        match self.service.audit_pubkey().await {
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
        }
    }

    async fn init(
        &self,
        request: Request<proto::InitRequest>,
    ) -> Result<Response<proto::InitResponse>, Status> {
        let req = request.into_inner();
        let threshold = to_u8_field(req.threshold, "threshold").map_err(to_tonic_status)?;
        let shares = to_u8_field(req.shares, "shares").map_err(to_tonic_status)?;
        let resp = self
            .service
            .init(InitRequest { threshold, shares })
            .await
            .map_err(to_tonic_status)?;
        let bootstrap_token = std::str::from_utf8(resp.bootstrap_token.as_bytes())
            .map_err(|_| to_tonic_status(CoreError::Internal("invalid bootstrap token".into())))?
            .to_owned();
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
            }),
        }))
    }

    async fn unseal(
        &self,
        request: Request<proto::UnsealRequest>,
    ) -> Result<Response<proto::UnsealResponse>, Status> {
        let share = SecretBytes::new(request.into_inner().share);
        let progress = self
            .service
            .unseal(share)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::UnsealResponse {
            sealed: progress.sealed,
            threshold: u32::from(progress.threshold),
            progress: u32::from(progress.progress),
        }))
    }

    async fn seal(
        &self,
        request: Request<proto::SealRequest>,
    ) -> Result<Response<proto::SealResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let resp = self.service.seal(&ctx).await.map_err(to_tonic_status)?;
        Ok(Response::new(proto::SealResponse {
            sealed: resp.sealed,
            audit_warning: resp.audit_warning,
        }))
    }

    // -----------------------------------------------------------------------
    // Control Plane: Namespaces
    // -----------------------------------------------------------------------

    async fn create_namespace(
        &self,
        request: Request<proto::CreateNamespaceRequest>,
    ) -> Result<Response<proto::Namespace>, Status> {
        let ctx = self.authenticate(&request).await?;
        let ns = self
            .service
            .create_namespace(&ctx, request.into_inner().name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_namespace(ns)))
    }

    async fn list_namespaces(
        &self,
        request: Request<proto::ListNamespacesRequest>,
    ) -> Result<Response<proto::ListNamespacesResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let namespaces = self
            .service
            .list_namespaces(&ctx)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::ListNamespacesResponse {
            namespaces: namespaces.into_iter().map(to_proto_namespace).collect(),
        }))
    }

    async fn get_namespace(
        &self,
        request: Request<proto::GetNamespaceRequest>,
    ) -> Result<Response<proto::Namespace>, Status> {
        let ctx = self.authenticate(&request).await?;
        let ns = self
            .service
            .get_namespace(&ctx, request.into_inner().name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_namespace(ns)))
    }

    // -----------------------------------------------------------------------
    // Control Plane: Key Specs
    // -----------------------------------------------------------------------

    async fn create_key_spec(
        &self,
        request: Request<proto::CreateKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let algorithm = from_proto_algorithm(req.algorithm).map_err(to_tonic_status)?;
        let allowed_ops = match req.allowed_ops {
            Some(raw) => parse_allowed_ops(raw).map_err(to_tonic_status)?,
            None => KeyUsageFlags::ALL,
        };
        let max_payload_bytes = req
            .max_payload_bytes
            .unwrap_or_else(|| u32::try_from(DEFAULT_MAX_PAYLOAD_BYTES).unwrap_or(u32::MAX));
        let spec = self
            .service
            .create_key_spec(
                &ctx,
                CreateKeySpecRequest {
                    namespace: req.namespace,
                    name: req.name,
                    algorithm,
                    allowed_ops,
                    require_aad: req.require_aad,
                    max_payload_bytes,
                    rotation_policy: from_proto_rotation_policy(req.rotation_policy),
                },
            )
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn list_key_specs(
        &self,
        request: Request<proto::ListKeySpecsRequest>,
    ) -> Result<Response<proto::ListKeySpecsResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let specs = self
            .service
            .list_key_specs(&ctx, request.into_inner().namespace)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::ListKeySpecsResponse {
            key_specs: specs.into_iter().map(to_proto_key_spec).collect(),
        }))
    }

    async fn get_key_spec(
        &self,
        request: Request<proto::GetKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let spec = self
            .service
            .get_key_spec(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn update_key_spec_policy(
        &self,
        request: Request<proto::UpdateKeySpecPolicyRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let allowed_ops = req
            .allowed_ops
            .map(parse_allowed_ops)
            .transpose()
            .map_err(to_tonic_status)?;
        let state = req
            .state
            .map(from_proto_key_state)
            .transpose()
            .map_err(to_tonic_status)?;
        let spec = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn rotate_key_spec(
        &self,
        request: Request<proto::RotateKeySpecRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let spec = self
            .service
            .rotate_key_spec(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn schedule_key_deletion(
        &self,
        request: Request<proto::ScheduleKeyDeletionRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let spec = self
            .service
            .schedule_key_deletion(&ctx, req.namespace, req.name, req.grace_period_secs)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn cancel_key_deletion(
        &self,
        request: Request<proto::CancelKeyDeletionRequest>,
    ) -> Result<Response<proto::KeySpec>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let spec = self
            .service
            .cancel_key_deletion(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_key_spec(spec)))
    }

    async fn purge_old_versions(
        &self,
        request: Request<proto::PurgeOldVersionsRequest>,
    ) -> Result<Response<proto::PurgeOldVersionsResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let purged_versions = self
            .service
            .purge_old_versions(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::PurgeOldVersionsResponse {
            purged_versions,
        }))
    }

    // -----------------------------------------------------------------------
    // Control Plane: Policies & Bindings
    // -----------------------------------------------------------------------

    async fn create_policy(
        &self,
        request: Request<proto::CreatePolicyRequest>,
    ) -> Result<Response<proto::Policy>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let mut rules = Vec::with_capacity(req.rules.len());
        for rule in req.rules {
            let effect = from_proto_effect(rule.effect).map_err(to_tonic_status)?;
            let mut actions = Vec::with_capacity(rule.actions.len());
            for act in rule.actions {
                actions.push(from_proto_action(act).map_err(to_tonic_status)?);
            }
            rules.push(PolicyRule {
                effect,
                key_spec_pattern: rule.key_spec_pattern,
                actions,
            });
        }
        let policy = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_policy(policy)))
    }

    async fn list_policies(
        &self,
        request: Request<proto::ListPoliciesRequest>,
    ) -> Result<Response<proto::ListPoliciesResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let policies = self
            .service
            .list_policies(&ctx, request.into_inner().namespace)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::ListPoliciesResponse {
            policies: policies.into_iter().map(to_proto_policy).collect(),
        }))
    }

    async fn get_policy(
        &self,
        request: Request<proto::GetPolicyRequest>,
    ) -> Result<Response<proto::Policy>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let policy = self
            .service
            .get_policy(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_policy(policy)))
    }

    async fn delete_policy(
        &self,
        request: Request<proto::DeletePolicyRequest>,
    ) -> Result<Response<proto::DeletePolicyResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        self.service
            .delete_policy(&ctx, req.namespace, req.name)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::DeletePolicyResponse {}))
    }

    async fn bind_policy(
        &self,
        request: Request<proto::BindPolicyRequest>,
    ) -> Result<Response<proto::PolicyBinding>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let subject_type = from_proto_subject_type(req.subject_type).map_err(to_tonic_status)?;
        let binding = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_binding(binding)))
    }

    async fn unbind_policy(
        &self,
        request: Request<proto::UnbindPolicyRequest>,
    ) -> Result<Response<proto::UnbindPolicyResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let binding_id =
            parse_uuid_field(&req.binding_id, "binding_id").map_err(to_tonic_status)?;
        self.service
            .unbind_policy(&ctx, req.namespace, binding_id)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::UnbindPolicyResponse {}))
    }

    // -----------------------------------------------------------------------
    // Control Plane: Tokens & Audit Logs
    // -----------------------------------------------------------------------

    async fn create_token(
        &self,
        request: Request<proto::CreateTokenRequest>,
    ) -> Result<Response<proto::CreateTokenResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let mut policy_ids = Vec::with_capacity(req.policy_ids.len());
        for pid in &req.policy_ids {
            policy_ids.push(parse_uuid_field(pid, "policy_ids").map_err(to_tonic_status)?);
        }
        let resp = self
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
            .map_err(to_tonic_status)?;
        let token = std::str::from_utf8(resp.token.as_bytes())
            .map_err(|_| to_tonic_status(CoreError::Internal("invalid generated token".into())))?
            .to_owned();
        Ok(Response::new(proto::CreateTokenResponse {
            token,
            metadata: Some(to_proto_token_metadata(resp.metadata)),
        }))
    }

    async fn list_tokens(
        &self,
        request: Request<proto::ListTokensRequest>,
    ) -> Result<Response<proto::ListTokensResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let tokens = self
            .service
            .list_tokens(&ctx, request.into_inner().namespace)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::ListTokensResponse {
            tokens: tokens.into_iter().map(to_proto_token_metadata).collect(),
        }))
    }

    async fn revoke_token(
        &self,
        request: Request<proto::RevokeTokenRequest>,
    ) -> Result<Response<proto::RevokeTokenResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let token_id = parse_uuid_field(&req.token_id, "token_id").map_err(to_tonic_status)?;
        let revoked = self
            .service
            .revoke_token(&ctx, req.namespace, token_id)
            .await
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::RevokeTokenResponse { revoked }))
    }

    async fn query_audit(
        &self,
        request: Request<proto::QueryAuditRequest>,
    ) -> Result<Response<proto::AuditPage>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let from = req
            .from
            .map(|ts| from_proto_ts(ts, "from"))
            .transpose()
            .map_err(to_tonic_status)?;
        let to = req
            .to
            .map(|ts| from_proto_ts(ts, "to"))
            .transpose()
            .map_err(to_tonic_status)?;
        let page = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(to_proto_audit_page(page)))
    }

    // -----------------------------------------------------------------------
    // Data Plane
    // -----------------------------------------------------------------------

    async fn encrypt(
        &self,
        request: Request<proto::EncryptRequest>,
    ) -> Result<Response<proto::EncryptResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let resp = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::EncryptResponse {
            ciphertext: resp.ciphertext,
            key_version: resp.key_version,
        }))
    }

    async fn decrypt(
        &self,
        request: Request<proto::DecryptRequest>,
    ) -> Result<Response<proto::DecryptResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let resp = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::DecryptResponse {
            plaintext: resp.plaintext.as_bytes().to_vec(),
            key_version: resp.key_version,
        }))
    }

    async fn rewrap(
        &self,
        request: Request<proto::RewrapRequest>,
    ) -> Result<Response<proto::RewrapResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let resp = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::RewrapResponse {
            ciphertext: resp.ciphertext,
            key_version: resp.key_version,
        }))
    }

    async fn batch_encrypt(
        &self,
        request: Request<proto::BatchEncryptRequest>,
    ) -> Result<Response<proto::BatchEncryptResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let items = req
            .items
            .into_iter()
            .map(|i| BatchEncryptItem {
                plaintext: SecretBytes::new(i.plaintext),
                aad: i.aad,
            })
            .collect();
        let results = self
            .service
            .batch_encrypt(&ctx, req.namespace, req.key_spec, items)
            .await
            .map_err(to_tonic_status)?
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
            .collect();
        Ok(Response::new(proto::BatchEncryptResponse { results }))
    }

    async fn batch_decrypt(
        &self,
        request: Request<proto::BatchDecryptRequest>,
    ) -> Result<Response<proto::BatchDecryptResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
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
        let results = self
            .service
            .batch_decrypt(&ctx, req.namespace, req.key_spec, items)
            .await
            .map_err(to_tonic_status)?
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
            .collect();
        Ok(Response::new(proto::BatchDecryptResponse { results }))
    }

    async fn batch_rewrap(
        &self,
        request: Request<proto::BatchRewrapRequest>,
    ) -> Result<Response<proto::BatchRewrapResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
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
        let results = self
            .service
            .batch_rewrap(&ctx, req.namespace, req.key_spec, items)
            .await
            .map_err(to_tonic_status)?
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
            .collect();
        Ok(Response::new(proto::BatchRewrapResponse { results }))
    }

    async fn generate_data_key(
        &self,
        request: Request<proto::GenerateDataKeyRequest>,
    ) -> Result<Response<proto::GenerateDataKeyResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        if let Some(bits) = req.key_bits {
            if bits != 0 && bits != 256 {
                return Err(to_tonic_status(CoreError::InvalidInput(
                    "only 256-bit data keys are supported".into(),
                )));
            }
        }
        let resp = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::GenerateDataKeyResponse {
            plaintext_key: resp.plaintext.as_ref().map(|p| p.as_bytes().to_vec()),
            wrapped_key: resp.wrapped_key,
            key_version: resp.key_version,
        }))
    }

    async fn decrypt_data_key(
        &self,
        request: Request<proto::DecryptDataKeyRequest>,
    ) -> Result<Response<proto::DecryptDataKeyResponse>, Status> {
        let ctx = self.authenticate(&request).await?;
        let req = request.into_inner();
        let resp = self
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
            .map_err(to_tonic_status)?;
        Ok(Response::new(proto::DecryptDataKeyResponse {
            plaintext_key: resp.plaintext.as_bytes().to_vec(),
            key_version: resp.key_version,
        }))
    }
}
