//! High-level vault orchestration service (`VaultService`).

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use time::{Duration, OffsetDateTime};
use futures_util::StreamExt;
use rand_core::{OsRng, RngCore};
use vault_auth::{generate_token_string, PolicyEngine};
use vault_core::secret::ct_eq;
use vault_core::types::DEFAULT_NAMESPACE;
use vault_core::{
    validate_key_spec_name, validate_namespace_name, Action, AuditOutcome, AuditPage, AuditQuery,
    AuditSink, AuthMethod, CipherAlgorithm, CipherEngine, CipherInput, CipherUsage, Clock,
    CoreError, Effect, InvalidationEvent, KeySpec, KeyState, KeyUsageFlags, KeyVersion,
    KeyVersionMetadata, Namespace, Page, Pagination, Policy, PolicyBinding, PolicyRule, Principal,
    RekeyStatus, RotationPolicy, Seal, SealInitConfig, SealMetadata, SealMigrationTarget,
    SealState, SecretBytes, ServiceTokenMetadata, ServiceTokenRecord, StorageBackend, SubjectType,
    UnsealProgress, VersionState,
};
use vault_crypto::{
    derive_namespace_kek, derive_token_hash_key, encode_hex_32, hash_token, unwrap_dek,
    unwrap_imported_dek, wrap_dek, AuditKeypair, CipherRegistry, DEK_LEN,
};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit_chain::{sha256_hex, AuditChainCoordinator, AuditEventDraft};
use crate::cache::KeyCache;
use crate::config::ServiceConfig;
use crate::metrics::VaultMetrics;
use crate::scheduler::RotationScheduler;

const MAX_MANUAL_ROTATE_RETRIES: usize = 5;
const INVALIDATION_RECONNECT_DELAY_SECS: u64 = 1;
const AUTO_JOIN_SHUTDOWN_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const DEFAULT_AUDIT_QUERY_LIMIT: u64 = 100;
const MAX_AUDIT_QUERY_LIMIT: u64 = 1_000;
const DATA_KEY_LEN: usize = 32;
const REKEY_SHARE_LEN: usize = 33;
const REKEY_NONCE_LEN: usize = 32;

const ALL_ACTIONS: &[Action] = &[
    Action::Encrypt,
    Action::Decrypt,
    Action::Rewrap,
    Action::GenerateDataKey,
    Action::DecryptDataKey,
    Action::RewrapDataKey,
    Action::KeyRead,
    Action::KeyCreate,
    Action::KeyUpdate,
    Action::KeyRotate,
    Action::KeyDelete,
    Action::PolicyAdmin,
    Action::TokenAdmin,
    Action::AuditRead,
    Action::NamespaceAdmin,
    Action::SystemAdmin,
];

/// Authenticated request metadata propagated to authorization and audit logging.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub principal: Principal,
    pub request_id: String,
    pub client_addr: Option<String>,
}

/// Liveness and seal readiness summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: String,
    pub seal_state: SealState,
    pub initialized: bool,
    pub sealed: bool,
}

/// Detailed seal status response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealStatusResponse {
    pub state: SealState,
    pub seal_type: String,
    pub threshold: Option<u8>,
    pub shares: Option<u8>,
    pub progress: u8,
    pub generation: u32,
    pub auto_unseal_enabled: bool,
}

/// Parameters for starting a quorum-authorized Shamir seal rekey session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyInitRequest {
    pub new_shares: u8,
    pub new_threshold: u8,
}

/// Response returned when a rekey session is initialized.
#[derive(Clone, PartialEq, Eq)]
pub struct RekeyInitResponse {
    pub nonce: String,
    pub status: RekeyStatus,
}

impl std::fmt::Debug for RekeyInitResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RekeyInitResponse")
            .field("nonce", &"[REDACTED]")
            .field("status", &self.status)
            .finish()
    }
}

/// Submission of a single existing Shamir share toward an active rekey session.
#[derive(Clone)]
pub struct RekeyUpdateRequest {
    pub nonce: String,
    pub share: SecretBytes,
}

impl std::fmt::Debug for RekeyUpdateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RekeyUpdateRequest")
            .field("nonce", &"[REDACTED]")
            .field("share", &self.share)
            .finish()
    }
}

/// Result of submitting a share toward an active rekey session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyUpdateResponse {
    pub complete: bool,
    pub status: RekeyStatus,
    pub shares: Option<Vec<SecretBytes>>,
    pub audit_warning: Option<String>,
}

/// Parameters for one-time cluster initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitRequest {
    pub threshold: u8,
    pub shares: u8,
}

/// One-time initialization output containing Shamir shares and bootstrap token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitResponse {
    pub shares: Vec<SecretBytes>,
    pub bootstrap_token: SecretBytes,
    pub default_namespace_id: Uuid,
    pub system_admin_policy_id: Uuid,
    pub metadata: SealMetadata,
    pub auto_unseal_warning: Option<String>,
}

/// Result of a fail-safe seal or shutdown-seal call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealResponse {
    pub sealed: bool,
    pub audit_warning: Option<String>,
}

/// Request to create a new [`KeySpec`] and initial version 1 DEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateKeySpecRequest {
    pub namespace: String,
    pub name: String,
    pub algorithm: CipherAlgorithm,
    pub ff1_format: Option<String>,
    pub allowed_ops: KeyUsageFlags,
    pub require_aad: bool,
    pub max_payload_bytes: u32,
    pub rotation_policy: RotationPolicy,
}

/// State of one ephemeral BYOK import token (KEY-009). The wrap key
/// is single-use: the token is removed at the first import attempt
/// that reaches the unwrap step — an attempt denied by policy
/// authorization (including the POL-001 algorithm phase) runs
/// before any unwrap and leaves the token live until expiry.
struct ImportTokenState {
    namespace_id: Uuid,
    name: String,
    wrap_key: Zeroizing<Vec<u8>>,
    expires_at: OffsetDateTime,
}

/// Response issuing a BYOK import token: the ephemeral wrap key the
/// client wraps its DEK under. Authenticated and TLS-protected in
/// transit, like data-key plaintext responses. `Debug` is written
/// by hand so the wrap key can never reach a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateImportTokenResponse {
    pub token_id: Uuid,
    /// Namespace the token is bound to; clients need it to build
    /// the import wrap AAD.
    pub namespace_id: Uuid,
    pub wrapping_key: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for CreateImportTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateImportTokenResponse")
            .field("token_id", &self.token_id)
            .field("namespace_id", &self.namespace_id)
            .field("wrapping_key", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Request to import a caller-supplied DEK (KEY-009), wrapped under
/// the ephemeral key of the named import token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportKeyRequest {
    pub namespace: String,
    pub name: String,
    pub algorithm: CipherAlgorithm,
    pub token_id: Uuid,
    pub wrapped_dek: Vec<u8>,
    pub allowed_ops: KeyUsageFlags,
    pub require_aad: bool,
    pub max_payload_bytes: u32,
    pub rotation_policy: RotationPolicy,
}

/// Request to update mutable policy fields of an existing [`KeySpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateKeySpecPolicyRequest {
    pub namespace: String,
    pub name: String,
    pub allowed_ops: Option<KeyUsageFlags>,
    pub min_decryption_version: Option<u32>,
    pub require_aad: Option<bool>,
    pub max_payload_bytes: Option<u32>,
    pub rotation_policy: Option<RotationPolicy>,
    pub state: Option<KeyState>,
}

/// Request to create a namespace-scoped RBAC policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePolicyRequest {
    pub namespace: String,
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

/// Request to dry-run validate policy rules without persisting a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatePolicyRequest {
    pub namespace: String,
    pub name: Option<String>,
    pub rules: Vec<PolicyRule>,
}

/// Result of a successful policy dry-run validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyValidation {
    pub name: Option<String>,
    pub valid: bool,
    pub rule_count: usize,
}

/// Request to bind an existing policy to a principal or role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindPolicyRequest {
    pub namespace: String,
    pub policy_name: String,
    pub subject_type: SubjectType,
    pub subject_id: String,
}

/// Request to mint a scoped service token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTokenRequest {
    pub namespace: String,
    pub name: String,
    pub policy_ids: Vec<Uuid>,
    pub ttl_secs: u64,
}

/// Newly minted service token (raw token returned once) and persisted metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTokenResponse {
    pub token: SecretBytes,
    pub metadata: ServiceTokenMetadata,
}

fn redacted_opt<T>(opt: &Option<T>) -> Option<&'static str> {
    opt.as_ref().map(|_| "[REDACTED]")
}

/// Direct encryption request.
#[derive(Clone)]
pub struct EncryptRequest {
    pub namespace: String,
    pub key_spec: String,
    pub plaintext: SecretBytes,
    pub aad: Option<Vec<u8>>,
}

impl std::fmt::Debug for EncryptRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptRequest")
            .field("namespace", &self.namespace)
            .field("key_spec", &self.key_spec)
            .field("plaintext", &self.plaintext)
            .field("aad", &redacted_opt(&self.aad))
            .finish()
    }
}

/// Direct encryption response.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptResponse {
    pub algorithm: CipherAlgorithm,
    pub ciphertext: Vec<u8>,
    pub key_version: u32,
}

impl std::fmt::Debug for EncryptResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptResponse")
            .field("ciphertext", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Direct decryption request.
#[derive(Clone)]
pub struct DecryptRequest {
    pub namespace: String,
    pub key_spec: String,
    pub ciphertext: Vec<u8>,
    pub aad: Option<Vec<u8>>,
    pub key_version: Option<u32>,
}

impl std::fmt::Debug for DecryptRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptRequest")
            .field("namespace", &self.namespace)
            .field("key_spec", &self.key_spec)
            .field("ciphertext", &"[REDACTED]")
            .field("aad", &redacted_opt(&self.aad))
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Direct decryption response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptResponse {
    pub plaintext: SecretBytes,
    pub key_version: u32,
}

/// Ciphertext rewrap request (preserves `Direct` or `DataKey` usage domain).
#[derive(Clone)]
pub struct RewrapRequest {
    pub namespace: String,
    pub key_spec: String,
    pub ciphertext: Vec<u8>,
    pub aad: Option<Vec<u8>>,
    pub key_version: Option<u32>,
}

impl std::fmt::Debug for RewrapRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RewrapRequest")
            .field("namespace", &self.namespace)
            .field("key_spec", &self.key_spec)
            .field("ciphertext", &"[REDACTED]")
            .field("aad", &redacted_opt(&self.aad))
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Ciphertext rewrap response.
#[derive(Clone, PartialEq, Eq)]
pub struct RewrapResponse {
    pub algorithm: CipherAlgorithm,
    pub ciphertext: Vec<u8>,
    pub key_version: u32,
}

impl std::fmt::Debug for RewrapResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RewrapResponse")
            .field("ciphertext", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Single item in [`VaultService::batch_encrypt`].
#[derive(Clone)]
pub struct BatchEncryptItem {
    pub plaintext: SecretBytes,
    pub aad: Option<Vec<u8>>,
}

impl std::fmt::Debug for BatchEncryptItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchEncryptItem")
            .field("plaintext", &self.plaintext)
            .field("aad", &redacted_opt(&self.aad))
            .finish()
    }
}

/// Single item in [`VaultService::batch_decrypt`].
#[derive(Clone)]
pub struct BatchDecryptItem {
    pub ciphertext: Vec<u8>,
    pub aad: Option<Vec<u8>>,
    pub key_version: Option<u32>,
}

impl std::fmt::Debug for BatchDecryptItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchDecryptItem")
            .field("ciphertext", &"[REDACTED]")
            .field("aad", &redacted_opt(&self.aad))
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Single item in [`VaultService::batch_rewrap`].
#[derive(Clone)]
pub struct BatchRewrapItem {
    pub ciphertext: Vec<u8>,
    pub aad: Option<Vec<u8>>,
    pub key_version: Option<u32>,
}

impl std::fmt::Debug for BatchRewrapItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchRewrapItem")
            .field("ciphertext", &"[REDACTED]")
            .field("aad", &redacted_opt(&self.aad))
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Envelope data-key generation request.
#[derive(Clone)]
pub struct GenerateDataKeyRequest {
    pub namespace: String,
    pub key_spec: String,
    pub aad: Option<Vec<u8>>,
    pub return_plaintext: bool,
}

impl std::fmt::Debug for GenerateDataKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateDataKeyRequest")
            .field("namespace", &self.namespace)
            .field("key_spec", &self.key_spec)
            .field("aad", &redacted_opt(&self.aad))
            .field("return_plaintext", &self.return_plaintext)
            .finish()
    }
}

/// Envelope data-key generation response.
#[derive(Clone, PartialEq, Eq)]
pub struct GenerateDataKeyResponse {
    pub plaintext: Option<SecretBytes>,
    pub wrapped_key: Vec<u8>,
    pub key_version: u32,
}

impl std::fmt::Debug for GenerateDataKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateDataKeyResponse")
            .field("plaintext", &self.plaintext)
            .field("wrapped_key", &"[REDACTED]")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Envelope data-key unwrap request.
#[derive(Clone)]
pub struct DecryptDataKeyRequest {
    pub namespace: String,
    pub key_spec: String,
    pub wrapped_key: Vec<u8>,
    pub aad: Option<Vec<u8>>,
    pub key_version: Option<u32>,
}

impl std::fmt::Debug for DecryptDataKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptDataKeyRequest")
            .field("namespace", &self.namespace)
            .field("key_spec", &self.key_spec)
            .field("wrapped_key", &"[REDACTED]")
            .field("aad", &redacted_opt(&self.aad))
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Envelope data-key unwrap response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptDataKeyResponse {
    pub plaintext: SecretBytes,
    pub key_version: u32,
}

fn error_code(err: &CoreError) -> &'static str {
    match err {
        CoreError::Uninitialized => "UNINITIALIZED",
        CoreError::Sealed => "SEALED",
        CoreError::AlreadyInitialized => "ALREADY_INITIALIZED",
        CoreError::InvalidShare => "INVALID_SHARE",
        CoreError::CanaryMismatch => "CANARY_MISMATCH",
        CoreError::Unauthenticated => "UNAUTHENTICATED",
        CoreError::PermissionDenied => "PERMISSION_DENIED",
        CoreError::NotFound(_) => "NOT_FOUND",
        CoreError::AlreadyExists(_) => "ALREADY_EXISTS",
        CoreError::InvalidInput(_) => "INVALID_INPUT",
        CoreError::PayloadTooLarge { .. } => "PAYLOAD_TOO_LARGE",
        CoreError::BatchTooLarge { .. } => "BATCH_TOO_LARGE",
        CoreError::KeyDisabled => "KEY_DISABLED",
        CoreError::KeyPendingDeletion => "KEY_PENDING_DELETION",
        CoreError::KeyVersionTooOld { .. } => "KEY_VERSION_TOO_OLD",
        CoreError::AadRequired => "AAD_REQUIRED",
        CoreError::CryptoError(_) => "CRYPTO_ERROR",
        CoreError::AuditUnavailable(_) => "AUDIT_UNAVAILABLE",
        CoreError::SealUnavailable(_) => "SEAL_UNAVAILABLE",
        CoreError::StorageError(_) => "STORAGE_ERROR",
        CoreError::Conflict(_) => "CONFLICT",
        CoreError::RateLimited { .. } => "RATE_LIMITED",
        CoreError::Internal(_) => "INTERNAL",
    }
}

fn duration_from_secs(secs: u64, field: &str) -> Result<Duration, CoreError> {
    let signed = i64::try_from(secs)
        .map_err(|_| CoreError::InvalidInput(format!("{field} exceeds signed 64-bit range")))?;
    signed.checked_mul(1_000).map(Duration::milliseconds).ok_or_else(|| {
        CoreError::InvalidInput(format!("{field} exceeds representable duration range"))
    })
}

fn aad_digest(aad: Option<&[u8]>) -> Option<String> {
    aad.filter(|b| !b.is_empty()).map(sha256_hex)
}

fn check_aad_requirement(spec: &KeySpec, aad: Option<&[u8]>) -> Result<(), CoreError> {
    if spec.require_aad && aad.is_none_or(|b| b.is_empty()) {
        return Err(CoreError::AadRequired);
    }
    Ok(())
}

fn check_key_state_for_encrypt(spec: &KeySpec) -> Result<(), CoreError> {
    match spec.state {
        KeyState::Active => Ok(()),
        KeyState::DecryptOnly => Err(CoreError::InvalidInput(
            "key is in DecryptOnly state".into(),
        )),
        KeyState::Disabled => Err(CoreError::KeyDisabled),
        KeyState::PendingDeletion { .. } => Err(CoreError::KeyPendingDeletion),
    }
}

fn check_key_state_for_decrypt(spec: &KeySpec) -> Result<(), CoreError> {
    match spec.state {
        KeyState::Active | KeyState::DecryptOnly => Ok(()),
        KeyState::Disabled => Err(CoreError::KeyDisabled),
        KeyState::PendingDeletion { .. } => Err(CoreError::KeyPendingDeletion),
    }
}

fn has_explicit_deny(policies: &[Policy], namespace_id: Uuid, key_spec_name: &str, action: Action) -> bool {
    PolicyEngine::has_explicit_deny(policies, namespace_id, key_spec_name, action, None)
}

/// Like [`has_explicit_deny`], with the algorithm dimension evaluated
/// against a known key algorithm (POL-001).
fn has_explicit_deny_with_algorithm(
    policies: &[Policy],
    namespace_id: Uuid,
    key_spec_name: &str,
    action: Action,
    algorithm: Option<CipherAlgorithm>,
) -> bool {
    PolicyEngine::has_explicit_deny(policies, namespace_id, key_spec_name, action, algorithm)
}

/// Policy write-time validation of a rule's algorithm list
/// (POL-001): no duplicates (rejected instead of silently
/// deduplicated, so stored policies mean exactly what was
/// reviewed), and a restriction may only be combined with
/// algorithm-bearing actions — on any other action the restriction
/// could never apply, so accepting it would let an operator write
/// a plausible-looking rule with no effect.
fn validate_rule_algorithms(rule: &PolicyRule) -> Result<(), CoreError> {
    let mut seen = std::collections::HashSet::new();
    for algorithm in &rule.algorithms {
        if !seen.insert(algorithm) {
            return Err(CoreError::InvalidInput(
                "policy rule algorithms must not contain duplicates".into(),
            ));
        }
    }
    if !rule.algorithms.is_empty()
        && rule.actions.iter().any(|a| !a.is_algorithm_bearing())
    {
        return Err(CoreError::InvalidInput(
            "policy rule algorithms may only restrict Encrypt, Decrypt, Rewrap, \
             RewrapDataKey, GenerateDataKey, DecryptDataKey, or KeyCreate actions"
                .into(),
        ));
    }
    Ok(())
}

fn validate_rule_pattern(pattern: &str) -> Result<(), CoreError> {
    if pattern.is_empty() {
        return Err(CoreError::InvalidInput(
            "policy key_spec_pattern must not be empty".into(),
        ));
    }
    if pattern == "*" {
        return Ok(());
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.contains('*') {
            return Err(CoreError::InvalidInput(
                "policy key_spec_pattern may only use a trailing '*' wildcard".into(),
            ));
        }
        return Ok(());
    }
    if pattern.contains('*') {
        return Err(CoreError::InvalidInput(
            "policy key_spec_pattern may only use a trailing '*' wildcard".into(),
        ));
    }
    Ok(())
}

fn resolve_version_for_ciphertext(
    engine: &dyn CipherEngine,
    ciphertext: &[u8],
    explicit_version: Option<u32>,
) -> Result<(u32, Option<CipherUsage>), CoreError> {
    match (engine.inspect_ciphertext(ciphertext)?, explicit_version) {
        (Some(meta), Some(explicit)) if explicit != meta.version => {
            Err(CoreError::InvalidInput("key_version mismatch".into()))
        }
        (Some(meta), _) => Ok((meta.version, Some(meta.usage))),
        (None, Some(explicit)) => Ok((explicit, None)),
        (None, None) => Err(CoreError::InvalidInput(
            "key_version is required for headerless ciphertexts".into(),
        )),
    }
}

fn base_ctx_draft(
    ctx: &RequestContext,
    namespace_id: Option<Uuid>,
    action: &str,
    outcome: AuditOutcome,
) -> AuditEventDraft {
    AuditEventDraft {
        request_id: ctx.request_id.clone(),
        namespace_id,
        principal_id: Some(ctx.principal.id.clone()),
        auth_method: Some(ctx.principal.auth_method),
        action: action.to_string(),
        resource_key_spec: None,
        resource_key_version: None,
        outcome,
        error_code: None,
        aad_sha256: None,
        client_addr: ctx.client_addr.clone(),
    }
}

fn paginate_vec<T>(items: Vec<T>, pagination: Pagination) -> Page<T> {
    let p = pagination.normalized();
    let total = items.len() as u64;
    let offset = usize::try_from(p.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(p.limit).unwrap_or(usize::MAX);
    let page_items: Vec<T> = items.into_iter().skip(offset).take(limit).collect();
    let end = p.offset.saturating_add(page_items.len() as u64);
    let next_offset = (end < total).then_some(end);
    Page {
        items: page_items,
        total,
        next_offset,
    }
}

fn auto_unseal_audit_details(meta: &SealMetadata) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "seal_type".into(),
        serde_json::Value::from(meta.seal_type.clone()),
    );
    map.insert("generation".into(), serde_json::Value::from(meta.generation));
    if let Some(key_id) = &meta.auto_seal_key_id {
        map.insert("key_id".into(), serde_json::Value::from(key_id.clone()));
    }
    serde_json::Value::Object(map)
}

fn is_auditable_crypto_error(err: &CoreError) -> Option<AuditOutcome> {
    match err {
        CoreError::KeyDisabled
        | CoreError::KeyPendingDeletion
        | CoreError::KeyVersionTooOld { .. } => Some(AuditOutcome::Denied),
        CoreError::CryptoError(_)
        | CoreError::AadRequired
        | CoreError::PayloadTooLarge { .. }
        | CoreError::InvalidInput(_) => Some(AuditOutcome::Error),
        _ => None,
    }
}

struct RekeySession {
    nonce: SecretBytes,
    new_shares: u8,
    new_threshold: u8,
    required_threshold: u8,
    expected_generation: u32,
    pending_shares: BTreeMap<u8, SecretBytes>,
}

impl RekeySession {
    fn clear_and_zeroize(&mut self) {
        self.pending_shares.clear();
    }
}

fn clear_rekey_session(slot: &mut Option<RekeySession>) {
    if let Some(mut session) = slot.take() {
        session.clear_and_zeroize();
        drop(session);
    }
}

struct InFlightGuard {
    flag: Arc<AtomicBool>,
}

impl InFlightGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                flag: Arc::clone(flag),
            })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

struct LifecycleState {
    rekey_session: Option<RekeySession>,
    rekey_or_migrate_in_flight: Arc<AtomicBool>,
    epoch: u64,
}

impl LifecycleState {
    fn clear_rekey_session(&mut self) {
        clear_rekey_session(&mut self.rekey_session);
    }

    fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Core orchestration service coordinating seal, storage, ciphers, RBAC, cache, and audit.
#[derive(Clone)]
pub struct VaultService {
    config: ServiceConfig,
    storage: Arc<dyn StorageBackend>,
    seal: Arc<dyn Seal>,
    ciphers: Arc<CipherRegistry>,
    audit_sink: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    metrics: Arc<VaultMetrics>,
    cache: Arc<KeyCache>,
    audit_chain: Arc<AuditChainCoordinator>,
    lifecycle_lock: Arc<Mutex<LifecycleState>>,
    /// Ephemeral BYOK import tokens (KEY-009), by token ID. Each
    /// holds a single-use wrap key bound to a namespace and key name;
    /// tokens live only in memory and expire after five minutes.
    import_tokens: Arc<Mutex<BTreeMap<Uuid, ImportTokenState>>>,
    manual_seal_count: Arc<AtomicU64>,
    auto_join_in_flight: Arc<AtomicBool>,
    auto_join_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl VaultService {
    /// Constructs a new `VaultService` backed by the supplied port implementations.
    pub fn new(
        config: ServiceConfig,
        storage: Arc<dyn StorageBackend>,
        seal: Arc<dyn Seal>,
        ciphers: Arc<CipherRegistry>,
        audit_sink: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let metrics = Arc::new(VaultMetrics::new());
        let cache = Arc::new(KeyCache::with_metrics(
            config.cache_ttl_secs,
            config.cache_max_entries,
            clock.clone(),
            metrics.clone(),
        ));
        let boot_id = Uuid::now_v7().to_string();
        let audit_chain = Arc::new(AuditChainCoordinator::new(
            config.node_id.clone(),
            boot_id,
            audit_sink.clone(),
            clock.clone(),
        ));
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        Self {
            config,
            storage,
            seal,
            ciphers,
            audit_sink,
            clock,
            metrics,
            cache,
            audit_chain,
            lifecycle_lock: Arc::new(Mutex::new(LifecycleState {
                rekey_session: None,
                rekey_or_migrate_in_flight: Arc::new(AtomicBool::new(false)),
                epoch: 0,
            })),
            import_tokens: Arc::new(Mutex::new(BTreeMap::new())),
            manual_seal_count: Arc::new(AtomicU64::new(0)),
            auto_join_in_flight: Arc::new(AtomicBool::new(false)),
            auto_join_handle: Arc::new(Mutex::new(None)),
            shutdown_tx,
        }
    }

    /// Returns a reference to the service configuration.
    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Returns a shared handle to the Prometheus metrics registry.
    pub fn metrics(&self) -> Arc<VaultMetrics> {
        self.metrics.clone()
    }

    /// Returns the monotonic count of manual emergency `sys.seal` calls on this node.
    pub fn manual_seal_count(&self) -> u64 {
        self.manual_seal_count.load(Ordering::Acquire)
    }

    /// Reopens underlying audit sink handles/transports (e.g. after `SIGHUP` log rotation).
    pub async fn reopen_audit_sinks(&self) -> Result<(), CoreError> {
        self.audit_chain.reopen_sinks().await
    }

    /// Records a failed authentication attempt in both audit log and metrics without raw secrets.
    pub async fn record_auth_failure(
        &self,
        method_hint: Option<AuthMethod>,
        request_id: String,
        client_addr: Option<String>,
        error_code: &str,
    ) -> Result<(), CoreError> {
        let method_label = match method_hint {
            Some(AuthMethod::ScopedToken) => "token",
            Some(AuthMethod::OidcJwt) => "oidc",
            Some(AuthMethod::Mtls) => "mtls",
            None => "unknown",
        };
        self.metrics.record_auth_failure(method_label);
        self.audit_chain
            .record(AuditEventDraft {
                request_id,
                namespace_id: None,
                principal_id: None,
                auth_method: method_hint,
                action: "auth.failed".into(),
                resource_key_spec: None,
                resource_key_version: None,
                outcome: AuditOutcome::Denied,
                error_code: Some(error_code.to_string()),
                aad_sha256: None,
                client_addr,
            })
            .await?;
        Ok(())
    }

    /// Returns a reference to the bounded metadata and key cache.
    pub fn cache(&self) -> &Arc<KeyCache> {
        &self.cache
    }

    /// Returns a reference to the audit hash-chain coordinator.
    pub fn audit_chain(&self) -> &Arc<AuditChainCoordinator> {
        &self.audit_chain
    }

    /// Builds a [`RotationScheduler`] bound to this service's ports, cache, and metrics.
    pub fn scheduler(&self) -> RotationScheduler {
        RotationScheduler::new(
            self.storage.clone(),
            self.seal.clone(),
            self.cache.clone(),
            self.audit_chain.clone(),
            self.clock.clone(),
            self.config.scheduler_poll_secs,
        )
        .with_metrics(self.metrics.clone())
    }

    /// Signals background invalidation and scheduler tasks to stop.
    pub fn shutdown_background_tasks(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Synchronizes persisted [`SealMetadata`] from storage into this node's seal state.
    ///
    /// Spawns a bounded, deduplicated, shutdown- and manual-seal-cancellable auto-join task
    /// **only** when transitioning from `Uninitialized` to `Sealed` on an auto-unseal node.
    pub async fn sync_seal_metadata_from_storage(&self) -> Result<(), CoreError> {
        let Some(meta) = self.storage.get_seal_metadata().await? else {
            return Ok(());
        };
        let snapshot_manual_seal = self.manual_seal_count();
        let meta_seal_type = meta.seal_type.clone();
        let previous = self.seal.sync_metadata(meta).await?;

        if previous == SealState::Uninitialized {
            if self.seal.auto_unseal_enabled() && meta_seal_type == self.seal.seal_type() {
                let mut handle_slot = self.auto_join_handle.lock().await;
                if *self.shutdown_tx.borrow() {
                    return Ok(());
                }
                if let Some(guard) = InFlightGuard::try_acquire(&self.auto_join_in_flight) {
                    let svc = self.clone();
                    let mut shutdown_rx = self.shutdown_tx.subscribe();
                    let total_attempts = self.config.auto_unseal_startup_retries.saturating_add(1);
                    let retry_delay =
                        StdDuration::from_secs(self.config.auto_unseal_retry_delay_secs);
                    let handle = tokio::spawn(async move {
                        let _guard = guard;
                        svc.run_auto_join_loop(
                            total_attempts,
                            retry_delay,
                            snapshot_manual_seal,
                            &mut shutdown_rx,
                        )
                        .await;
                    });
                    *handle_slot = Some(handle);
                }
            } else if meta_seal_type != self.seal.seal_type() {
                tracing::warn!(
                    persisted_seal_type = %meta_seal_type,
                    configured_seal_type = %self.seal.seal_type(),
                    "synced seal metadata does not match configured seal type; staying Sealed (unseal with recovery shares or update [seal] config)"
                );
            }
        }
        Ok(())
    }

    async fn run_auto_join_loop(
        &self,
        total_attempts: u32,
        retry_delay: StdDuration,
        snapshot_manual_seal: u64,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        for attempt in 1..=total_attempts {
            if *shutdown_rx.borrow() {
                tracing::info!("peer auto-join cancelled by shutdown signal");
                return;
            }
            if self.manual_seal_count() != snapshot_manual_seal {
                tracing::info!("peer auto-join cancelled after manual seal");
                return;
            }
            if self.seal.state().await != SealState::Sealed {
                return;
            }

            let outcome = tokio::select! {
                biased;
                _ = wait_for_shutdown(shutdown_rx) => {
                    tracing::info!("peer auto-join cancelled by shutdown signal");
                    return;
                }
                res = self.auto_unseal_if_not_manually_sealed(snapshot_manual_seal) => res,
            };

            match outcome {
                Ok(status) => {
                    tracing::info!(
                        seal_type = %status.seal_type,
                        generation = status.generation,
                        attempt,
                        "peer auto-join succeeded"
                    );
                    return;
                }
                Err(err) => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("peer auto-join cancelled by shutdown signal");
                        return;
                    }
                    if self.manual_seal_count() != snapshot_manual_seal {
                        tracing::info!("peer auto-join cancelled after manual seal");
                        return;
                    }
                    if self.seal.state().await == SealState::Unsealed {
                        return;
                    }
                    if matches!(err, CoreError::Sealed) {
                        return;
                    }
                    let seal_type_mismatch = self
                        .seal
                        .metadata()
                        .is_some_and(|m| m.seal_type != self.seal.seal_type());
                    if matches!(err, CoreError::InvalidInput(_)) || seal_type_mismatch {
                        tracing::warn!(
                            error = %err,
                            "peer auto-join encountered non-retryable configuration mismatch; staying Sealed"
                        );
                        return;
                    }
                    if attempt < total_attempts {
                        tracing::warn!(
                            attempt,
                            total_attempts,
                            retry_delay_secs = retry_delay.as_secs(),
                            error = %err,
                            "peer auto-join attempt failed; retrying"
                        );
                        if !retry_delay.is_zero() {
                            tokio::select! {
                                biased;
                                _ = wait_for_shutdown(shutdown_rx) => {
                                    tracing::info!("peer auto-join cancelled by shutdown signal");
                                    return;
                                }
                                _ = tokio::time::sleep(retry_delay) => {}
                            }
                        }
                        if self.manual_seal_count() != snapshot_manual_seal {
                            tracing::info!("peer auto-join cancelled after manual seal");
                            return;
                        }
                    } else {
                        tracing::error!(
                            attempts = total_attempts,
                            error = %err,
                            "peer auto-join exhausted retries; staying Sealed (use Shamir recovery shares or POST /v1/sys/unseal/auto)"
                        );
                    }
                }
            }
        }
    }

    /// Spawns the HA cache-invalidation listener (with `FullFlush` on reconnect)
    /// and optionally the [`RotationScheduler`] when `config.enable_scheduler` is enabled.
    pub fn start_background_tasks(&self) -> JoinHandle<()> {
        let service = self.clone();
        let storage = self.storage.clone();
        let cache = self.cache.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let scheduler = self.config.enable_scheduler.then(|| self.scheduler());
        let scheduler_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let sched_handle = scheduler.map(|s| s.spawn(scheduler_rx));

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                match storage.subscribe_invalidations().await {
                    Ok(mut stream) => {
                        if let Err(err) = service.sync_seal_metadata_from_storage().await {
                            tracing::warn!(
                                error = %err,
                                "initial seal metadata sync after subscribe failed"
                            );
                        }
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        loop {
                            tokio::select! {
                                _ = wait_for_shutdown(&mut shutdown_rx) => {
                                    if let Some(handle) = sched_handle {
                                        let _ = handle.await;
                                    }
                                    return;
                                }
                                maybe_event = stream.next() => {
                                    match maybe_event {
                                        Some(InvalidationEvent::KeySpecChanged { namespace_id, key_spec_id }) => {
                                            cache.invalidate_key_spec(namespace_id, key_spec_id);
                                        }
                                        Some(InvalidationEvent::PolicyChanged { namespace_id }) => {
                                            cache.invalidate_namespace_policies(namespace_id);
                                        }
                                        Some(InvalidationEvent::NamespaceChanged { namespace_id }) => {
                                            cache.invalidate_namespace(namespace_id);
                                        }
                                        Some(InvalidationEvent::FullFlush) => {
                                            cache.clear_and_zeroize();
                                            if let Err(err) = service.sync_seal_metadata_from_storage().await {
                                                tracing::warn!(
                                                    error = %err,
                                                    "seal metadata sync on FullFlush failed"
                                                );
                                            }
                                        }
                                        Some(InvalidationEvent::SealMetadataChanged) => {
                                            if let Err(err) = service.sync_seal_metadata_from_storage().await {
                                                tracing::warn!(
                                                    error = %err,
                                                    "seal metadata sync on SealMetadataChanged failed"
                                                );
                                            }
                                        }
                                        None => {
                                            cache.clear_and_zeroize();
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "invalidation stream subscription failed; flushing cache");
                        cache.clear_and_zeroize();
                    }
                }

                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        break;
                    }
                    _ = tokio::time::sleep(StdDuration::from_secs(INVALIDATION_RECONNECT_DELAY_SECS)) => {
                        // Flush again right before re-subscribing so missed events cannot linger.
                        cache.clear_and_zeroize();
                    }
                }
            }

            if let Some(handle) = sched_handle {
                let _ = handle.await;
            }
        })
    }

    // -----------------------------------------------------------------------
    // System Plane
    // -----------------------------------------------------------------------

    /// Returns node health and seal readiness without requiring authentication.
    pub async fn health(&self) -> HealthResponse {
        let seal_state = self.seal.state().await;
        let initialized = seal_state != SealState::Uninitialized;
        let sealed = seal_state != SealState::Unsealed;
        let status = match seal_state {
            SealState::Unsealed => "ok",
            SealState::Sealed => "sealed",
            SealState::Uninitialized => "uninitialized",
        }
        .to_string();
        HealthResponse {
            status,
            seal_state,
            initialized,
            sealed,
        }
    }

    /// Returns seal type, lifecycle state, progress, generation, auto-unseal flag, and Shamir parameters when initialized.
    pub async fn seal_status(&self) -> SealStatusResponse {
        let state = self.seal.state().await;
        let meta = match self.seal.metadata() {
            Some(m) => Some(m),
            None => self.storage.get_seal_metadata().await.ok().flatten(),
        };
        let auto_unseal_enabled = match &meta {
            Some(m) => m.seal_type != "shamir" && m.auto_seal_ciphertext.is_some(),
            None => self.seal.auto_unseal_enabled(),
        };
        SealStatusResponse {
            state,
            seal_type: meta
                .as_ref()
                .map_or_else(|| self.seal.seal_type().to_string(), |m| m.seal_type.clone()),
            threshold: meta.as_ref().map(|m| m.threshold),
            shares: meta.as_ref().map(|m| m.shares),
            progress: self.seal.progress(),
            generation: meta.as_ref().map_or(0, |m| m.generation),
            auto_unseal_enabled,
        }
    }

    /// Returns the Ed25519 audit verifying public key once derived at unseal.
    pub async fn audit_pubkey(&self) -> Option<[u8; 32]> {
        self.audit_chain.public_key().await
    }

    /// Initializes the seal, `"default"` namespace, `"system-admin"` policy, and bootstrap token.
    ///
    /// For `shamir` seals, the node remains `Sealed` until `threshold` unseal shares are submitted.
    /// For auto-unseal drivers, the node attempts immediate auto-unseal after persistence; if that
    /// post-persist step fails, the node fails safe to `Sealed` and still returns the recovery
    /// shares and bootstrap token with `auto_unseal_warning`.
    pub async fn init(&self, req: InitRequest) -> Result<InitResponse, CoreError> {
        let now = self.clock.now();
        let ttl = duration_from_secs(
            self.config.bootstrap_token_ttl_secs,
            "bootstrap_token_ttl_secs",
        )?;
        let expires_at = now
            .checked_add(ttl)
            .ok_or_else(|| CoreError::InvalidInput("bootstrap token expiry overflow".into()))?;

        let should_auto_unseal = self.seal.auto_unseal_enabled();
        let init_out = self
            .seal
            .initialize(SealInitConfig {
                threshold: req.threshold,
                shares: req.shares,
            })
            .await?;

        self.storage.save_seal_metadata(&init_out.metadata).await?;

        let default_ns = Namespace {
            id: Uuid::now_v7(),
            name: DEFAULT_NAMESPACE.to_string(),
            created_at: now,
            deleted_at: None,
        };
        self.storage.create_namespace(&default_ns).await?;

        let sys_admin_policy = Policy {
            id: Uuid::now_v7(),
            namespace_id: default_ns.id,
            name: "system-admin".to_string(),
            rules: vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".to_string(),
                actions: ALL_ACTIONS.to_vec(),
                algorithms: Vec::new(),
            }],
            created_at: now,
            updated_at: now,
        };
        self.storage.create_policy(&sys_admin_policy).await?;

        let bootstrap_token = generate_token_string();
        let raw_token_str = std::str::from_utf8(bootstrap_token.as_bytes())
            .map_err(|_| CoreError::Internal("generated token is not valid UTF-8".into()))?;
        let token_hash_key = derive_token_hash_key(&init_out.bootstrap_root_key)?;
        let token_hash = hash_token(&token_hash_key, raw_token_str)?;
        // Immediately drop transient key material before persisting or auditing.
        drop(token_hash_key);
        drop(init_out.bootstrap_root_key);

        let token_record = ServiceTokenRecord {
            id: Uuid::now_v7(),
            namespace_id: default_ns.id,
            name: "bootstrap".to_string(),
            token_hash,
            policy_ids: vec![sys_admin_policy.id],
            created_by: "system:init".to_string(),
            created_at: now,
            expires_at,
            revoked_at: None,
        };
        self.storage.create_token(&token_record).await?;

        self.audit_chain
            .record(AuditEventDraft {
                request_id: Uuid::now_v7().to_string(),
                namespace_id: Some(default_ns.id),
                principal_id: Some("system:init".into()),
                auth_method: None,
                action: "sys.init".into(),
                resource_key_spec: None,
                resource_key_version: None,
                outcome: AuditOutcome::Success,
                error_code: None,
                aad_sha256: None,
                client_addr: None,
            })
            .await?;

        if let Err(err) = self.storage.notify_seal_metadata_changed().await {
            tracing::warn!(error = %err, "failed to notify peers of initial seal metadata");
        }

        let mut auto_unseal_warning = None;
        if should_auto_unseal
            && init_out.metadata.seal_type != "shamir"
            && init_out.metadata.auto_seal_ciphertext.is_some()
        {
            let details = auto_unseal_audit_details(&init_out.metadata);
            let auto_res = match self.seal.auto_unseal().await {
                Ok(()) => {
                    self.attach_unsealed_runtime("sys.auto_unseal_complete", Some(details))
                        .await
                }
                Err(err) => {
                    self.record_auto_unseal_failed(&err, Some(details)).await;
                    // Do not seal/detach on auto_unseal() Err so a concurrent successful
                    // auto-unseal or manual unseal is never clobbered.
                    Err(err)
                }
            };
            if let Err(err) = auto_res {
                tracing::warn!(
                    error_code = error_code(&err),
                    seal_type = %init_out.metadata.seal_type,
                    generation = init_out.metadata.generation,
                    "post-init auto-unseal failed"
                );
                auto_unseal_warning = Some(format!(
                    "auto-unseal failed after init ({}): node remains Sealed; retry auto-unseal or use recovery shares",
                    error_code(&err)
                ));
            }
        }

        Ok(InitResponse {
            shares: init_out.shares,
            bootstrap_token,
            default_namespace_id: default_ns.id,
            system_admin_policy_id: sys_admin_policy.id,
            metadata: init_out.metadata,
            auto_unseal_warning,
        })
    }

    /// Submits one unseal share and anchors the Ed25519 audit chain when threshold is reached.
    pub async fn unseal(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError> {
        let progress = match self.seal.submit_unseal_share(share).await {
            Ok(progress) => progress,
            Err(err) => {
                let outcome = match err {
                    CoreError::InvalidShare | CoreError::CanaryMismatch => AuditOutcome::Denied,
                    _ => AuditOutcome::Error,
                };
                self.audit_chain
                    .record(AuditEventDraft {
                        request_id: Uuid::now_v7().to_string(),
                        namespace_id: None,
                        principal_id: None,
                        auth_method: None,
                        action: "sys.unseal".into(),
                        resource_key_spec: None,
                        resource_key_version: None,
                        outcome,
                        error_code: Some(error_code(&err).into()),
                        aad_sha256: None,
                        client_addr: None,
                    })
                    .await?;
                return Err(err);
            }
        };

        if progress.sealed {
            self.audit_chain
                .record(AuditEventDraft {
                    request_id: Uuid::now_v7().to_string(),
                    namespace_id: None,
                    principal_id: None,
                    auth_method: None,
                    action: "sys.unseal".into(),
                    resource_key_spec: None,
                    resource_key_version: None,
                    outcome: AuditOutcome::Success,
                    error_code: None,
                    aad_sha256: None,
                    client_addr: None,
                })
                .await?;
            return Ok(progress);
        }

        self.attach_unsealed_runtime("sys.unseal_complete", None)
            .await?;

        Ok(progress)
    }

    /// Reloads the latest persisted seal metadata while `Sealed` and unseals via the configured
    /// external auto-unseal wrapper. Idempotent when already `Unsealed`.
    pub async fn auto_unseal(&self) -> Result<SealStatusResponse, CoreError> {
        self.auto_unseal_guarded(None, false).await
    }

    /// Variant of [`Self::auto_unseal`] for background startup and peer auto-join loops that
    /// aborts cleanly with `Err(CoreError::Sealed)` (without emitting `sys.auto_unseal_failed`)
    /// if shutdown is signalled or [`Self::manual_seal_count`] diverges from `expected_manual_seal`.
    pub async fn auto_unseal_if_not_manually_sealed(
        &self,
        expected_manual_seal: u64,
    ) -> Result<SealStatusResponse, CoreError> {
        self.auto_unseal_guarded(Some(expected_manual_seal), true)
            .await
    }

    fn is_auto_unseal_guard_tripped(
        &self,
        expected_manual_seal: Option<u64>,
        respect_shutdown: bool,
    ) -> bool {
        (respect_shutdown && *self.shutdown_tx.borrow())
            || expected_manual_seal.is_some_and(|exp| self.manual_seal_count() != exp)
    }

    async fn auto_unseal_guarded(
        &self,
        expected_manual_seal: Option<u64>,
        respect_shutdown: bool,
    ) -> Result<SealStatusResponse, CoreError> {
        let abort_if_guarded = || {
            if self.is_auto_unseal_guard_tripped(expected_manual_seal, respect_shutdown) {
                Err(CoreError::Sealed)
            } else {
                Ok(())
            }
        };

        abort_if_guarded()?;

        match self.seal.state().await {
            SealState::Uninitialized => return Err(CoreError::Uninitialized),
            SealState::Unsealed => {
                let details = self.seal.metadata().as_ref().map(auto_unseal_audit_details);
                self.attach_unsealed_runtime_guarded(
                    "sys.auto_unseal_complete",
                    details,
                    expected_manual_seal,
                    respect_shutdown,
                )
                .await?;
                return Ok(self.seal_status().await);
            }
            SealState::Sealed => {}
        }

        abort_if_guarded()?;
        let storage_meta = match self.storage.get_seal_metadata().await {
            Ok(meta) => meta,
            Err(err) => {
                abort_if_guarded()?;
                self.record_auto_unseal_failed(&err, None).await;
                return Err(err);
            }
        };
        abort_if_guarded()?;

        let loaded_meta = match storage_meta {
            Some(meta) => {
                if let Err(err) = self.seal.reload_metadata(meta.clone()).await {
                    if matches!(err, CoreError::Conflict(_))
                        && self.seal.state().await == SealState::Unsealed
                    {
                        let details = self
                            .seal
                            .metadata()
                            .as_ref()
                            .or(Some(&meta))
                            .map(auto_unseal_audit_details);
                        self.attach_unsealed_runtime_guarded(
                            "sys.auto_unseal_complete",
                            details,
                            expected_manual_seal,
                            respect_shutdown,
                        )
                        .await?;
                        return Ok(self.seal_status().await);
                    }
                    abort_if_guarded()?;
                    self.record_auto_unseal_failed(&err, Some(auto_unseal_audit_details(&meta)))
                        .await;
                    return Err(err);
                }
                Some(meta)
            }
            None => self.seal.metadata(),
        };

        abort_if_guarded()?;
        let details = loaded_meta.as_ref().map(auto_unseal_audit_details);
        if let Err(err) = self.seal.auto_unseal().await {
            abort_if_guarded()?;
            self.record_auto_unseal_failed(&err, details).await;
            return Err(err);
        }

        let post_details = self
            .seal
            .metadata()
            .as_ref()
            .or(loaded_meta.as_ref())
            .map(auto_unseal_audit_details);
        self.attach_unsealed_runtime_guarded(
            "sys.auto_unseal_complete",
            post_details,
            expected_manual_seal,
            respect_shutdown,
        )
        .await?;

        Ok(self.seal_status().await)
    }

    async fn rollback_locked(&self, lifecycle: &mut LifecycleState) {
        lifecycle.bump_epoch();
        let _ = self.seal.seal().await;
        self.cache.clear_and_zeroize();
        let _ = self.audit_chain.detach_keypair().await;
    }

    async fn attach_unsealed_runtime(
        &self,
        action: &str,
        details: Option<serde_json::Value>,
    ) -> Result<(), CoreError> {
        self.attach_unsealed_runtime_guarded(action, details, None, false)
            .await
    }

    async fn attach_unsealed_runtime_guarded(
        &self,
        action: &str,
        details: Option<serde_json::Value>,
        expected_manual_seal: Option<u64>,
        respect_shutdown: bool,
    ) -> Result<(), CoreError> {
        let attach_lifecycle_epoch = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            if self.audit_chain.has_keypair().await {
                return Ok(());
            }
            if self.is_auto_unseal_guard_tripped(expected_manual_seal, respect_shutdown) {
                self.rollback_locked(&mut lifecycle).await;
                return Err(CoreError::Sealed);
            }

            let cache_epoch = self.cache.epoch();
            let root_key = match self.seal.root_key().await {
                Ok(rk) => rk,
                Err(CoreError::Sealed | CoreError::Uninitialized) => {
                    return Err(CoreError::Sealed);
                }
                Err(err) => {
                    self.rollback_locked(&mut lifecycle).await;
                    return Err(err);
                }
            };
            let audit_keypair = match AuditKeypair::from_root_key(&root_key) {
                Ok(kp) => kp,
                Err(err) => {
                    self.rollback_locked(&mut lifecycle).await;
                    return Err(err);
                }
            };
            let token_hash_key = match derive_token_hash_key(&root_key) {
                Ok(k) => k,
                Err(err) => {
                    self.rollback_locked(&mut lifecycle).await;
                    return Err(err);
                }
            };
            drop(root_key);

            let last_link = match self.audit_chain.last_chain_link().await {
                Ok(link) => link,
                Err(err) => {
                    self.rollback_locked(&mut lifecycle).await;
                    return Err(CoreError::AuditUnavailable(err.to_string()));
                }
            };

            if self.seal.state().await != SealState::Unsealed {
                return Err(CoreError::Sealed);
            }

            self.cache
                .set_token_hash_key_if_epoch(token_hash_key, cache_epoch);
            self.audit_chain
                .attach_keypair(audit_keypair, last_link)
                .await;
            lifecycle.bump_epoch()
        };

        if let Err(err) = self
            .audit_chain
            .record_with_details(
                AuditEventDraft {
                    request_id: Uuid::now_v7().to_string(),
                    namespace_id: None,
                    principal_id: None,
                    auth_method: None,
                    action: action.to_string(),
                    resource_key_spec: None,
                    resource_key_version: None,
                    outcome: AuditOutcome::Success,
                    error_code: None,
                    aad_sha256: None,
                    client_addr: None,
                },
                details,
            )
            .await
        {
            // Fail closed: roll back only if no newer lifecycle seal/unseal cycle superseded
            // this attach (background cache invalidation flushes do NOT bump lifecycle.epoch).
            let mut lifecycle = self.lifecycle_lock.lock().await;
            if lifecycle.epoch == attach_lifecycle_epoch {
                self.rollback_locked(&mut lifecycle).await;
            }
            return Err(err);
        }

        Ok(())
    }

    async fn record_auto_unseal_failed(
        &self,
        err: &CoreError,
        details: Option<serde_json::Value>,
    ) {
        if let Err(audit_err) = self
            .audit_chain
            .record_with_details(
                AuditEventDraft {
                    request_id: Uuid::now_v7().to_string(),
                    namespace_id: None,
                    principal_id: None,
                    auth_method: None,
                    action: "sys.auto_unseal_failed".into(),
                    resource_key_spec: None,
                    resource_key_version: None,
                    outcome: AuditOutcome::Error,
                    error_code: Some(error_code(err).to_string()),
                    aad_sha256: None,
                    client_addr: None,
                },
                details,
            )
            .await
        {
            tracing::warn!(
                audit_error = %audit_err,
                error_code = error_code(err),
                "failed to record sys.auto_unseal_failed audit event"
            );
        }
    }

    /// Fail-safe emergency seal: always zeroizes key material and transitions to `Sealed`
    /// even if [`AuditSink`] is unavailable.
    pub async fn seal(&self, ctx: &RequestContext) -> Result<SealResponse, CoreError> {
        if self.seal.state().await == SealState::Uninitialized {
            return Err(CoreError::Uninitialized);
        }
        self.authorize_system(ctx, Action::SystemAdmin).await?;

        Ok(self
            .perform_fail_safe_seal(
                Some(ctx.principal.id.clone()),
                Some(ctx.principal.auth_method),
                ctx.request_id.clone(),
                ctx.client_addr.clone(),
                "sys.seal",
            )
            .await)
    }

    /// Fail-safe seal invoked during graceful process shutdown.
    pub async fn system_seal_on_shutdown(&self) -> SealResponse {
        self.shutdown_background_tasks();
        let auto_join_handle = self.auto_join_handle.lock().await.take();
        if let Some(handle) = auto_join_handle {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(AUTO_JOIN_SHUTDOWN_TIMEOUT, handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }
        self.perform_fail_safe_seal(
            Some("system:shutdown".into()),
            None,
            Uuid::now_v7().to_string(),
            None,
            "sys.shutdown_seal",
        )
        .await
    }

    async fn perform_fail_safe_seal(
        &self,
        principal_id: Option<String>,
        auth_method: Option<AuthMethod>,
        request_id: String,
        client_addr: Option<String>,
        action: &str,
    ) -> SealResponse {
        let detached_kp = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            lifecycle.clear_rekey_session();
            lifecycle.bump_epoch();
            if action == "sys.seal" {
                self.manual_seal_count.fetch_add(1, Ordering::Release);
            }
            if let Err(err) = self.seal.seal().await {
                tracing::error!(error = %err, "seal transition returned error during fail-safe seal");
            }
            self.cache.clear_and_zeroize();
            // Outstanding BYOK import tokens do not survive a seal:
            // their wrap keys are dropped (and zeroized) with it.
            self.import_tokens.lock().await.clear();
            self.audit_chain.detach_keypair().await
        };

        let audit_res = self
            .audit_chain
            .record_with_detached_keypair(
                detached_kp.as_ref(),
                AuditEventDraft {
                    request_id,
                    namespace_id: None,
                    principal_id,
                    auth_method,
                    action: action.to_string(),
                    resource_key_spec: None,
                    resource_key_version: None,
                    outcome: AuditOutcome::Success,
                    error_code: None,
                    aad_sha256: None,
                    client_addr,
                },
            )
            .await;
        // Zeroize the detached Ed25519 signing key immediately after recording.
        drop(detached_kp);

        let audit_warning = match audit_res {
            Ok(_) => None,
            Err(err) => {
                tracing::error!(error = %err, "emergency seal completed but audit recording failed");
                Some(err.to_string())
            }
        };

        SealResponse {
            sealed: true,
            audit_warning,
        }
    }

    // -----------------------------------------------------------------------
    // System Plane: Quorum Shamir Rekey
    // -----------------------------------------------------------------------

    /// Starts a zero-downtime quorum-authorized Shamir seal rekey session.
    pub async fn rekey_init(
        &self,
        ctx: &RequestContext,
        req: RekeyInitRequest,
    ) -> Result<RekeyInitResponse, CoreError> {
        self.ensure_unsealed().await?;
        self.authorize_system(ctx, Action::SystemAdmin).await?;

        if req.new_threshold == 0 || req.new_shares == 0 || req.new_threshold > req.new_shares {
            return Err(CoreError::InvalidInput(
                "new_threshold and new_shares must satisfy 1 <= new_threshold <= new_shares".into(),
            ));
        }

        let (nonce, status) = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            match self.seal.state().await {
                SealState::Uninitialized => return Err(CoreError::Uninitialized),
                SealState::Sealed => return Err(CoreError::Sealed),
                SealState::Unsealed => {}
            }
            if lifecycle.rekey_or_migrate_in_flight.load(Ordering::Acquire) {
                return Err(CoreError::Conflict(
                    "a rekey or seal migration is already in progress".into(),
                ));
            }
            if lifecycle.rekey_session.is_some() {
                return Err(CoreError::Conflict("a rekey session is already active".into()));
            }
            let current_meta = self.current_seal_metadata().await?;
            let configured_seal_type = self.seal.seal_type();
            if current_meta.seal_type != configured_seal_type {
                return Err(CoreError::Conflict(format!(
                    "persisted seal_type '{}' does not match configured seal type '{configured_seal_type}'; run seal migrate first",
                    current_meta.seal_type
                )));
            }

            let mut raw_nonce = Zeroizing::new([0u8; REKEY_NONCE_LEN]);
            OsRng.fill_bytes(raw_nonce.as_mut());
            let nonce_str = encode_hex_32(&raw_nonce);
            let status = RekeyStatus {
                active: true,
                progress: 0,
                required_threshold: current_meta.threshold,
                new_shares: req.new_shares,
                new_threshold: req.new_threshold,
                generation: current_meta.generation,
            };
            lifecycle.rekey_session = Some(RekeySession {
                nonce: SecretBytes::from_slice(nonce_str.as_bytes()),
                new_shares: req.new_shares,
                new_threshold: req.new_threshold,
                required_threshold: current_meta.threshold,
                expected_generation: current_meta.generation,
                pending_shares: BTreeMap::new(),
            });
            (nonce_str, status)
        };

        let details = serde_json::json!({
            "generation": status.generation,
            "new_shares": status.new_shares,
            "new_threshold": status.new_threshold,
        });
        let draft = base_ctx_draft(ctx, None, "sys.rekey_init", AuditOutcome::Success);
        if let Err(err) = self.audit_chain.record_with_details(draft, Some(details)).await {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            lifecycle.clear_rekey_session();
            return Err(err);
        }

        Ok(RekeyInitResponse {
            nonce,
            status,
        })
    }

    /// Returns progress metadata for the active rekey session (if any).
    pub async fn rekey_status(&self) -> RekeyStatus {
        let lifecycle = self.lifecycle_lock.lock().await;
        if let Some(session) = lifecycle.rekey_session.as_ref() {
            return RekeyStatus {
                active: true,
                progress: session.pending_shares.len() as u8,
                required_threshold: session.required_threshold,
                new_shares: session.new_shares,
                new_threshold: session.new_threshold,
                generation: session.expected_generation,
            };
        }
        self.inactive_rekey_status().await
    }

    /// Cancels any active rekey session and zeroizes all pending shares.
    pub async fn rekey_cancel(&self, ctx: &RequestContext) -> Result<RekeyStatus, CoreError> {
        self.ensure_unsealed().await?;
        self.authorize_system(ctx, Action::SystemAdmin).await?;

        let status = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            if lifecycle.rekey_session.is_some() {
                lifecycle.clear_rekey_session();
                lifecycle.bump_epoch();
            }
            self.inactive_rekey_status().await
        };

        self.audit_ok(ctx, None, "sys.rekey_cancel", None, None, None)
            .await?;
        Ok(status)
    }

    /// Submits one existing Shamir share toward an active rekey session.
    ///
    /// Once `required_threshold` distinct valid shares are collected, a fresh seal key
    /// generation is prepared, persisted with optimistic generation CAS, and committed
    /// in memory ONLY after persistence succeeds.
    pub async fn rekey_update(
        &self,
        req: RekeyUpdateRequest,
    ) -> Result<RekeyUpdateResponse, CoreError> {
        let (in_flight, snapshot_epoch, collected, expected_gen, new_config) = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            match self.seal.state().await {
                SealState::Uninitialized => {
                    lifecycle.clear_rekey_session();
                    return Err(CoreError::Uninitialized);
                }
                SealState::Sealed => {
                    lifecycle.clear_rekey_session();
                    return Err(CoreError::Sealed);
                }
                SealState::Unsealed => {}
            }
            if lifecycle.rekey_or_migrate_in_flight.load(Ordering::Acquire) {
                return Err(CoreError::Conflict(
                    "a rekey or seal migration is already in progress".into(),
                ));
            }

            let current_meta = self.current_seal_metadata().await?;
            let Some(session) = lifecycle.rekey_session.as_mut() else {
                drop(lifecycle);
                let err = CoreError::InvalidInput("no active rekey session".into());
                self.audit_rekey_error(AuditOutcome::Denied, &err).await?;
                return Err(err);
            };

            if !ct_eq(session.nonce.as_bytes(), req.nonce.as_bytes()) {
                drop(lifecycle);
                let err = CoreError::InvalidInput("invalid rekey nonce".into());
                self.audit_rekey_error(AuditOutcome::Denied, &err).await?;
                return Err(err);
            }

            let share_bytes = req.share.as_bytes();
            if share_bytes.len() != REKEY_SHARE_LEN
                || share_bytes[0] == 0
                || share_bytes[0] > current_meta.shares
            {
                drop(lifecycle);
                let err = CoreError::InvalidShare;
                self.audit_rekey_error(AuditOutcome::Denied, &err).await?;
                return Err(err);
            }

            let share_id = share_bytes[0];
            session.pending_shares.entry(share_id).or_insert(req.share);

            let progress = session.pending_shares.len() as u8;
            if progress < session.required_threshold {
                let status = RekeyStatus {
                    active: true,
                    progress,
                    required_threshold: session.required_threshold,
                    new_shares: session.new_shares,
                    new_threshold: session.new_threshold,
                    generation: session.expected_generation,
                };
                drop(lifecycle);
                self.audit_chain
                    .record(AuditEventDraft {
                        request_id: Uuid::now_v7().to_string(),
                        namespace_id: None,
                        principal_id: None,
                        auth_method: None,
                        action: "sys.rekey_update".into(),
                        resource_key_spec: None,
                        resource_key_version: None,
                        outcome: AuditOutcome::Success,
                        error_code: None,
                        aad_sha256: None,
                        client_addr: None,
                    })
                    .await?;
                return Ok(RekeyUpdateResponse {
                    complete: false,
                    status,
                    shares: None,
                    audit_warning: None,
                });
            }

            let collected: Vec<SecretBytes> = session.pending_shares.values().cloned().collect();
            let expected_gen = session.expected_generation;
            let new_config = SealInitConfig {
                threshold: session.new_threshold,
                shares: session.new_shares,
            };
            let Some(in_flight) =
                InFlightGuard::try_acquire(&lifecycle.rekey_or_migrate_in_flight)
            else {
                return Err(CoreError::Conflict(
                    "a rekey or seal migration is already in progress".into(),
                ));
            };
            let snapshot_epoch = lifecycle.epoch;
            (in_flight, snapshot_epoch, collected, expected_gen, new_config)
        };

        // Release `lifecycle_lock` across the external KMS/HSM wrap-and-verify round-trip so
        // emergency `POST /v1/sys/seal` and shutdown sealing are never stalled.
        let prepare_res = self.seal.prepare_rekey(&collected, new_config).await;
        drop(collected);

        let mut prepared = match prepare_res {
            Ok(out) => out,
            Err(err) => {
                let is_unsealed = {
                    let mut lifecycle = self.lifecycle_lock.lock().await;
                    let _in_flight = in_flight;
                    if lifecycle.epoch == snapshot_epoch {
                        lifecycle.clear_rekey_session();
                    }
                    self.seal.state().await == SealState::Unsealed
                };
                if is_unsealed {
                    let outcome = match err {
                        CoreError::InvalidShare | CoreError::CanaryMismatch => AuditOutcome::Denied,
                        _ => AuditOutcome::Error,
                    };
                    self.audit_rekey_error(outcome, &err).await?;
                }
                return Err(err);
            }
        };

        let commit_warning = {
            let mut lifecycle = self.lifecycle_lock.lock().await;
            let _in_flight = in_flight;
            if lifecycle.epoch != snapshot_epoch || self.seal.state().await != SealState::Unsealed {
                drop(prepared);
                lifecycle.clear_rekey_session();
                return Err(CoreError::Conflict(
                    "vault was sealed or modified during operation".into(),
                ));
            }

            if let Err(err) = self
                .storage
                .update_seal_metadata(expected_gen, &prepared.metadata)
                .await
            {
                drop(prepared);
                lifecycle.clear_rekey_session();
                drop(_in_flight);
                drop(lifecycle);
                self.audit_rekey_error(AuditOutcome::Error, &err).await?;
                return Err(err);
            }

            let commit_warning = match self
                .seal
                .commit_rekey_metadata(prepared.metadata.clone())
                .await
            {
                Ok(()) => None,
                Err(err) => {
                    // Storage has already irreversibly committed generation N+1; never drop
                    // the only copy of new_shares on an in-memory commit failure.
                    tracing::error!(
                        generation = prepared.metadata.generation,
                        error = %err,
                        "seal metadata persisted at new generation but in-memory commit failed; returning new shares to prevent lockout"
                    );
                    Some(format!(
                        "in-memory seal metadata commit failed after storage persisted generation {}: {err}",
                        prepared.metadata.generation
                    ))
                }
            };

            // Zeroize session and transient bootstrap root key immediately after commit.
            lifecycle.clear_rekey_session();
            commit_warning
        };
        let new_shares = std::mem::take(&mut prepared.shares);
        let new_meta = prepared.metadata;
        drop(prepared.bootstrap_root_key);

        let details = serde_json::json!({
            "generation": new_meta.generation,
            "shares": new_meta.shares,
            "threshold": new_meta.threshold,
        });
        let audit_err_warning = match self
            .audit_chain
            .record_with_details(
                AuditEventDraft {
                    request_id: Uuid::now_v7().to_string(),
                    namespace_id: None,
                    principal_id: None,
                    auth_method: None,
                    action: "sys.rekey_complete".into(),
                    resource_key_spec: None,
                    resource_key_version: None,
                    outcome: AuditOutcome::Success,
                    error_code: None,
                    aad_sha256: None,
                    client_addr: None,
                },
                Some(details),
            )
            .await
        {
            Ok(_) => None,
            Err(err) => {
                // Generation N+1 is already durably committed and old shares are invalid;
                // never drop the only copy of new_shares on a post-commit audit failure.
                tracing::error!(
                    generation = new_meta.generation,
                    error = %err,
                    "rekey committed irreversibly but sys.rekey_complete audit recording failed"
                );
                Some(err.to_string())
            }
        };

        let audit_warning = match (commit_warning, audit_err_warning) {
            (Some(c), Some(a)) => Some(format!("{c}; audit recording failed: {a}")),
            (Some(c), None) => Some(c),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        };

        Ok(RekeyUpdateResponse {
            complete: true,
            status: RekeyStatus {
                active: false,
                progress: 0,
                required_threshold: new_meta.threshold,
                new_shares: 0,
                new_threshold: 0,
                generation: new_meta.generation,
            },
            shares: Some(new_shares),
            audit_warning,
        })
    }

    /// Migrates the persisted seal between `shamir` and the configured auto-seal wrapper
    /// (or re-wraps under a rotated active key/mechanism), preserving existing Shamir recovery shares.
    pub async fn migrate_seal(
        &self,
        ctx: &RequestContext,
        target: SealMigrationTarget,
        shares: Vec<SecretBytes>,
    ) -> Result<SealStatusResponse, CoreError> {
        self.ensure_unsealed().await?;
        self.authorize_system(ctx, Action::SystemAdmin).await?;

        let (in_flight, snapshot_epoch, current_gen) = {
            let lifecycle = self.lifecycle_lock.lock().await;
            match self.seal.state().await {
                SealState::Uninitialized => return Err(CoreError::Uninitialized),
                SealState::Sealed => return Err(CoreError::Sealed),
                SealState::Unsealed => {}
            }
            if lifecycle.rekey_session.is_some() {
                return Err(CoreError::Conflict(
                    "cannot migrate seal while a rekey is in progress".into(),
                ));
            }
            let Some(in_flight) =
                InFlightGuard::try_acquire(&lifecycle.rekey_or_migrate_in_flight)
            else {
                return Err(CoreError::Conflict(
                    "a rekey or seal migration is already in progress".into(),
                ));
            };

            let current_gen = self.current_seal_metadata().await?.generation;
            let snapshot_epoch = lifecycle.epoch;
            (in_flight, snapshot_epoch, current_gen)
        };

        // Release `lifecycle_lock` across the external KMS/HSM wrap-and-verify round-trip so
        // emergency `POST /v1/sys/seal` and shutdown sealing are never stalled.
        let new_meta = self.seal.prepare_seal_migration(&shares, target).await?;
        drop(shares);

        let target_label = {
            let lifecycle = self.lifecycle_lock.lock().await;
            let _in_flight = in_flight;
            if lifecycle.epoch != snapshot_epoch || self.seal.state().await != SealState::Unsealed {
                return Err(CoreError::Conflict(
                    "vault was sealed or modified during operation".into(),
                ));
            }

            self.storage
                .update_seal_metadata(current_gen, &new_meta)
                .await?;

            if let Err(err) = self.seal.commit_seal_migration(new_meta.clone()).await {
                tracing::error!(
                    generation = new_meta.generation,
                    seal_type = %new_meta.seal_type,
                    error = %err,
                    "seal migration persisted at new generation but in-memory commit failed"
                );
                return Err(err);
            }

            match target {
                SealMigrationTarget::Shamir => "shamir",
                SealMigrationTarget::Auto => "auto",
            }
        };

        let mut details = serde_json::Map::new();
        details.insert("target".into(), serde_json::Value::from(target_label));
        details.insert(
            "seal_type".into(),
            serde_json::Value::from(new_meta.seal_type.clone()),
        );
        details.insert(
            "generation".into(),
            serde_json::Value::from(new_meta.generation),
        );
        if let Some(key_id) = &new_meta.auto_seal_key_id {
            details.insert("key_id".into(), serde_json::Value::from(key_id.clone()));
        }
        if let Some(mechanism) = &new_meta.auto_seal_mechanism {
            details.insert(
                "mechanism".into(),
                serde_json::Value::from(mechanism.clone()),
            );
        }
        let draft = base_ctx_draft(ctx, None, "sys.seal_migrate", AuditOutcome::Success);
        self.audit_chain
            .record_with_details(draft, Some(serde_json::Value::Object(details)))
            .await?;

        Ok(self.seal_status().await)
    }

    async fn current_seal_metadata(&self) -> Result<SealMetadata, CoreError> {
        if let Some(meta) = self.seal.metadata() {
            return Ok(meta);
        }
        self.storage
            .get_seal_metadata()
            .await?
            .ok_or(CoreError::Uninitialized)
    }

    async fn inactive_rekey_status(&self) -> RekeyStatus {
        let meta = match self.seal.metadata() {
            Some(m) => Some(m),
            None => self.storage.get_seal_metadata().await.ok().flatten(),
        };
        RekeyStatus {
            active: false,
            progress: 0,
            required_threshold: meta.as_ref().map_or(0, |m| m.threshold),
            new_shares: 0,
            new_threshold: 0,
            generation: meta.as_ref().map_or(0, |m| m.generation),
        }
    }

    async fn audit_rekey_error(
        &self,
        outcome: AuditOutcome,
        err: &CoreError,
    ) -> Result<(), CoreError> {
        self.audit_chain
            .record(AuditEventDraft {
                request_id: Uuid::now_v7().to_string(),
                namespace_id: None,
                principal_id: None,
                auth_method: None,
                action: "sys.rekey_update".into(),
                resource_key_spec: None,
                resource_key_version: None,
                outcome,
                error_code: Some(error_code(err).to_string()),
                aad_sha256: None,
                client_addr: None,
            })
            .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Control Plane: Namespaces
    // -----------------------------------------------------------------------

    /// Creates a new tenant namespace.
    pub async fn create_namespace(
        &self,
        ctx: &RequestContext,
        name: String,
    ) -> Result<Namespace, CoreError> {
        self.ensure_unsealed().await?;
        self.authorize_system(ctx, Action::NamespaceAdmin).await?;
        validate_namespace_name(&name)?;

        let ns = Namespace {
            id: Uuid::now_v7(),
            name,
            created_at: self.clock.now(),
            deleted_at: None,
        };
        self.storage.create_namespace(&ns).await?;

        self.audit_ok(ctx, Some(ns.id), "namespace.create", None, None, None)
            .await?;
        Ok(ns)
    }

    /// Lists all namespaces (requires cluster-level `NamespaceAdmin` or `SystemAdmin`).
    pub async fn list_namespaces(&self, ctx: &RequestContext) -> Result<Vec<Namespace>, CoreError> {
        self.ensure_unsealed().await?;
        self.authorize_system(ctx, Action::NamespaceAdmin).await?;
        let namespaces = self.storage.list_namespaces().await?;
        self.audit_ok(ctx, None, "namespace.list", None, None, None)
            .await?;
        Ok(namespaces)
    }

    /// Lists namespaces with normalized offset/limit pagination.
    pub async fn list_namespaces_paged(
        &self,
        ctx: &RequestContext,
        pagination: Pagination,
    ) -> Result<Page<Namespace>, CoreError> {
        let namespaces = self.list_namespaces(ctx).await?;
        Ok(paginate_vec(namespaces, pagination))
    }

    /// Fetches a namespace by name.
    pub async fn get_namespace(
        &self,
        ctx: &RequestContext,
        name: String,
    ) -> Result<Namespace, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&name).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::NamespaceAdmin)
            .await?;
        self.audit_ok(ctx, Some(ns.id), "namespace.get", None, None, None)
            .await?;
        Ok(ns)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Key Specs
    // -----------------------------------------------------------------------

    /// Creates a new [`KeySpec`] and wraps its initial version 1 DEK.
    pub async fn create_key_spec(
        &self,
        ctx: &RequestContext,
        req: CreateKeySpecRequest,
    ) -> Result<KeySpec, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.name, Action::KeyCreate)
            .await?;
        self.authorize_key_algorithm(ctx, &ns, &req.name, Action::KeyCreate, req.algorithm)
            .await?;

        validate_key_spec_name(&req.name)?;
        if KeyUsageFlags::from_bits(req.allowed_ops.bits()).is_none() {
            return Err(CoreError::InvalidInput("invalid allowed_ops flags".into()));
        }
        self.validate_max_payload_bytes(req.max_payload_bytes)?;
        let _ = self.ciphers.get(req.algorithm)?;
        let ff1 = req.algorithm == CipherAlgorithm::FpeFf1;
        let algorithm_params = if ff1 {
            if req.allowed_ops.contains(KeyUsageFlags::ENVELOPE) {
                return Err(CoreError::InvalidInput("FF1 only supports direct operations".into()));
            }
            let format = req.ff1_format.unwrap_or_else(|| "decimal".into());
            vault_crypto::ff1::alphabet(&format)?;
            vault_core::AlgorithmParams::Ff1 { format }
        } else {
            if req.ff1_format.is_some() {
                return Err(CoreError::InvalidInput("ff1_format requires FF1".into()));
            }
            vault_core::AlgorithmParams::None
        };

        let now = self.clock.now();
        let rotation_policy = self.validate_rotation_policy(&req.rotation_policy, now)?;

        let mut raw_dek = Zeroizing::new([0u8; DEK_LEN]);
        OsRng.fill_bytes(raw_dek.as_mut());
        let dek = SecretBytes::from_slice(raw_dek.as_slice());
        self.store_new_key_spec(
            ctx,
            &ns,
            &root_key,
            cache_epoch,
            &req.name,
            req.algorithm,
            algorithm_params,
            req.allowed_ops,
            ff1 || req.require_aad,
            req.max_payload_bytes,
            rotation_policy,
            now,
            &dek,
            "key.create",
        )
        .await
    }

    /// Persist a new key spec with `dek` as version 1, wrapped under
    /// the namespace KEK. Shared by server-generated creation and
    /// BYOK import (KEY-009); `audit_action` distinguishes them.
    #[allow(clippy::too_many_arguments)]
    async fn store_new_key_spec(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        root_key: &SecretBytes,
        cache_epoch: u64,
        name: &str,
        algorithm: CipherAlgorithm,
        algorithm_params: vault_core::AlgorithmParams,
        allowed_ops: KeyUsageFlags,
        require_aad: bool,
        max_payload_bytes: u32,
        rotation_policy: RotationPolicy,
        now: OffsetDateTime,
        dek: &SecretBytes,
        audit_action: &str,
    ) -> Result<KeySpec, CoreError> {
        let spec_id = Uuid::now_v7();
        let ns_kek = self.get_or_derive_ns_kek(root_key, cache_epoch, ns.id)?;
        let (wrapped_dek, wrap_nonce) = wrap_dek(&ns_kek, ns.id, spec_id, 1, algorithm, dek)?;

        let spec = KeySpec {
            id: spec_id,
            namespace_id: ns.id,
            name: name.to_string(),
            algorithm,
            algorithm_params,
            allowed_ops,
            current_version: 1,
            min_decryption_version: 1,
            require_aad,
            max_payload_bytes,
            rotation_policy,
            state: KeyState::Active,
            created_at: now,
            updated_at: now,
        };
        let initial_version = KeyVersion {
            key_spec_id: spec.id,
            version: 1,
            wrapped_dek,
            wrap_nonce,
            state: VersionState::Active,
            created_at: now,
        };
        self.storage.create_key_spec(&spec, &initial_version).await?;

        self.audit_ok(
            ctx,
            Some(ns.id),
            audit_action,
            Some(&spec.name),
            Some(1),
            None,
        )
        .await?;
        Ok(spec)
    }

    /// Issue a single-use BYOK import token (KEY-009) bound to this
    /// namespace and key name. The returned wrap key is ephemeral;
    /// the caller wraps its 32-byte DEK under it (see
    /// `vault_crypto::wrap_imported_dek`) and calls
    /// [`Self::import_key_spec`] within five minutes.
    pub async fn create_import_token(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<CreateImportTokenResponse, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        // Potential phase only: the token does not bind an
        // algorithm, so any plausible KeyCreate grant may obtain
        // one — the import request itself runs the exact phase
        // against its chosen algorithm before creating the key.
        self.authorize_namespace_potential(ctx, &ns, &name, Action::KeyCreate)
            .await?;
        validate_key_spec_name(&name)?;

        let now = self.clock.now();
        let expires_at = now + time::Duration::minutes(5);
        let mut wrap_key = Zeroizing::new(vec![0u8; DEK_LEN]);
        OsRng.fill_bytes(&mut wrap_key);
        let token_id = Uuid::now_v7();
        let wrapping_key = wrap_key.to_vec();
        // Issuing wrap key material is audited like other sensitive
        // key operations; the key itself is never recorded.
        self.audit_ok(ctx, Some(ns.id), "key.import_token", Some(&name), None, None)
            .await?;
        let mut tokens = self.import_tokens.lock().await;
        tokens.retain(|_, state| state.expires_at > now);
        tokens.insert(
            token_id,
            ImportTokenState {
                namespace_id: ns.id,
                name,
                wrap_key,
                expires_at,
            },
        );
        Ok(CreateImportTokenResponse {
            token_id,
            namespace_id: ns.id,
            wrapping_key,
            expires_at,
        })
    }

    /// Import a caller-supplied DEK as version 1 of a new key spec
    /// (KEY-009). The import token is consumed by the first attempt
    /// that reaches the unwrap step, which is what makes the fixed
    /// import nonce safe; attempts rejected earlier (authorization,
    /// validation, FF1) leave it live until expiry. FF1 keys cannot
    /// be imported: their key material is derived, not a raw DEK.
    /// Raw keys are never accepted by the normal encrypt/decrypt
    /// paths; this is the only entry point for caller-supplied key
    /// material.
    pub async fn import_key_spec(
        &self,
        ctx: &RequestContext,
        req: ImportKeyRequest,
    ) -> Result<KeySpec, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.name, Action::KeyCreate)
            .await?;
        self.authorize_key_algorithm(ctx, &ns, &req.name, Action::KeyCreate, req.algorithm)
            .await?;

        validate_key_spec_name(&req.name)?;
        if KeyUsageFlags::from_bits(req.allowed_ops.bits()).is_none() {
            return Err(CoreError::InvalidInput("invalid allowed_ops flags".into()));
        }
        self.validate_max_payload_bytes(req.max_payload_bytes)?;
        let _ = self.ciphers.get(req.algorithm)?;
        if req.algorithm == CipherAlgorithm::FpeFf1 {
            return Err(CoreError::InvalidInput(
                "FF1 key material cannot be imported".into(),
            ));
        }

        let now = self.clock.now();
        // Consume the token before the sole unwrap attempt, so a
        // failed unwrap (or a later validation failure) cannot be
        // retried under the same wrap key.
        let state = self
            .import_tokens
            .lock()
            .await
            .remove(&req.token_id)
            .ok_or_else(|| {
                CoreError::InvalidInput("import token not found or already used".into())
            })?;
        if state.namespace_id != ns.id || state.name != req.name {
            return Err(CoreError::InvalidInput(
                "import token was issued for a different namespace or key name".into(),
            ));
        }
        if state.expires_at <= now {
            return Err(CoreError::InvalidInput("import token has expired".into()));
        }
        let dek = unwrap_imported_dek(&state.wrap_key, ns.id, req.token_id, &req.wrapped_dek)?;
        let rotation_policy = self.validate_rotation_policy(&req.rotation_policy, now)?;
        self.store_new_key_spec(
            ctx,
            &ns,
            &root_key,
            cache_epoch,
            &req.name,
            req.algorithm,
            vault_core::AlgorithmParams::None,
            req.allowed_ops,
            req.require_aad,
            req.max_payload_bytes,
            rotation_policy,
            now,
            &dek,
            "key.import",
        )
        .await
    }

    /// Reads metadata for a single key spec.
    pub async fn get_key_spec(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<KeySpec, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyRead)
            .await?;

        let spec = self.get_key_spec_fresh(ns.id, &name).await?;
        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.read",
            Some(&spec.name),
            Some(spec.current_version),
            None,
        )
        .await?;
        Ok(spec)
    }

    /// Lists all key specs in a namespace.
    pub async fn list_key_specs(
        &self,
        ctx: &RequestContext,
        namespace: String,
    ) -> Result<Vec<KeySpec>, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::KeyRead)
            .await?;

        let specs = self.storage.list_key_specs(ns.id).await?;
        self.audit_ok(ctx, Some(ns.id), "key.list", None, None, None)
            .await?;
        Ok(specs)
    }

    /// Lists key specs in a namespace with normalized offset/limit pagination.
    pub async fn list_key_specs_paged(
        &self,
        ctx: &RequestContext,
        namespace: String,
        pagination: Pagination,
    ) -> Result<Page<KeySpec>, CoreError> {
        let specs = self.list_key_specs(ctx, namespace).await?;
        Ok(paginate_vec(specs, pagination))
    }

    /// Lists non-secret version metadata for a key spec (never exposes wrapped DEKs or nonces).
    pub async fn list_key_versions(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<Vec<KeyVersionMetadata>, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyRead)
            .await?;

        let spec = self.get_key_spec_fresh(ns.id, &name).await?;
        let versions = self.storage.list_key_versions(spec.id).await?;
        let metadata: Vec<KeyVersionMetadata> = versions
            .into_iter()
            .map(|v| KeyVersionMetadata {
                version: v.version,
                state: v.state,
                created_at: v.created_at,
            })
            .collect();
        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.list_versions",
            Some(&spec.name),
            None,
            None,
        )
        .await?;
        Ok(metadata)
    }

    /// Updates mutable policy attributes of a [`KeySpec`].
    pub async fn update_key_spec_policy(
        &self,
        ctx: &RequestContext,
        req: UpdateKeySpecPolicyRequest,
    ) -> Result<KeySpec, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace(ctx, &ns, &req.name, Action::KeyUpdate)
            .await?;

        let mut spec = self.get_key_spec_fresh(ns.id, &req.name).await?;
        let now = self.clock.now();

        if let Some(allowed_ops) = req.allowed_ops {
            if KeyUsageFlags::from_bits(allowed_ops.bits()).is_none() {
                return Err(CoreError::InvalidInput("invalid allowed_ops flags".into()));
            }
            spec.allowed_ops = allowed_ops;
        }
        if let Some(min_ver) = req.min_decryption_version {
            if min_ver < spec.min_decryption_version || min_ver > spec.current_version {
                return Err(CoreError::InvalidInput(format!(
                    "min_decryption_version must lie in {}..={}",
                    spec.min_decryption_version, spec.current_version
                )));
            }
            spec.min_decryption_version = min_ver;
        }
        if let Some(require_aad) = req.require_aad {
            spec.require_aad = require_aad;
        }
        if let Some(max_payload_bytes) = req.max_payload_bytes {
            self.validate_max_payload_bytes(max_payload_bytes)?;
            spec.max_payload_bytes = max_payload_bytes;
        }
        if let Some(rotation_policy) = req.rotation_policy {
            spec.rotation_policy = self.validate_rotation_policy(&rotation_policy, now)?;
        }
        if let Some(new_state) = req.state {
            if matches!(new_state, KeyState::PendingDeletion { .. }) {
                return Err(CoreError::InvalidInput(
                    "use schedule_key_deletion to enter PendingDeletion".into(),
                ));
            }
            if matches!(spec.state, KeyState::PendingDeletion { .. }) {
                return Err(CoreError::InvalidInput(
                    "use cancel_key_deletion to leave PendingDeletion".into(),
                ));
            }
            spec.state = new_state;
        }
        if spec.algorithm == CipherAlgorithm::FpeFf1 && (!spec.require_aad || spec.allowed_ops.contains(KeyUsageFlags::ENVELOPE)) {
            return Err(CoreError::InvalidInput("FF1 requires a tweak and direct operations".into()));
        }
        spec.updated_at = now;

        self.storage.update_key_spec(&spec).await?;
        self.cache.invalidate_key_spec(ns.id, spec.id);

        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.update",
            Some(&spec.name),
            Some(spec.current_version),
            None,
        )
        .await?;
        Ok(spec)
    }

    /// Manually rotates a key spec to `current_version + 1`.
    pub async fn rotate_key_spec(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<KeySpec, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyRotate)
            .await?;

        let ns_kek = self.get_or_derive_ns_kek(&root_key, cache_epoch, ns.id)?;

        for _ in 0..MAX_MANUAL_ROTATE_RETRIES {
            let spec = self.get_key_spec_fresh(ns.id, &name).await?;
            match spec.state {
                KeyState::Disabled => return Err(CoreError::KeyDisabled),
                KeyState::PendingDeletion { .. } => return Err(CoreError::KeyPendingDeletion),
                KeyState::Active | KeyState::DecryptOnly => {}
            }

            let now = self.clock.now();
            let new_version_num = spec
                .current_version
                .checked_add(1)
                .ok_or_else(|| CoreError::Internal("key version overflow".into()))?;
            let next_rotation_at = if spec.rotation_policy.auto_rotate {
                let secs = spec.rotation_policy.interval_secs.ok_or_else(|| {
                    CoreError::InvalidInput("auto_rotate requires interval_secs".into())
                })?;
                Some(
                    now.checked_add(duration_from_secs(secs, "interval_secs")?)
                        .ok_or_else(|| {
                            CoreError::InvalidInput("next_rotation_at overflow".into())
                        })?,
                )
            } else {
                None
            };

            let mut raw_dek = Zeroizing::new([0u8; DEK_LEN]);
            OsRng.fill_bytes(raw_dek.as_mut());
            let dek = SecretBytes::from_slice(raw_dek.as_slice());
            let (wrapped_dek, wrap_nonce) =
                wrap_dek(&ns_kek, ns.id, spec.id, new_version_num, spec.algorithm, &dek)?;
            let new_version = KeyVersion {
                key_spec_id: spec.id,
                version: new_version_num,
                wrapped_dek,
                wrap_nonce,
                state: VersionState::Active,
                created_at: now,
            };

            if let Some(rotated) = self
                .storage
                .try_rotate_key_spec(
                    spec.id,
                    spec.current_version,
                    None,
                    new_version,
                    next_rotation_at,
                )
                .await?
            {
                self.cache.invalidate_key_spec(ns.id, rotated.id);
                self.audit_ok(
                    ctx,
                    Some(ns.id),
                    "key.rotate",
                    Some(&rotated.name),
                    Some(rotated.current_version),
                    None,
                )
                .await?;
                return Ok(rotated);
            }
        }

        Err(CoreError::Conflict(
            "concurrent key rotation prevented progress".into(),
        ))
    }

    /// Places a key spec into `PendingDeletion` for the validated grace period.
    pub async fn schedule_key_deletion(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
        grace_period_secs: Option<u64>,
    ) -> Result<KeySpec, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyDelete)
            .await?;

        let grace_secs = grace_period_secs.unwrap_or(self.config.default_deletion_grace_secs);
        if grace_secs < self.config.min_deletion_grace_secs
            || grace_secs > self.config.max_deletion_grace_secs
        {
            return Err(CoreError::InvalidInput(format!(
                "grace_period_secs must lie in {}..={}",
                self.config.min_deletion_grace_secs, self.config.max_deletion_grace_secs
            )));
        }

        let mut spec = self.get_key_spec_fresh(ns.id, &name).await?;
        if matches!(spec.state, KeyState::PendingDeletion { .. }) {
            return Err(CoreError::Conflict("key is already pending deletion".into()));
        }

        let now = self.clock.now();
        let delete_after = now
            .checked_add(duration_from_secs(grace_secs, "grace_period_secs")?)
            .ok_or_else(|| CoreError::InvalidInput("delete_after timestamp overflow".into()))?;
        spec.state = KeyState::PendingDeletion { delete_after };
        spec.updated_at = now;
        self.storage.update_key_spec(&spec).await?;
        self.cache.invalidate_key_spec(ns.id, spec.id);

        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.schedule_deletion",
            Some(&spec.name),
            Some(spec.current_version),
            None,
        )
        .await?;
        Ok(spec)
    }

    /// Cancels a pending deletion and restores the key spec to [`KeyState::Disabled`].
    pub async fn cancel_key_deletion(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<KeySpec, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyDelete)
            .await?;

        let mut spec = self.get_key_spec_fresh(ns.id, &name).await?;
        if !matches!(spec.state, KeyState::PendingDeletion { .. }) {
            return Err(CoreError::InvalidInput(
                "key is not pending deletion".into(),
            ));
        }

        spec.state = KeyState::Disabled;
        spec.updated_at = self.clock.now();
        self.storage.update_key_spec(&spec).await?;
        self.cache.invalidate_key_spec(ns.id, spec.id);

        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.cancel_deletion",
            Some(&spec.name),
            Some(spec.current_version),
            None,
        )
        .await?;
        Ok(spec)
    }

    /// Destroys wrapped DEKs strictly below `spec.min_decryption_version`.
    pub async fn purge_old_versions(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<u64, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, &name, Action::KeyDelete)
            .await?;

        let spec = self.get_key_spec_fresh(ns.id, &name).await?;
        let purged = self
            .storage
            .purge_old_versions(spec.id, spec.min_decryption_version)
            .await?;
        self.cache.invalidate_key_spec(ns.id, spec.id);

        self.audit_ok(
            ctx,
            Some(ns.id),
            "key.purge_old_versions",
            Some(&spec.name),
            Some(spec.min_decryption_version),
            None,
        )
        .await?;
        Ok(purged)
    }

    // -----------------------------------------------------------------------
    // Control Plane: Policies & Bindings
    // -----------------------------------------------------------------------

    /// Creates a namespace-scoped RBAC policy.
    pub async fn create_policy(
        &self,
        ctx: &RequestContext,
        req: CreatePolicyRequest,
    ) -> Result<Policy, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;
        self.enforce_system_admin_escalation_guard(ctx, &ns, &req.rules)
            .await?;

        if req.name.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "policy name must not be empty".into(),
            ));
        }
        for rule in &req.rules {
            validate_rule_pattern(&rule.key_spec_pattern)?;
            validate_rule_algorithms(rule)?;
        }

        let now = self.clock.now();
        let policy = Policy {
            id: Uuid::now_v7(),
            namespace_id: ns.id,
            name: req.name,
            rules: req.rules,
            created_at: now,
            updated_at: now,
        };
        self.storage.create_policy(&policy).await?;
        self.cache.invalidate_namespace_policies(ns.id);

        self.audit_ok(ctx, Some(ns.id), "policy.create", None, None, None)
            .await?;
        Ok(policy)
    }

    /// Dry-run validates policy rules without persisting or auditing a change.
    pub async fn validate_policy(
        &self,
        ctx: &RequestContext,
        req: ValidatePolicyRequest,
    ) -> Result<PolicyValidation, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;
        self.enforce_system_admin_escalation_guard(ctx, &ns, &req.rules)
            .await?;

        if let Some(name) = &req.name {
            if name.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "policy name must not be empty".into(),
                ));
            }
        }
        for rule in &req.rules {
            validate_rule_pattern(&rule.key_spec_pattern)?;
            validate_rule_algorithms(rule)?;
        }

        Ok(PolicyValidation {
            name: req.name,
            valid: true,
            rule_count: req.rules.len(),
        })
    }

    /// Updates a policy's rules in place while preserving its bindings.
    pub async fn update_policy(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
        rules: Vec<PolicyRule>,
    ) -> Result<Policy, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        let existing = self
            .storage
            .get_policy_by_name(ns.id, &name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("policy {name}")))?;

        // Guard both adding SystemAdmin and mutating an existing SystemAdmin policy.
        self.enforce_system_admin_escalation_guard(ctx, &ns, &rules)
            .await?;
        self.enforce_system_admin_escalation_guard(ctx, &ns, &existing.rules)
            .await?;

        for rule in &rules {
            validate_rule_pattern(&rule.key_spec_pattern)?;
            validate_rule_algorithms(rule)?;
        }

        let updated = Policy {
            rules,
            updated_at: self.clock.now(),
            ..existing
        };
        self.storage.update_policy(&updated).await?;
        self.cache.invalidate_namespace_policies(ns.id);

        self.audit_ok(ctx, Some(ns.id), "policy.update", None, None, None)
            .await?;
        Ok(updated)
    }

    /// Reads a namespace-scoped RBAC policy by name.
    pub async fn get_policy(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<Policy, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        let policy = self
            .storage
            .get_policy_by_name(ns.id, &name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("policy {name}")))?;
        self.audit_ok(ctx, Some(ns.id), "policy.get", None, None, None)
            .await?;
        Ok(policy)
    }

    /// Lists all bindings attached to a named policy within a namespace.
    pub async fn list_policy_bindings(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        let policy = self
            .storage
            .get_policy_by_name(ns.id, &name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("policy {name}")))?;
        let bindings = self.storage.list_bindings_for_policy(policy.id).await?;
        self.audit_ok(ctx, Some(ns.id), "policy.list_bindings", None, None, None)
            .await?;
        Ok(bindings)
    }

    /// Lists all RBAC policies in a namespace.
    pub async fn list_policies(
        &self,
        ctx: &RequestContext,
        namespace: String,
    ) -> Result<Vec<Policy>, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        let policies = self.storage.list_policies(ns.id).await?;
        self.audit_ok(ctx, Some(ns.id), "policy.list", None, None, None)
            .await?;
        Ok(policies)
    }

    /// Lists RBAC policies in a namespace with normalized offset/limit pagination.
    pub async fn list_policies_paged(
        &self,
        ctx: &RequestContext,
        namespace: String,
        pagination: Pagination,
    ) -> Result<Page<Policy>, CoreError> {
        let policies = self.list_policies(ctx, namespace).await?;
        Ok(paginate_vec(policies, pagination))
    }

    /// Deletes a namespace-scoped RBAC policy and its bindings.
    pub async fn delete_policy(
        &self,
        ctx: &RequestContext,
        namespace: String,
        name: String,
    ) -> Result<(), CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        self.storage.delete_policy(ns.id, &name).await?;
        self.cache.invalidate_namespace_policies(ns.id);
        self.audit_ok(ctx, Some(ns.id), "policy.delete", None, None, None)
            .await?;
        Ok(())
    }

    /// Binds a policy to a principal or role within a namespace.
    pub async fn bind_policy(
        &self,
        ctx: &RequestContext,
        req: BindPolicyRequest,
    ) -> Result<PolicyBinding, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        if req.subject_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "subject_id must not be empty".into(),
            ));
        }
        let policy = self
            .storage
            .get_policy_by_name(ns.id, &req.policy_name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("policy {}", req.policy_name)))?;
        if policy
            .rules
            .iter()
            .any(|r| r.actions.contains(&Action::SystemAdmin))
        {
            self.authorize_namespace(ctx, &ns, "*", Action::SystemAdmin)
                .await?;
        }

        let binding = PolicyBinding {
            id: Uuid::now_v7(),
            namespace_id: ns.id,
            policy_id: policy.id,
            subject_type: req.subject_type,
            subject_id: req.subject_id,
            created_at: self.clock.now(),
        };
        self.storage.create_policy_binding(&binding).await?;
        self.cache.invalidate_namespace_policies(ns.id);

        self.audit_ok(ctx, Some(ns.id), "policy.bind", None, None, None)
            .await?;
        Ok(binding)
    }

    /// Deletes a policy binding by ID within a namespace.
    pub async fn unbind_policy(
        &self,
        ctx: &RequestContext,
        namespace: String,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::PolicyAdmin)
            .await?;

        self.storage.delete_policy_binding(ns.id, binding_id).await?;
        self.cache.invalidate_namespace_policies(ns.id);
        self.audit_ok(ctx, Some(ns.id), "policy.unbind", None, None, None)
            .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Control Plane: Service Tokens & Audit Queries
    // -----------------------------------------------------------------------

    /// Creates a scoped service token enforcing Decision 3A delegation rules.
    pub async fn create_token(
        &self,
        ctx: &RequestContext,
        req: CreateTokenRequest,
    ) -> Result<CreateTokenResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        let caller_policies = self
            .authorize_namespace(ctx, &ns, "*", Action::TokenAdmin)
            .await?;

        if req.name.trim().is_empty() {
            return Err(CoreError::InvalidInput("token name must not be empty".into()));
        }
        if req.policy_ids.is_empty() {
            return Err(CoreError::InvalidInput(
                "token must attach at least one policy_id".into(),
            ));
        }
        if req.ttl_secs == 0 || req.ttl_secs > self.config.token_max_ttl_secs {
            return Err(CoreError::InvalidInput(format!(
                "ttl_secs must lie in 1..={}",
                self.config.token_max_ttl_secs
            )));
        }

        let mut attached_policies = Vec::with_capacity(req.policy_ids.len());
        for pid in &req.policy_ids {
            let policy = self
                .get_policy_cached(*pid)
                .await?
                .ok_or_else(|| CoreError::NotFound(format!("policy {pid}")))?;
            attached_policies.push(policy);
        }

        if let Err(err) =
            PolicyEngine::validate_token_delegation(&caller_policies, ns.id, &attached_policies)
        {
            self.audit_denied(ctx, Some(ns.id), "token.create", None, None)
                .await?;
            return Err(err);
        }

        let raw_token = generate_token_string();
        let raw_str = std::str::from_utf8(raw_token.as_bytes())
            .map_err(|_| CoreError::Internal("generated token is not valid UTF-8".into()))?;
        let token_hash_key = self.get_or_derive_token_hash_key(&root_key, cache_epoch)?;
        let token_hash = hash_token(&token_hash_key, raw_str)?;

        let now = self.clock.now();
        let expires_at = now
            .checked_add(duration_from_secs(req.ttl_secs, "ttl_secs")?)
            .ok_or_else(|| CoreError::InvalidInput("token expiry overflow".into()))?;
        let record = ServiceTokenRecord {
            id: Uuid::now_v7(),
            namespace_id: ns.id,
            name: req.name,
            token_hash,
            policy_ids: req.policy_ids,
            created_by: ctx.principal.id.clone(),
            created_at: now,
            expires_at,
            revoked_at: None,
        };
        self.storage.create_token(&record).await?;

        let details = serde_json::json!({
            "target_token_id": record.id,
            "policy_ids": record.policy_ids,
            "ttl_secs": req.ttl_secs,
        });
        let draft = base_ctx_draft(ctx, Some(ns.id), "token.create", AuditOutcome::Success);
        self.audit_chain
            .record_with_details(draft, Some(details))
            .await?;
        Ok(CreateTokenResponse {
            token: raw_token,
            metadata: ServiceTokenMetadata::from(&record),
        })
    }

    /// Revokes a service token immediately.
    pub async fn revoke_token(
        &self,
        ctx: &RequestContext,
        namespace: String,
        token_id: Uuid,
    ) -> Result<bool, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::TokenAdmin)
            .await?;

        let revoked = self
            .storage
            .revoke_token(ns.id, token_id, self.clock.now())
            .await?;
        self.audit_ok(ctx, Some(ns.id), "token.revoke", None, None, None)
            .await?;
        Ok(revoked)
    }

    /// Lists public metadata for service tokens in a namespace.
    pub async fn list_tokens(
        &self,
        ctx: &RequestContext,
        namespace: String,
    ) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace(ctx, &ns, "*", Action::TokenAdmin)
            .await?;

        let tokens = self.storage.list_tokens(ns.id).await?;
        self.audit_ok(ctx, Some(ns.id), "token.list", None, None, None)
            .await?;
        Ok(tokens)
    }

    /// Lists service token metadata in a namespace with normalized offset/limit pagination.
    pub async fn list_tokens_paged(
        &self,
        ctx: &RequestContext,
        namespace: String,
        pagination: Pagination,
    ) -> Result<Page<ServiceTokenMetadata>, CoreError> {
        let tokens = self.list_tokens(ctx, namespace).await?;
        Ok(paginate_vec(tokens, pagination))
    }

    /// Queries audit events scoped to a namespace or cluster-wide (`SystemAdmin` only).
    pub async fn query_audit(
        &self,
        ctx: &RequestContext,
        namespace: Option<String>,
        mut query: AuditQuery,
    ) -> Result<AuditPage, CoreError> {
        self.ensure_unsealed().await?;

        let scoped_ns_id = if let Some(ns_name) = namespace {
            let ns = self.resolve_namespace(&ns_name).await?;
            self.authorize_namespace(ctx, &ns, "*", Action::AuditRead)
                .await?;
            query.namespace_id = Some(ns.id);
            Some(ns.id)
        } else if let Some(ns_id) = query.namespace_id {
            let ns = self.resolve_namespace_by_id(ns_id).await?;
            self.authorize_namespace(ctx, &ns, "*", Action::AuditRead)
                .await?;
            Some(ns.id)
        } else {
            self.authorize_system(ctx, Action::SystemAdmin).await?;
            None
        };

        if query.limit == 0 {
            query.limit = DEFAULT_AUDIT_QUERY_LIMIT;
        } else if query.limit > MAX_AUDIT_QUERY_LIMIT {
            query.limit = MAX_AUDIT_QUERY_LIMIT;
        }

        let page = self.audit_sink.query(&query).await?;
        self.audit_ok(ctx, scoped_ns_id, "audit.query", None, None, None)
            .await?;
        Ok(page)
    }

    // -----------------------------------------------------------------------
    // Data Plane
    // -----------------------------------------------------------------------

    /// Encrypts plaintext under the current active version of `req.key_spec`.
    pub async fn encrypt(
        &self,
        ctx: &RequestContext,
        req: EncryptRequest,
    ) -> Result<EncryptResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.key_spec, Action::Encrypt)
            .await?;

        let spec = self.get_key_spec_cached(ns.id, &req.key_spec).await?;
        self.authorize_key_algorithm(ctx, &ns, &spec.name, Action::Encrypt, spec.algorithm)
            .await?;
        if !spec.allowed_ops.contains(KeyUsageFlags::ENCRYPT) {
            self.audit_denied(ctx, Some(ns.id), "data.encrypt", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        let result = async {
            check_key_state_for_encrypt(&spec)?;
            check_aad_requirement(&spec, req.aad.as_deref())?;
            self.check_payload_size(&spec, req.plaintext.len())?;

            let engine = self.ciphers.get(spec.algorithm)?;
            let dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, spec.current_version)
                .await?;
            let out = engine.encrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: spec.current_version,
                dek: &dek,
                payload: req.plaintext.as_bytes(),
                aad_or_tweak: req.aad.as_deref(),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &spec.algorithm_params,
            })?;
            Ok::<_, CoreError>(out)
        }
        .await;

        let out = match result {
            Ok(out) => out,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    "data.encrypt",
                    Some(&spec.name),
                    Some(spec.current_version),
                    req.aad.as_deref(),
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        self.audit_ok(
            ctx,
            Some(ns.id),
            "data.encrypt",
            Some(&spec.name),
            Some(out.key_version),
            aad_digest(req.aad.as_deref()),
        )
        .await?;

        Ok(EncryptResponse {
            algorithm: spec.algorithm,
            ciphertext: out.bytes,
            key_version: out.key_version,
        })
    }

    /// Decrypts a `Direct` ciphertext under its resolved key version.
    pub async fn decrypt(
        &self,
        ctx: &RequestContext,
        req: DecryptRequest,
    ) -> Result<DecryptResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.key_spec, Action::Decrypt)
            .await?;

        let mut spec = self.get_key_spec_cached(ns.id, &req.key_spec).await?;
        self.authorize_key_algorithm(ctx, &ns, &spec.name, Action::Decrypt, spec.algorithm)
            .await?;
        let mut target_ver = req.key_version;
        let result = async {
            let engine = self.ciphers.get(spec.algorithm)?;
            let (resolved_version, inspected_usage) =
                resolve_version_for_ciphertext(engine.as_ref(), &req.ciphertext, req.key_version)?;
            target_ver = Some(resolved_version);

            if inspected_usage == Some(CipherUsage::DataKey) {
                return Err(CoreError::InvalidInput(
                    "cannot decrypt DataKey envelope with decrypt; use decrypt_data_key".into(),
                ));
            }

            if resolved_version > spec.current_version {
                spec = self.get_key_spec_fresh(ns.id, &req.key_spec).await?;
            }
            if !spec.allowed_ops.contains(KeyUsageFlags::DECRYPT) {
                self.audit_denied(
                    ctx,
                    Some(ns.id),
                    "data.decrypt",
                    Some(&spec.name),
                    Some(resolved_version),
                )
                .await?;
                return Err(CoreError::PermissionDenied);
            }
            check_key_state_for_decrypt(&spec)?;
            check_aad_requirement(&spec, req.aad.as_deref())?;

            let dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, resolved_version)
                .await?;
            let plaintext = engine.decrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: resolved_version,
                dek: &dek,
                payload: &req.ciphertext,
                aad_or_tweak: req.aad.as_deref(),
                usage: CipherUsage::Direct,
                explicit_version: req.key_version,
                params: &spec.algorithm_params,
            })?;
            Ok::<_, CoreError>((plaintext, resolved_version))
        }
        .await;

        let (plaintext, target_version) = match result {
            Ok(pair) => pair,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    "data.decrypt",
                    Some(&spec.name),
                    target_ver,
                    req.aad.as_deref(),
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        self.audit_ok(
            ctx,
            Some(ns.id),
            "data.decrypt",
            Some(&spec.name),
            Some(target_version),
            aad_digest(req.aad.as_deref()),
        )
        .await?;

        Ok(DecryptResponse {
            plaintext,
            key_version: target_version,
        })
    }

    /// Re-encrypts a ciphertext under the latest active key version while preserving `CipherUsage`.
    pub async fn rewrap(
        &self,
        ctx: &RequestContext,
        req: RewrapRequest,
    ) -> Result<RewrapResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;

        // Check caller holds at least one rewrap permission before probing key existence.
        let (can_direct, can_datakey) = self.rewrap_permissions(ctx, &ns, &req.key_spec).await?;
        if !can_direct && !can_datakey {
            self.audit_denied(ctx, Some(ns.id), "data.rewrap", Some(&req.key_spec), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }

        let mut spec = self.get_key_spec_cached(ns.id, &req.key_spec).await?;
        // Algorithm phase (POL-001): narrow the name-based rewrap
        // permissions by the key's algorithm. Denials surface through
        // the existing per-usage audit paths below.
        let can_direct = can_direct
            && self
                .key_algorithm_allowed(ctx, &ns, &spec.name, Action::Rewrap, spec.algorithm)
                .await?;
        let can_datakey = can_datakey
            && self
                .key_algorithm_allowed(
                    ctx,
                    &ns,
                    &spec.name,
                    Action::RewrapDataKey,
                    spec.algorithm,
                )
                .await?;
        let mut action_name = "data.rewrap";
        let mut target_ver = req.key_version;
        let result = async {
            let engine = self.ciphers.get(spec.algorithm)?;
            let (src_version, inspected_usage) =
                resolve_version_for_ciphertext(engine.as_ref(), &req.ciphertext, req.key_version)?;
            target_ver = Some(src_version);
            let usage = inspected_usage.unwrap_or(CipherUsage::Direct);

            let (allowed, resolved_action) = match usage {
                CipherUsage::Direct => (can_direct, "data.rewrap"),
                CipherUsage::DataKey => (can_datakey, "datakey.rewrap"),
            };
            action_name = resolved_action;
            if !allowed {
                self.audit_denied(
                    ctx,
                    Some(ns.id),
                    action_name,
                    Some(&spec.name),
                    Some(src_version),
                )
                .await?;
                return Err(CoreError::PermissionDenied);
            }

            if src_version > spec.current_version {
                spec = self.get_key_spec_fresh(ns.id, &req.key_spec).await?;
            }
            if !spec.allowed_ops.contains(KeyUsageFlags::REWRAP) {
                self.audit_denied(
                    ctx,
                    Some(ns.id),
                    action_name,
                    Some(&spec.name),
                    Some(src_version),
                )
                .await?;
                return Err(CoreError::PermissionDenied);
            }
            check_key_state_for_encrypt(&spec)?;
            check_aad_requirement(&spec, req.aad.as_deref())?;

            let src_dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, src_version)
                .await?;
            let plaintext = engine.decrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: src_version,
                dek: &src_dek,
                payload: &req.ciphertext,
                aad_or_tweak: req.aad.as_deref(),
                usage,
                explicit_version: req.key_version,
                params: &spec.algorithm_params,
            })?;

            let dst_dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, spec.current_version)
                .await?;
            let out = engine.encrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: spec.current_version,
                dek: &dst_dek,
                payload: plaintext.as_bytes(),
                aad_or_tweak: req.aad.as_deref(),
                usage,
                explicit_version: None,
                params: &spec.algorithm_params,
            })?;
            drop(plaintext);
            Ok::<_, CoreError>(out)
        }
        .await;

        let out = match result {
            Ok(out) => out,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    action_name,
                    Some(&spec.name),
                    target_ver,
                    req.aad.as_deref(),
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        self.audit_ok(
            ctx,
            Some(ns.id),
            action_name,
            Some(&spec.name),
            Some(out.key_version),
            aad_digest(req.aad.as_deref()),
        )
        .await?;

        Ok(RewrapResponse {
            algorithm: spec.algorithm,
            ciphertext: out.bytes,
            key_version: out.key_version,
        })
    }

    /// Encrypts a batch of items with upfront authorization and per-item results.
    pub async fn batch_encrypt(
        &self,
        ctx: &RequestContext,
        namespace: String,
        key_spec: String,
        items: Vec<BatchEncryptItem>,
    ) -> Result<Vec<Result<EncryptResponse, CoreError>>, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        self.check_batch_size(items.len())?;

        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &key_spec, Action::Encrypt)
            .await?;
        let spec = self.get_key_spec_cached(ns.id, &key_spec).await?;
        self.authorize_key_algorithm(ctx, &ns, &spec.name, Action::Encrypt, spec.algorithm)
            .await?;
        if !spec.allowed_ops.contains(KeyUsageFlags::ENCRYPT) {
            self.audit_denied(ctx, Some(ns.id), "data.batch_encrypt", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        if let Err(err) = check_key_state_for_encrypt(&spec) {
            self.audit_crypto_error(
                ctx,
                Some(ns.id),
                "data.batch_encrypt",
                Some(&spec.name),
                Some(spec.current_version),
                None,
                &err,
            )
            .await?;
            return Err(err);
        }

        let engine = self.ciphers.get(spec.algorithm)?;
        let dek = match self
            .get_or_unwrap_dek(&root_key, cache_epoch, &spec, spec.current_version)
            .await
        {
            Ok(dek) => dek,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    "data.batch_encrypt",
                    Some(&spec.name),
                    Some(spec.current_version),
                    None,
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        let mut results = Vec::with_capacity(items.len());
        let mut successes = 0usize;
        let mut failures = 0usize;
        let mut error_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

        for item in items {
            let res = (|| {
                check_aad_requirement(&spec, item.aad.as_deref())?;
                self.check_payload_size(&spec, item.plaintext.len())?;
                let out = engine.encrypt(&CipherInput {
                    namespace_id: ns.id,
                    key_spec_id: spec.id,
                    version: spec.current_version,
                    dek: &dek,
                    payload: item.plaintext.as_bytes(),
                    aad_or_tweak: item.aad.as_deref(),
                    usage: CipherUsage::Direct,
                    explicit_version: None,
                    params: &spec.algorithm_params,
                })?;
                Ok(EncryptResponse {
                    algorithm: spec.algorithm,
                    ciphertext: out.bytes,
                    key_version: out.key_version,
                })
            })();
            match &res {
                Ok(_) => successes += 1,
                Err(err) => {
                    self.audit_crypto_error(
                        ctx,
                        Some(ns.id),
                        "data.batch_encrypt.item",
                        Some(&spec.name),
                        Some(spec.current_version),
                        item.aad.as_deref(),
                        err,
                    )
                    .await?;
                    failures += 1;
                    *error_counts.entry(error_code(err)).or_insert(0) += 1;
                }
            }
            results.push(res);
        }

        self.audit_batch(
            ctx,
            ns.id,
            "data.batch_encrypt",
            &spec.name,
            Some(spec.current_version),
            successes,
            failures,
            error_counts,
        )
        .await?;
        Ok(results)
    }

    /// Decrypts a batch of `Direct` ciphertexts with upfront authorization and per-item results.
    pub async fn batch_decrypt(
        &self,
        ctx: &RequestContext,
        namespace: String,
        key_spec: String,
        items: Vec<BatchDecryptItem>,
    ) -> Result<Vec<Result<DecryptResponse, CoreError>>, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        self.check_batch_size(items.len())?;

        let ns = self.resolve_namespace(&namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &key_spec, Action::Decrypt)
            .await?;
        let mut spec = self.get_key_spec_cached(ns.id, &key_spec).await?;
        self.authorize_key_algorithm(ctx, &ns, &spec.name, Action::Decrypt, spec.algorithm)
            .await?;
        if !spec.allowed_ops.contains(KeyUsageFlags::DECRYPT) {
            self.audit_denied(ctx, Some(ns.id), "data.batch_decrypt", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        if let Err(err) = check_key_state_for_decrypt(&spec) {
            self.audit_crypto_error(
                ctx,
                Some(ns.id),
                "data.batch_decrypt",
                Some(&spec.name),
                None,
                None,
                &err,
            )
            .await?;
            return Err(err);
        }
        let engine = self.ciphers.get(spec.algorithm)?;

        let mut results = Vec::with_capacity(items.len());
        let mut successes = 0usize;
        let mut failures = 0usize;
        let mut error_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

        for item in items {
            let mut audit_version = item.key_version;
            let res = async {
                let (target_version, inspected_usage) = resolve_version_for_ciphertext(
                    engine.as_ref(),
                    &item.ciphertext,
                    item.key_version,
                )?;
                audit_version = Some(target_version);
                if inspected_usage == Some(CipherUsage::DataKey) {
                    return Err(CoreError::InvalidInput(
                        "cannot decrypt DataKey envelope with decrypt; use decrypt_data_key".into(),
                    ));
                }
                if target_version > spec.current_version {
                    spec = self.get_key_spec_fresh(ns.id, &key_spec).await?;
                }
                if !spec.allowed_ops.contains(KeyUsageFlags::DECRYPT) {
                    return Err(CoreError::PermissionDenied);
                }
                check_key_state_for_decrypt(&spec)?;
                check_aad_requirement(&spec, item.aad.as_deref())?;
                let dek = self
                    .get_or_unwrap_dek(&root_key, cache_epoch, &spec, target_version)
                    .await?;
                let plaintext = engine.decrypt(&CipherInput {
                    namespace_id: ns.id,
                    key_spec_id: spec.id,
                    version: target_version,
                    dek: &dek,
                    payload: &item.ciphertext,
                    aad_or_tweak: item.aad.as_deref(),
                    usage: CipherUsage::Direct,
                    explicit_version: item.key_version,
                    params: &spec.algorithm_params,
                })?;
                Ok::<_, CoreError>(DecryptResponse {
                    plaintext,
                    key_version: target_version,
                })
            }
            .await;

            match &res {
                Ok(_) => successes += 1,
                Err(err) => {
                    self.audit_crypto_error(
                        ctx,
                        Some(ns.id),
                        "data.batch_decrypt.item",
                        Some(&spec.name),
                        audit_version,
                        item.aad.as_deref(),
                        err,
                    )
                    .await?;
                    failures += 1;
                    *error_counts.entry(error_code(err)).or_insert(0) += 1;
                }
            }
            results.push(res);
        }

        self.audit_batch(
            ctx,
            ns.id,
            "data.batch_decrypt",
            &spec.name,
            None,
            successes,
            failures,
            error_counts,
        )
        .await?;
        Ok(results)
    }

    /// Rewraps a batch of ciphertexts with upfront authorization and per-item results.
    pub async fn batch_rewrap(
        &self,
        ctx: &RequestContext,
        namespace: String,
        key_spec: String,
        items: Vec<BatchRewrapItem>,
    ) -> Result<Vec<Result<RewrapResponse, CoreError>>, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        self.check_batch_size(items.len())?;

        let ns = self.resolve_namespace(&namespace).await?;
        let (can_direct, can_datakey) = self.rewrap_permissions(ctx, &ns, &key_spec).await?;
        if !can_direct && !can_datakey {
            self.audit_denied(ctx, Some(ns.id), "data.batch_rewrap", Some(&key_spec), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }

        let mut spec = self.get_key_spec_cached(ns.id, &key_spec).await?;
        // Algorithm phase (POL-001), mirroring single rewrap: narrow
        // the potential permissions by the key's algorithm before
        // any item is processed.
        let can_direct = can_direct
            && self
                .key_algorithm_allowed(ctx, &ns, &spec.name, Action::Rewrap, spec.algorithm)
                .await?;
        let can_datakey = can_datakey
            && self
                .key_algorithm_allowed(
                    ctx,
                    &ns,
                    &spec.name,
                    Action::RewrapDataKey,
                    spec.algorithm,
                )
                .await?;
        if !can_direct && !can_datakey {
            self.audit_denied(ctx, Some(ns.id), "data.batch_rewrap", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        if !spec.allowed_ops.contains(KeyUsageFlags::REWRAP) {
            self.audit_denied(ctx, Some(ns.id), "data.batch_rewrap", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        if let Err(err) = check_key_state_for_encrypt(&spec) {
            self.audit_crypto_error(
                ctx,
                Some(ns.id),
                "data.batch_rewrap",
                Some(&spec.name),
                Some(spec.current_version),
                None,
                &err,
            )
            .await?;
            return Err(err);
        }
        let engine = self.ciphers.get(spec.algorithm)?;

        let mut results = Vec::with_capacity(items.len());
        let mut successes = 0usize;
        let mut failures = 0usize;
        let mut error_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

        for item in items {
            let mut audit_version = item.key_version;
            let res = async {
                let (src_version, inspected_usage) = resolve_version_for_ciphertext(
                    engine.as_ref(),
                    &item.ciphertext,
                    item.key_version,
                )?;
                audit_version = Some(src_version);
                let usage = inspected_usage.unwrap_or(CipherUsage::Direct);
                let allowed = match usage {
                    CipherUsage::Direct => can_direct,
                    CipherUsage::DataKey => can_datakey,
                };
                if !allowed {
                    return Err(CoreError::PermissionDenied);
                }
                if src_version > spec.current_version {
                    spec = self.get_key_spec_fresh(ns.id, &key_spec).await?;
                }
                if !spec.allowed_ops.contains(KeyUsageFlags::REWRAP) {
                    return Err(CoreError::PermissionDenied);
                }
                check_key_state_for_encrypt(&spec)?;
                check_aad_requirement(&spec, item.aad.as_deref())?;

                let src_dek = self
                    .get_or_unwrap_dek(&root_key, cache_epoch, &spec, src_version)
                    .await?;
                let plaintext = engine.decrypt(&CipherInput {
                    namespace_id: ns.id,
                    key_spec_id: spec.id,
                    version: src_version,
                    dek: &src_dek,
                    payload: &item.ciphertext,
                    aad_or_tweak: item.aad.as_deref(),
                    usage,
                    explicit_version: item.key_version,
                    params: &spec.algorithm_params,
                })?;
                let dst_dek = self
                    .get_or_unwrap_dek(&root_key, cache_epoch, &spec, spec.current_version)
                    .await?;
                let out = engine.encrypt(&CipherInput {
                    namespace_id: ns.id,
                    key_spec_id: spec.id,
                    version: spec.current_version,
                    dek: &dst_dek,
                    payload: plaintext.as_bytes(),
                    aad_or_tweak: item.aad.as_deref(),
                    usage,
                    explicit_version: None,
                    params: &spec.algorithm_params,
                })?;
                Ok::<_, CoreError>(RewrapResponse {
                    algorithm: spec.algorithm,
                    ciphertext: out.bytes,
                    key_version: out.key_version,
                })
            }
            .await;

            match &res {
                Ok(_) => successes += 1,
                Err(err) => {
                    self.audit_crypto_error(
                        ctx,
                        Some(ns.id),
                        "data.batch_rewrap.item",
                        Some(&spec.name),
                        audit_version,
                        item.aad.as_deref(),
                        err,
                    )
                    .await?;
                    failures += 1;
                    *error_counts.entry(error_code(err)).or_insert(0) += 1;
                }
            }
            results.push(res);
        }

        self.audit_batch(
            ctx,
            ns.id,
            "data.batch_rewrap",
            &spec.name,
            Some(spec.current_version),
            successes,
            failures,
            error_counts,
        )
        .await?;
        Ok(results)
    }

    /// Generates a random 256-bit data key and wraps it under the `DataKey` usage domain.
    pub async fn generate_data_key(
        &self,
        ctx: &RequestContext,
        req: GenerateDataKeyRequest,
    ) -> Result<GenerateDataKeyResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.key_spec, Action::GenerateDataKey)
            .await?;

        let spec = self.get_key_spec_cached(ns.id, &req.key_spec).await?;
        self.authorize_key_algorithm(
            ctx,
            &ns,
            &spec.name,
            Action::GenerateDataKey,
            spec.algorithm,
        )
        .await?;
        if !spec.allowed_ops.contains(KeyUsageFlags::ENVELOPE) {
            self.audit_denied(ctx, Some(ns.id), "datakey.generate", Some(&spec.name), None)
                .await?;
            return Err(CoreError::PermissionDenied);
        }
        let result = async {
            check_key_state_for_encrypt(&spec)?;
            check_aad_requirement(&spec, req.aad.as_deref())?;

            let engine = self.ciphers.get(spec.algorithm)?;
            let dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, spec.current_version)
                .await?;

            let mut raw_data_key = Zeroizing::new([0u8; DATA_KEY_LEN]);
            OsRng.fill_bytes(raw_data_key.as_mut());
            let data_key = SecretBytes::from_slice(raw_data_key.as_slice());

            let out = engine.encrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: spec.current_version,
                dek: &dek,
                payload: data_key.as_bytes(),
                aad_or_tweak: req.aad.as_deref(),
                usage: CipherUsage::DataKey,
                explicit_version: None,
                params: &spec.algorithm_params,
            })?;
            Ok::<_, CoreError>((data_key, out))
        }
        .await;

        let (data_key, out) = match result {
            Ok(pair) => pair,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    "datakey.generate",
                    Some(&spec.name),
                    Some(spec.current_version),
                    req.aad.as_deref(),
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        self.audit_ok(
            ctx,
            Some(ns.id),
            "datakey.generate",
            Some(&spec.name),
            Some(out.key_version),
            aad_digest(req.aad.as_deref()),
        )
        .await?;

        Ok(GenerateDataKeyResponse {
            plaintext: req.return_plaintext.then_some(data_key),
            wrapped_key: out.bytes,
            key_version: out.key_version,
        })
    }

    /// Unwraps a data key envelope produced by [`Self::generate_data_key`].
    pub async fn decrypt_data_key(
        &self,
        ctx: &RequestContext,
        req: DecryptDataKeyRequest,
    ) -> Result<DecryptDataKeyResponse, CoreError> {
        let (root_key, cache_epoch) = self.ensure_unsealed().await?;
        let ns = self.resolve_namespace(&req.namespace).await?;
        self.authorize_namespace_potential(ctx, &ns, &req.key_spec, Action::DecryptDataKey)
            .await?;

        let mut spec = self.get_key_spec_cached(ns.id, &req.key_spec).await?;
        self.authorize_key_algorithm(
            ctx,
            &ns,
            &spec.name,
            Action::DecryptDataKey,
            spec.algorithm,
        )
        .await?;
        let mut target_ver = req.key_version;
        let result = async {
            let engine = self.ciphers.get(spec.algorithm)?;
            let (resolved_version, inspected_usage) =
                resolve_version_for_ciphertext(engine.as_ref(), &req.wrapped_key, req.key_version)?;
            target_ver = Some(resolved_version);

            if inspected_usage == Some(CipherUsage::Direct) {
                return Err(CoreError::InvalidInput(
                    "cannot unwrap Direct ciphertext with decrypt_data_key; use decrypt".into(),
                ));
            }

            if resolved_version > spec.current_version {
                spec = self.get_key_spec_fresh(ns.id, &req.key_spec).await?;
            }
            if !spec.allowed_ops.contains(KeyUsageFlags::ENVELOPE) {
                self.audit_denied(
                    ctx,
                    Some(ns.id),
                    "datakey.decrypt",
                    Some(&spec.name),
                    Some(resolved_version),
                )
                .await?;
                return Err(CoreError::PermissionDenied);
            }
            check_key_state_for_decrypt(&spec)?;
            check_aad_requirement(&spec, req.aad.as_deref())?;

            let dek = self
                .get_or_unwrap_dek(&root_key, cache_epoch, &spec, resolved_version)
                .await?;
            let plaintext = engine.decrypt(&CipherInput {
                namespace_id: ns.id,
                key_spec_id: spec.id,
                version: resolved_version,
                dek: &dek,
                payload: &req.wrapped_key,
                aad_or_tweak: req.aad.as_deref(),
                usage: CipherUsage::DataKey,
                explicit_version: req.key_version,
                params: &spec.algorithm_params,
            })?;
            Ok::<_, CoreError>((plaintext, resolved_version))
        }
        .await;

        let (plaintext, target_version) = match result {
            Ok(pair) => pair,
            Err(err) => {
                self.audit_crypto_error(
                    ctx,
                    Some(ns.id),
                    "datakey.decrypt",
                    Some(&spec.name),
                    target_ver,
                    req.aad.as_deref(),
                    &err,
                )
                .await?;
                return Err(err);
            }
        };

        self.audit_ok(
            ctx,
            Some(ns.id),
            "datakey.decrypt",
            Some(&spec.name),
            Some(target_version),
            aad_digest(req.aad.as_deref()),
        )
        .await?;

        Ok(DecryptDataKeyResponse {
            plaintext,
            key_version: target_version,
        })
    }

    // -----------------------------------------------------------------------
    // Internal Helpers
    // -----------------------------------------------------------------------

    async fn ensure_unsealed(&self) -> Result<(SecretBytes, u64), CoreError> {
        // Capture the cache epoch before reading the root key so a concurrent seal
        // always invalidates any subsequent secret-cache write from this call.
        let cache_epoch = self.cache.epoch();
        let root_key = self.seal.root_key().await?;
        Ok((root_key, cache_epoch))
    }

    fn validate_max_payload_bytes(&self, max_payload_bytes: u32) -> Result<(), CoreError> {
        let max_u64 = u64::from(max_payload_bytes);
        if max_u64 == 0 || max_u64 > self.config.server_max_payload_bytes as u64 {
            return Err(CoreError::InvalidInput(format!(
                "max_payload_bytes must lie in 1..={}",
                self.config.server_max_payload_bytes
            )));
        }
        Ok(())
    }

    fn validate_rotation_policy(
        &self,
        policy: &RotationPolicy,
        now: OffsetDateTime,
    ) -> Result<RotationPolicy, CoreError> {
        if !policy.auto_rotate {
            if let Some(interval_secs) = policy.interval_secs {
                let delta = duration_from_secs(interval_secs, "interval_secs")?;
                now.checked_add(delta).ok_or_else(|| {
                    CoreError::InvalidInput("interval_secs exceeds representable date range".into())
                })?;
            }
            return Ok(RotationPolicy {
                auto_rotate: false,
                interval_secs: policy.interval_secs,
                next_rotation_at: None,
            });
        }
        let Some(interval_secs) = policy.interval_secs else {
            return Err(CoreError::InvalidInput(
                "rotation interval_secs is required when auto_rotate is true".into(),
            ));
        };
        if interval_secs < self.config.min_rotation_interval_secs {
            return Err(CoreError::InvalidInput(format!(
                "rotation interval_secs must be >= {}",
                self.config.min_rotation_interval_secs
            )));
        }
        let next_rotation_at = now
            .checked_add(duration_from_secs(interval_secs, "interval_secs")?)
            .ok_or_else(|| CoreError::InvalidInput("next_rotation_at overflow".into()))?;
        Ok(RotationPolicy {
            auto_rotate: true,
            interval_secs: Some(interval_secs),
            next_rotation_at: Some(next_rotation_at),
        })
    }

    fn check_payload_size(&self, spec: &KeySpec, actual: usize) -> Result<(), CoreError> {
        let max = usize::min(
            spec.max_payload_bytes as usize,
            self.config.server_max_payload_bytes,
        );
        if actual > max {
            return Err(CoreError::PayloadTooLarge { max, actual });
        }
        Ok(())
    }

    fn check_batch_size(&self, actual: usize) -> Result<(), CoreError> {
        if actual > self.config.max_batch_size {
            return Err(CoreError::BatchTooLarge {
                max: self.config.max_batch_size,
                actual,
            });
        }
        Ok(())
    }

    async fn resolve_namespace(&self, name: &str) -> Result<Namespace, CoreError> {
        if let Some(ns) = self.cache.get_namespace_by_name(name) {
            return Ok(ns);
        }
        let ns = self
            .storage
            .get_namespace_by_name(name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("namespace {name}")))?;
        self.cache.insert_namespace(ns.clone());
        Ok(ns)
    }

    async fn resolve_namespace_by_id(&self, id: Uuid) -> Result<Namespace, CoreError> {
        if let Some(ns) = self.cache.get_namespace_by_id(id) {
            return Ok(ns);
        }
        let ns = self
            .storage
            .get_namespace_by_id(id)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("namespace {id}")))?;
        self.cache.insert_namespace(ns.clone());
        Ok(ns)
    }

    async fn get_key_spec_cached(&self, ns_id: Uuid, name: &str) -> Result<KeySpec, CoreError> {
        if let Some(spec) = self.cache.get_key_spec_by_name(ns_id, name) {
            return Ok(spec);
        }
        self.get_key_spec_fresh(ns_id, name).await
    }

    async fn get_key_spec_fresh(&self, ns_id: Uuid, name: &str) -> Result<KeySpec, CoreError> {
        let spec = self
            .storage
            .get_key_spec_by_name(ns_id, name)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("key spec {name}")))?;
        self.cache.insert_key_spec(spec.clone());
        Ok(spec)
    }

    async fn get_policy_cached(&self, policy_id: Uuid) -> Result<Option<Policy>, CoreError> {
        if let Some(policy) = self.cache.get_policy_by_id(policy_id) {
            return Ok(Some(policy));
        }
        let policy = self.storage.get_policy_by_id(policy_id).await?;
        if let Some(ref p) = policy {
            self.cache.insert_policy(p.clone());
        }
        Ok(policy)
    }

    fn get_or_derive_ns_kek(
        &self,
        root_key: &SecretBytes,
        cache_epoch: u64,
        ns_id: Uuid,
    ) -> Result<SecretBytes, CoreError> {
        if let Some(kek) = self.cache.get_ns_kek(ns_id) {
            return Ok(kek);
        }
        let kek = derive_namespace_kek(root_key, ns_id)?;
        self.cache
            .insert_ns_kek_if_epoch(ns_id, kek.clone(), cache_epoch);
        Ok(kek)
    }

    fn get_or_derive_token_hash_key(
        &self,
        root_key: &SecretBytes,
        cache_epoch: u64,
    ) -> Result<SecretBytes, CoreError> {
        if let Some(key) = self.cache.get_token_hash_key() {
            return Ok(key);
        }
        let key = derive_token_hash_key(root_key)?;
        self.cache
            .set_token_hash_key_if_epoch(key.clone(), cache_epoch);
        Ok(key)
    }

    async fn get_or_unwrap_dek(
        &self,
        root_key: &SecretBytes,
        cache_epoch: u64,
        spec: &KeySpec,
        version: u32,
    ) -> Result<SecretBytes, CoreError> {
        if version < spec.min_decryption_version {
            return Err(CoreError::KeyVersionTooOld {
                version,
                min_version: spec.min_decryption_version,
            });
        }
        if let Some(dek) = self.cache.get_dek(spec.id, version) {
            return Ok(dek);
        }
        let kv = self
            .storage
            .get_key_version(spec.id, version)
            .await?
            .ok_or_else(|| {
                CoreError::NotFound(format!("key version {version} for {}", spec.name))
            })?;
        if kv.state == VersionState::Destroyed {
            return Err(CoreError::KeyVersionTooOld {
                version,
                min_version: spec.min_decryption_version,
            });
        }

        let ns_kek = self.get_or_derive_ns_kek(root_key, cache_epoch, spec.namespace_id)?;
        let dek = unwrap_dek(
            &ns_kek,
            spec.namespace_id,
            spec.id,
            version,
            spec.algorithm,
            &kv.wrapped_dek,
            &kv.wrap_nonce,
        )?;
        self.cache
            .insert_dek_if_epoch(spec.id, version, dek.clone(), cache_epoch);
        Ok(dek)
    }

    async fn load_policies_for_principal(
        &self,
        namespace_id: Uuid,
        principal: &Principal,
    ) -> Result<Vec<Policy>, CoreError> {
        let mut subjects = Vec::with_capacity(1 + principal.roles.len());
        subjects.push(principal.id.clone());
        subjects.extend(principal.roles.iter().cloned());
        subjects.sort();
        subjects.dedup();

        let mut policies = match self
            .cache
            .get_policies_for_subjects(namespace_id, &subjects)
        {
            Some(cached) => cached,
            None => {
                let loaded = self
                    .storage
                    .list_policies_for_principal(namespace_id, &subjects)
                    .await?;
                self.cache
                    .insert_policies_for_subjects(namespace_id, subjects, loaded.clone());
                loaded
            }
        };

        let mut seen: HashSet<Uuid> = policies.iter().map(|p| p.id).collect();
        for pid in &principal.direct_policy_ids {
            if seen.contains(pid) {
                continue;
            }
            if let Some(policy) = self.get_policy_cached(*pid).await? {
                if policy.namespace_id == namespace_id {
                    seen.insert(policy.id);
                    policies.push(policy);
                }
            }
        }

        Ok(policies)
    }

    async fn is_cluster_system_admin(&self, principal: &Principal) -> Result<bool, CoreError> {
        let Some(default_ns) = self
            .storage
            .get_namespace_by_name(DEFAULT_NAMESPACE)
            .await?
        else {
            return Ok(false);
        };
        let default_policies = self
            .load_policies_for_principal(default_ns.id, principal)
            .await?;
        Ok(
            PolicyEngine::evaluate(principal, &default_ns, &default_policies, "*", Action::SystemAdmin)
                .is_ok(),
        )
    }

    async fn authorize_system(
        &self,
        ctx: &RequestContext,
        action: Action,
    ) -> Result<Vec<Policy>, CoreError> {
        let default_ns = self.resolve_namespace(DEFAULT_NAMESPACE).await?;
        let policies = self
            .load_policies_for_principal(default_ns.id, &ctx.principal)
            .await?;

        let allowed =
            PolicyEngine::evaluate(&ctx.principal, &default_ns, &policies, "*", action).is_ok()
                || (action != Action::SystemAdmin
                    && !has_explicit_deny(&policies, default_ns.id, "*", action)
                    && PolicyEngine::evaluate(
                        &ctx.principal,
                        &default_ns,
                        &policies,
                        "*",
                        Action::SystemAdmin,
                    )
                    .is_ok());

        if allowed {
            Ok(policies)
        } else {
            self.audit_denied(ctx, Some(default_ns.id), &format!("authz.{action:?}"), None, None)
                .await?;
            Err(CoreError::PermissionDenied)
        }
    }

    async fn authorize_namespace(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        key_spec_name: &str,
        action: Action,
    ) -> Result<Vec<Policy>, CoreError> {
        let policies = self
            .load_policies_for_principal(ns.id, &ctx.principal)
            .await?;
        if PolicyEngine::evaluate(&ctx.principal, ns, &policies, key_spec_name, action).is_ok() {
            return Ok(policies);
        }

        if !has_explicit_deny(&policies, ns.id, key_spec_name, action)
            && self.is_cluster_system_admin(&ctx.principal).await?
        {
            return Ok(policies);
        }

        self.audit_denied(
            ctx,
            Some(ns.id),
            &format!("authz.{action:?}"),
            (key_spec_name != "*").then_some(key_spec_name),
            None,
        )
        .await?;
        Err(CoreError::PermissionDenied)
    }

    /// First authorization phase for data-plane operations whose
    /// target key (or requested key) has an algorithm (POL-001).
    /// Decides only whether the caller is *plausibly* authorized —
    /// an Allow rule matching name and action while ignoring its
    /// algorithm restriction, or cluster system-admin status — so
    /// key existence is not revealed to callers with no plausible
    /// grant. Denies and algorithm restrictions are decided exactly
    /// by [`Self::authorize_key_algorithm`] once the key is loaded.
    async fn authorize_namespace_potential(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        key_spec_name: &str,
        action: Action,
    ) -> Result<Vec<Policy>, CoreError> {
        let policies = self
            .load_policies_for_principal(ns.id, &ctx.principal)
            .await?;
        let plausible = policies.iter().any(|policy| {
            policy.namespace_id == ns.id
                && policy.rules.iter().any(|rule| {
                    rule.effect == Effect::Allow
                        && PolicyEngine::matches_pattern(&rule.key_spec_pattern, key_spec_name)
                        && rule.actions.contains(&action)
                })
        });
        // An unrestricted Deny is algorithm-independent, so it can
        // fail the probe without revealing whether the key exists;
        // restricted denies are decided after the key loads.
        let unrestricted_deny = policies.iter().any(|policy| {
            policy.namespace_id == ns.id
                && policy.rules.iter().any(|rule| {
                    rule.effect == Effect::Deny
                        && rule.algorithms.is_empty()
                        && PolicyEngine::matches_pattern(&rule.key_spec_pattern, key_spec_name)
                        && rule.actions.contains(&action)
                })
        });
        if !unrestricted_deny
            && (plausible || self.is_cluster_system_admin(&ctx.principal).await?)
        {
            return Ok(policies);
        }
        self.audit_denied(
            ctx,
            Some(ns.id),
            &format!("authz.{action:?}"),
            (key_spec_name != "*").then_some(key_spec_name),
            None,
        )
        .await?;
        Err(CoreError::PermissionDenied)
    }

    /// Second authorization phase for operations whose target key
    /// (or requested key) has a known algorithm (POL-001): re-runs
    /// policy evaluation with the algorithm so algorithm-restricted
    /// rules apply. Mirrors the system-admin bypass of
    /// [`Self::authorize_namespace`], with explicit denies evaluated
    /// against the same algorithm. Callers first pass
    /// [`Self::authorize_namespace_potential`], so key existence is
    /// not probed before authorization.
    async fn authorize_key_algorithm(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        key_spec_name: &str,
        action: Action,
        algorithm: CipherAlgorithm,
    ) -> Result<(), CoreError> {
        let policies = self
            .load_policies_for_principal(ns.id, &ctx.principal)
            .await?;
        if PolicyEngine::evaluate_with_algorithm(
            &ctx.principal,
            ns,
            &policies,
            key_spec_name,
            action,
            Some(algorithm),
        )
        .is_ok()
        {
            return Ok(());
        }
        if !has_explicit_deny_with_algorithm(
            &policies,
            ns.id,
            key_spec_name,
            action,
            Some(algorithm),
        ) && self.is_cluster_system_admin(&ctx.principal).await?
        {
            return Ok(());
        }
        self.audit_denied(
            ctx,
            Some(ns.id),
            &format!("authz.{action:?}"),
            Some(key_spec_name),
            None,
        )
        .await?;
        Err(CoreError::PermissionDenied)
    }

    /// Boolean form of [`Self::authorize_key_algorithm`] for handlers
    /// that combine per-usage permissions before auditing a denial
    /// themselves (rewrap).
    async fn key_algorithm_allowed(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        key_spec_name: &str,
        action: Action,
        algorithm: CipherAlgorithm,
    ) -> Result<bool, CoreError> {
        let policies = self
            .load_policies_for_principal(ns.id, &ctx.principal)
            .await?;
        if PolicyEngine::evaluate_with_algorithm(
            &ctx.principal,
            ns,
            &policies,
            key_spec_name,
            action,
            Some(algorithm),
        )
        .is_ok()
        {
            return Ok(true);
        }
        if has_explicit_deny_with_algorithm(
            &policies,
            ns.id,
            key_spec_name,
            action,
            Some(algorithm),
        ) {
            return Ok(false);
        }
        self.is_cluster_system_admin(&ctx.principal).await
    }

    async fn rewrap_permissions(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        key_spec_name: &str,
    ) -> Result<(bool, bool), CoreError> {
        // Potential phase (POL-001): an Allow matching name and
        // action, ignoring algorithm restrictions, or system-admin
        // status. The exact algorithm decision is applied by the
        // caller once the key spec is loaded, so an explicit deny
        // scoped to another algorithm cannot block probing here,
        // and a deny scoped to this key's algorithm still wins
        // there.
        let policies = self
            .load_policies_for_principal(ns.id, &ctx.principal)
            .await?;
        let plausible = |action: Action| {
            policies.iter().any(|policy| {
                policy.namespace_id == ns.id
                    && policy.rules.iter().any(|rule| {
                        rule.effect == Effect::Allow
                            && PolicyEngine::matches_pattern(
                                &rule.key_spec_pattern,
                                key_spec_name,
                            )
                            && rule.actions.contains(&action)
                    })
            })
        };
        // Unrestricted denies fail the probe (see
        // authorize_namespace_potential); restricted denies are
        // decided after the key loads.
        let unrestricted_deny = |action: Action| {
            policies.iter().any(|policy| {
                policy.namespace_id == ns.id
                    && policy.rules.iter().any(|rule| {
                        rule.effect == Effect::Deny
                            && rule.algorithms.is_empty()
                            && PolicyEngine::matches_pattern(
                                &rule.key_spec_pattern,
                                key_spec_name,
                            )
                            && rule.actions.contains(&action)
                    })
            })
        };
        let is_admin = self.is_cluster_system_admin(&ctx.principal).await?;
        Ok((
            !unrestricted_deny(Action::Rewrap)
                && (plausible(Action::Rewrap) || is_admin),
            !unrestricted_deny(Action::RewrapDataKey)
                && (plausible(Action::RewrapDataKey) || is_admin),
        ))
    }

    async fn enforce_system_admin_escalation_guard(
        &self,
        ctx: &RequestContext,
        ns: &Namespace,
        rules: &[PolicyRule],
    ) -> Result<(), CoreError> {
        if rules
            .iter()
            .any(|r| r.actions.contains(&Action::SystemAdmin))
        {
            self.authorize_namespace(ctx, ns, "*", Action::SystemAdmin)
                .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit_crypto_error(
        &self,
        ctx: &RequestContext,
        namespace_id: Option<Uuid>,
        action: &str,
        key_spec: Option<&str>,
        key_version: Option<u32>,
        aad: Option<&[u8]>,
        err: &CoreError,
    ) -> Result<(), CoreError> {
        let Some(outcome) = is_auditable_crypto_error(err) else {
            return Ok(());
        };
        let mut draft = base_ctx_draft(ctx, namespace_id, action, outcome);
        draft.resource_key_spec = key_spec.map(str::to_string);
        draft.resource_key_version = key_version;
        draft.error_code = Some(error_code(err).to_string());
        draft.aad_sha256 = aad_digest(aad);
        self.audit_chain.record(draft).await?;
        Ok(())
    }

    async fn audit_ok(
        &self,
        ctx: &RequestContext,
        namespace_id: Option<Uuid>,
        action: &str,
        key_spec: Option<&str>,
        key_version: Option<u32>,
        aad_sha256: Option<String>,
    ) -> Result<(), CoreError> {
        let mut draft = base_ctx_draft(ctx, namespace_id, action, AuditOutcome::Success);
        draft.resource_key_spec = key_spec.map(str::to_string);
        draft.resource_key_version = key_version;
        draft.aad_sha256 = aad_sha256;
        self.audit_chain.record(draft).await?;
        Ok(())
    }

    async fn audit_denied(
        &self,
        ctx: &RequestContext,
        namespace_id: Option<Uuid>,
        action: &str,
        key_spec: Option<&str>,
        key_version: Option<u32>,
    ) -> Result<(), CoreError> {
        let mut draft = base_ctx_draft(ctx, namespace_id, action, AuditOutcome::Denied);
        draft.resource_key_spec = key_spec.map(str::to_string);
        draft.resource_key_version = key_version;
        draft.error_code = Some("PERMISSION_DENIED".to_string());
        self.audit_chain.record(draft).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit_batch(
        &self,
        ctx: &RequestContext,
        namespace_id: Uuid,
        action: &str,
        key_spec: &str,
        key_version: Option<u32>,
        successes: usize,
        failures: usize,
        error_counts: BTreeMap<&'static str, usize>,
    ) -> Result<(), CoreError> {
        let (outcome, err_code) = match (successes, failures) {
            (_, 0) => (AuditOutcome::Success, None),
            (0, _) => (AuditOutcome::Error, Some("ALL_FAILED")),
            (_, _) => (AuditOutcome::Success, Some("PARTIAL_FAILURE")),
        };
        let total = successes + failures;
        let error_counts_map: serde_json::Map<String, serde_json::Value> = error_counts
            .into_iter()
            .map(|(code, count)| (code.to_string(), serde_json::Value::from(count as u64)))
            .collect();
        let details = serde_json::json!({
            "total": total,
            "succeeded": successes,
            "failed": failures,
            "error_counts": error_counts_map,
        });
        let mut draft = base_ctx_draft(ctx, Some(namespace_id), action, outcome);
        draft.resource_key_spec = Some(key_spec.to_string());
        draft.resource_key_version = key_version;
        draft.error_code = err_code.map(str::to_string);
        self.audit_chain
            .record_with_details(draft, Some(details))
            .await?;
        Ok(())
    }
}
