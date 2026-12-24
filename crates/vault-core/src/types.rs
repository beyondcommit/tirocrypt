use std::ops::{BitAnd, BitOr};

use time::OffsetDateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CoreError;
use crate::secret::SecretBytes;

pub const DEFAULT_NAMESPACE: &str = "default";
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 65_536;
pub const DEFAULT_SERVER_MAX_PAYLOAD_BYTES: usize = 1_048_576;
pub const DEFAULT_MAX_BATCH_SIZE: usize = 256;
pub const DEFAULT_TOKEN_MAX_TTL_SECS: u64 = 86_400;
pub const DEFAULT_DELETION_GRACE_SECS: u64 = 604_800;
pub const MIN_DELETION_GRACE_SECS: u64 = 86_400;
pub const MAX_DELETION_GRACE_SECS: u64 = 7_776_000;
pub const DEFAULT_MIN_ROTATION_INTERVAL_SECS: u64 = 3_600;
pub const DEFAULT_CACHE_TTL_SECS: u64 = 30;
pub const DEFAULT_PAGE_LIMIT: u64 = 100;
pub const MAX_PAGE_LIMIT: u64 = 500;

/// Tenant isolation boundary with dedicated namespace KEK derivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Namespace {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "crate::timestamp::option")]
    pub deleted_at: Option<OffsetDateTime>,
}

/// Validates a namespace slug against `[a-z0-9][a-z0-9-]{0,62}`.
pub fn validate_namespace_name(name: &str) -> Result<(), CoreError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(CoreError::InvalidInput(
            "namespace name must be 1..=63 characters matching [a-z0-9][a-z0-9-]{0,62}".into(),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(CoreError::InvalidInput(
            "namespace name must start with [a-z0-9]".into(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(CoreError::InvalidInput(
            "namespace name may only contain [a-z0-9-]".into(),
        ));
    }
    Ok(())
}

/// Validates a key spec slug against `[a-z0-9][a-z0-9-_]{0,127}`.
pub fn validate_key_spec_name(name: &str) -> Result<(), CoreError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(CoreError::InvalidInput(
            "key spec name must be 1..=128 characters matching [a-z0-9][a-z0-9-_]{0,127}".into(),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(CoreError::InvalidInput(
            "key spec name must start with [a-z0-9]".into(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(CoreError::InvalidInput(
            "key spec name may only contain [a-z0-9-_]".into(),
        ));
    }
    Ok(())
}

/// Immutable encryption algorithm bound to a [`KeySpec`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CipherAlgorithm {
    #[default]
    HkdfAes256Gcm = 1,
    Aes256GcmSiv = 2,
    XChaCha20Poly1305 = 3,
    FpeFf1 = 4,
}

impl CipherAlgorithm {
    /// Returns the wire/domain byte identifier for this algorithm.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire/domain byte identifier into a [`CipherAlgorithm`].
    pub fn from_u8(value: u8) -> Result<Self, CoreError> {
        match value {
            1 => Ok(Self::HkdfAes256Gcm),
            2 => Ok(Self::Aes256GcmSiv),
            3 => Ok(Self::XChaCha20Poly1305),
            4 => Ok(Self::FpeFf1),
            other => Err(CoreError::InvalidInput(format!(
                "unknown cipher algorithm id: {other}"
            ))),
        }
    }
}

/// Cryptographic usage domain separating direct encryption from envelope data keys.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherUsage {
    Direct = 1,
    DataKey = 2,
}

impl CipherUsage {
    /// Returns the wire/domain byte identifier for this usage domain.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire/domain byte identifier into a [`CipherUsage`].
    pub fn from_u8(value: u8) -> Result<Self, CoreError> {
        match value {
            1 => Ok(Self::Direct),
            2 => Ok(Self::DataKey),
            other => Err(CoreError::InvalidInput(format!(
                "unknown cipher usage id: {other}"
            ))),
        }
    }
}

/// Algorithm-specific parameters.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AlgorithmParams {
    #[default]
    None,
    Ff1 { format: String },
}

/// Bitflag set restricting which cryptographic operations a [`KeySpec`] permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyUsageFlags(pub u8);

impl KeyUsageFlags {
    pub const ENCRYPT: Self = Self(1 << 0);
    pub const DECRYPT: Self = Self(1 << 1);
    pub const REWRAP: Self = Self(1 << 2);
    pub const DIRECT: Self = Self(Self::ENCRYPT.0 | Self::DECRYPT.0 | Self::REWRAP.0);
    pub const ENVELOPE: Self = Self(1 << 3);
    pub const ALL: Self =
        Self(Self::ENCRYPT.0 | Self::DECRYPT.0 | Self::REWRAP.0 | Self::ENVELOPE.0);

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn from_bits(bits: u8) -> Option<Self> {
        if (bits & !Self::ALL.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl Default for KeyUsageFlags {
    fn default() -> Self {
        Self::ALL
    }
}

impl BitOr for KeyUsageFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for KeyUsageFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Lifecycle state of a [`KeySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    Active,
    DecryptOnly,
    Disabled,
    PendingDeletion {
        #[serde(with = "crate::timestamp")]
        delete_after: OffsetDateTime,
    },
}

/// Lifecycle state of an individual [`KeyVersion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionState {
    Active,
    DecryptOnly,
    Destroyed,
}

/// Automatic rotation configuration for a [`KeySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RotationPolicy {
    pub auto_rotate: bool,
    pub interval_secs: Option<u64>,
    #[serde(default, with = "crate::timestamp::option")]
    pub next_rotation_at: Option<OffsetDateTime>,
}

/// Logical named key specification within a namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySpec {
    pub id: Uuid,
    pub namespace_id: Uuid,
    pub name: String,
    pub algorithm: CipherAlgorithm,
    pub algorithm_params: AlgorithmParams,
    pub allowed_ops: KeyUsageFlags,
    pub current_version: u32,
    pub min_decryption_version: u32,
    pub require_aad: bool,
    pub max_payload_bytes: u32,
    pub rotation_policy: RotationPolicy,
    pub state: KeyState,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::timestamp")]
    pub updated_at: OffsetDateTime,
}

/// Wrapped DEK material for a single version of a [`KeySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVersion {
    pub key_spec_id: Uuid,
    pub version: u32,
    pub wrapped_dek: Vec<u8>,
    pub wrap_nonce: Vec<u8>,
    pub state: VersionState,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
}

/// Public metadata view of a single [`KeyVersion`] (excludes wrapped DEK material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVersionMetadata {
    pub version: u32,
    pub state: VersionState,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
}

/// Offset/limit pagination parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Pagination {
    pub offset: u64,
    pub limit: u64,
}

impl Pagination {
    /// Normalizes `limit`: `0` becomes [`DEFAULT_PAGE_LIMIT`] and values above
    /// [`MAX_PAGE_LIMIT`] are clamped to [`MAX_PAGE_LIMIT`].
    pub fn normalized(&self) -> Self {
        let limit = if self.limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            self.limit.min(MAX_PAGE_LIMIT)
        };
        Self {
            offset: self.offset,
            limit,
        }
    }
}

/// Generic paginated list result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub next_offset: Option<u64>,
}

/// Metadata extracted from a self-describing ciphertext header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiphertextMetadata {
    pub version: u32,
    pub usage: CipherUsage,
}

/// Typed input passed to [`crate::ports::CipherEngine`].
#[derive(Clone)]
pub struct CipherInput<'a> {
    pub namespace_id: Uuid,
    pub key_spec_id: Uuid,
    pub version: u32,
    pub dek: &'a SecretBytes,
    pub payload: &'a [u8],
    pub aad_or_tweak: Option<&'a [u8]>,
    pub usage: CipherUsage,
    pub explicit_version: Option<u32>,
    pub params: &'a AlgorithmParams,
}

impl std::fmt::Debug for CipherInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherInput")
            .field("namespace_id", &self.namespace_id)
            .field("key_spec_id", &self.key_spec_id)
            .field("version", &self.version)
            .field("dek", &self.dek)
            .field("payload", &"[REDACTED]")
            .field(
                "aad_or_tweak",
                &self.aad_or_tweak.as_ref().map(|_| "[REDACTED]"),
            )
            .field("usage", &self.usage)
            .field("explicit_version", &self.explicit_version)
            .field("params", &self.params)
            .finish()
    }
}

/// Typed encryption output returned by [`crate::ports::CipherEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherOutput {
    pub bytes: Vec<u8>,
    pub key_version: u32,
}

/// Seal lifecycle state of a vault node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealState {
    Uninitialized,
    Sealed,
    Unsealed,
}

fn default_generation() -> u32 {
    1
}

/// Opaque root-key envelope produced by a [`crate::ports::RootKeyWrapper`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeyBlob {
    pub seal_type: String,
    pub key_id: String,
    pub mechanism: String,
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for WrappedKeyBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrappedKeyBlob")
            .field("seal_type", &self.seal_type)
            .field("key_id", &self.key_id)
            .field("mechanism", &self.mechanism)
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Target seal mode for [`crate::ports::Seal::prepare_seal_migration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealMigrationTarget {
    Shamir,
    Auto,
}

/// Persisted seal parameters and encrypted canary verification tag.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealMetadata {
    pub seal_type: String,
    pub threshold: u8,
    pub shares: u8,
    pub canary_ciphertext: Vec<u8>,
    pub canary_nonce: Vec<u8>,
    #[serde(default = "default_generation")]
    pub generation: u32,
    #[serde(default)]
    pub wrapped_rk: Option<Vec<u8>>,
    #[serde(default)]
    pub wrapped_rk_nonce: Option<Vec<u8>>,
    #[serde(default)]
    pub auto_seal_ciphertext: Option<Vec<u8>>,
    #[serde(default)]
    pub auto_seal_key_id: Option<String>,
    #[serde(default)]
    pub auto_seal_mechanism: Option<String>,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for SealMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealMetadata")
            .field("seal_type", &self.seal_type)
            .field("threshold", &self.threshold)
            .field("shares", &self.shares)
            .field("canary_ciphertext", &"[REDACTED]")
            .field("canary_nonce", &"[REDACTED]")
            .field("generation", &self.generation)
            .field("wrapped_rk", &self.wrapped_rk.as_ref().map(|_| "[REDACTED]"))
            .field(
                "wrapped_rk_nonce",
                &self.wrapped_rk_nonce.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "auto_seal_ciphertext",
                &self.auto_seal_ciphertext.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auto_seal_key_id", &self.auto_seal_key_id)
            .field("auto_seal_mechanism", &self.auto_seal_mechanism)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Progress status for an in-flight seal rekey operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyStatus {
    pub active: bool,
    pub progress: u8,
    pub required_threshold: u8,
    pub new_shares: u8,
    pub new_threshold: u8,
    pub generation: u32,
}

/// Parameters for one-time cluster seal initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealInitConfig {
    pub threshold: u8,
    pub shares: u8,
}

/// Output of one-time seal initialization.
///
/// Contains raw Shamir shares and a transient bootstrap root key so the service
/// can hash the initial bootstrap token while the seal itself starts `Sealed`.
#[derive(Debug, Clone)]
pub struct SealInitOutput {
    pub shares: Vec<SecretBytes>,
    pub metadata: SealMetadata,
    pub bootstrap_root_key: SecretBytes,
}

/// Current progress toward unsealing the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsealProgress {
    pub sealed: bool,
    pub threshold: u8,
    pub progress: u8,
}

/// Authentication mechanism used to establish a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthMethod {
    ScopedToken,
    OidcJwt,
    Mtls,
}

/// Authenticated caller identity and namespace/role bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub auth_method: AuthMethod,
    pub namespace_scope: Option<Uuid>,
    pub allowed_namespaces: Vec<String>,
    pub roles: Vec<String>,
    pub direct_policy_ids: Vec<Uuid>,
}

/// Transport-extracted credentials presented to [`crate::ports::Authenticator`].
#[derive(Debug, Clone, Default)]
pub struct AuthRequest {
    pub bearer_token: Option<SecretBytes>,
    pub mtls_san_uris: Vec<String>,
    pub mtls_dns_names: Vec<String>,
    pub mtls_cn: Option<String>,
}

/// RBAC rule effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

/// Fine-grained authorization action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Encrypt,
    Decrypt,
    Rewrap,
    GenerateDataKey,
    DecryptDataKey,
    RewrapDataKey,
    KeyRead,
    KeyCreate,
    KeyUpdate,
    KeyRotate,
    KeyDelete,
    PolicyAdmin,
    TokenAdmin,
    AuditRead,
    NamespaceAdmin,
    SystemAdmin,
}

impl Action {
    /// Whether this action targets a key (or a key-creation request)
    /// whose algorithm is known when the action is authorized, so a
    /// [`PolicyRule`] algorithm restriction can apply to it.
    pub const fn is_algorithm_bearing(self) -> bool {
        matches!(
            self,
            Action::Encrypt
                | Action::Decrypt
                | Action::Rewrap
                | Action::RewrapDataKey
                | Action::GenerateDataKey
                | Action::DecryptDataKey
                | Action::KeyCreate
        )
    }
}

/// Single rule inside a [`Policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub effect: Effect,
    pub key_spec_pattern: String,
    pub actions: Vec<Action>,
    /// Algorithms this rule applies to (POL-001). Empty means the
    /// rule applies regardless of the target key's algorithm. A
    /// non-empty list restricts the rule to keys (or key-creation
    /// requests) using one of the listed algorithms, enforced where
    /// the algorithm is known — the data-plane operations and key
    /// creation. Combining a restriction with any other action is
    /// rejected at policy write time, so a stored restriction can
    /// never be inert. Defaults to empty for policies written
    /// before this field existed.
    #[serde(default)]
    pub algorithms: Vec<CipherAlgorithm>,
}

/// Namespace-scoped RBAC policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: Uuid,
    pub namespace_id: Uuid,
    pub name: String,
    pub rules: Vec<PolicyRule>,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::timestamp")]
    pub updated_at: OffsetDateTime,
}

/// Subject kind referenced by a [`PolicyBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubjectType {
    Principal,
    Role,
}

/// Association between a [`Policy`] and a principal or role within a namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBinding {
    pub id: Uuid,
    pub namespace_id: Uuid,
    pub policy_id: Uuid,
    pub subject_type: SubjectType,
    pub subject_id: String,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
}

/// Persisted service token record storing only the HMAC-SHA-256 hash.
///
/// Intentionally does not derive `Serialize`/`Deserialize` so `token_hash` is
/// never exposed through metadata views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTokenRecord {
    pub id: Uuid,
    pub namespace_id: Uuid,
    pub name: String,
    pub token_hash: [u8; 32],
    pub policy_ids: Vec<Uuid>,
    pub created_by: String,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

/// Public metadata view of a service token (excludes `token_hash` and raw token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTokenMetadata {
    pub id: Uuid,
    pub namespace_id: Uuid,
    pub name: String,
    pub policy_ids: Vec<Uuid>,
    pub created_by: String,
    #[serde(with = "crate::timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::timestamp")]
    pub expires_at: OffsetDateTime,
    #[serde(default, with = "crate::timestamp::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

impl From<&ServiceTokenRecord> for ServiceTokenMetadata {
    fn from(record: &ServiceTokenRecord) -> Self {
        Self {
            id: record.id,
            namespace_id: record.namespace_id,
            name: record.name.clone(),
            policy_ids: record.policy_ids.clone(),
            created_by: record.created_by.clone(),
            created_at: record.created_at,
            expires_at: record.expires_at,
            revoked_at: record.revoked_at,
        }
    }
}

/// Signing status of an [`AuditEvent`] in the per-node hash chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainStatus {
    Signed,
    UnsealedPending,
}

/// Result status of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditOutcome {
    Success,
    Denied,
    Error,
}

/// Tamper-evident audit record emitted for every operation and auth/authz denial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub node_id: String,
    pub boot_id: String,
    pub seq: u64,
    #[serde(with = "crate::timestamp")]
    pub timestamp: OffsetDateTime,
    pub request_id: String,
    pub namespace_id: Option<Uuid>,
    pub principal_id: Option<String>,
    pub auth_method: Option<AuthMethod>,
    pub action: String,
    pub resource_key_spec: Option<String>,
    pub resource_key_version: Option<u32>,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
    pub aad_sha256: Option<String>,
    pub client_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    pub chain_status: ChainStatus,
    pub prev_hash: String,
    pub event_hash: String,
    pub signature: Option<String>,
}

/// Filter and pagination criteria for querying audit logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuditQuery {
    pub namespace_id: Option<Uuid>,
    pub action: Option<String>,
    pub key_spec: Option<String>,
    #[serde(default, with = "crate::timestamp::option")]
    pub from: Option<OffsetDateTime>,
    #[serde(default, with = "crate::timestamp::option")]
    pub to: Option<OffsetDateTime>,
    pub offset: u64,
    pub limit: u64,
}

/// Paginated audit query result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub total: u64,
    pub offset: u64,
    pub limit: u64,
}

/// Cross-node cache invalidation notification emitted by storage backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvalidationEvent {
    KeySpecChanged {
        namespace_id: Uuid,
        key_spec_id: Uuid,
    },
    PolicyChanged {
        namespace_id: Uuid,
    },
    NamespaceChanged {
        namespace_id: Uuid,
    },
    FullFlush,
    SealMetadataChanged,
}

/// Key spec eligible for scheduled automatic rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationCandidate {
    pub key_spec_id: Uuid,
    pub namespace_id: Uuid,
    pub expected_version: u32,
    #[serde(with = "crate::timestamp")]
    pub next_rotation_at: OffsetDateTime,
}

/// State update for an existing [`KeyVersion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVersionUpdate {
    pub key_spec_id: Uuid,
    pub version: u32,
    pub state: VersionState,
}

/// Key spec in `PendingDeletion` whose grace period has elapsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeCandidate {
    pub key_spec_id: Uuid,
    pub namespace_id: Uuid,
    pub name: String,
    #[serde(with = "crate::timestamp")]
    pub delete_after: OffsetDateTime,
}
