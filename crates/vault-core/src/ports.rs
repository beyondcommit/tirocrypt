use std::pin::Pin;

use async_trait::async_trait;
use time::OffsetDateTime;
use futures_core::Stream;
use uuid::Uuid;

use crate::error::CoreError;
use crate::secret::SecretBytes;
use crate::types::{
    AuditEvent, AuditPage, AuditQuery, AuthRequest, CipherAlgorithm, CipherInput, CipherOutput,
    CiphertextMetadata, InvalidationEvent, KeySpec, KeyVersion, Namespace, Policy, PolicyBinding,
    Principal, PurgeCandidate, RotationCandidate, SealInitConfig, SealInitOutput, SealMetadata,
    SealMigrationTarget, SealState, ServiceTokenMetadata, ServiceTokenRecord, UnsealProgress,
    WrappedKeyBlob,
};

/// Object-safe boxed stream alias backed by `futures_core::Stream`.
pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

/// Pluggable external wrapper (HTTP/KMS or isolated PKCS#11 helper) protecting the root key.
#[async_trait]
pub trait RootKeyWrapper: Send + Sync {
    /// Static driver identifier (e.g. `"http_kms"` or `"pkcs11_uds"`).
    fn seal_type(&self) -> &'static str;

    /// Active key identifier configured for new wraps.
    fn key_id(&self) -> &str;

    /// Wraps a 32-byte root key bound to `aad`.
    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError>;

    /// Unwraps a previously wrapped blob, verifying `aad`.
    async fn unwrap(
        &self,
        blob: &WrappedKeyBlob,
        aad: &[u8],
    ) -> Result<SecretBytes, CoreError>;
}

/// Pluggable root-of-trust seal boundary (Shamir, HSM/PKCS#11, TPM).
#[async_trait]
pub trait Seal: Send + Sync {
    /// Returns the static identifier of this seal driver (e.g. `"shamir"`).
    fn seal_type(&self) -> &'static str;

    /// Returns the current lifecycle state of the seal.
    async fn state(&self) -> SealState;

    /// Performs one-time initialization, returning shares, metadata, and transient bootstrap RK.
    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError>;

    /// Submits one unseal share and returns updated progress toward threshold.
    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError>;

    /// Transitions the seal to `Sealed` and zeroizes all held key material.
    async fn seal(&self) -> Result<(), CoreError>;

    /// Returns the active root key if unsealed, or `Sealed`/`Uninitialized` otherwise.
    async fn root_key(&self) -> Result<SecretBytes, CoreError>;

    /// Clears and zeroizes any partially collected unseal shares.
    async fn reset_progress(&self) -> Result<(), CoreError>;

    /// Returns the number of valid distinct pending unseal shares currently held.
    fn progress(&self) -> u8 {
        0
    }

    /// Returns a clone of the current seal metadata, if initialized.
    fn metadata(&self) -> Option<SealMetadata> {
        None
    }

    /// Validates `current_shares`, generates a new seal key generation, re-wraps `RK`,
    /// and returns new shares and metadata without mutating in-memory state.
    async fn prepare_rekey(
        &self,
        _current_shares: &[SecretBytes],
        _new_config: SealInitConfig,
    ) -> Result<SealInitOutput, CoreError> {
        Err(CoreError::InvalidInput(
            "seal rekey is not supported by this seal driver".into(),
        ))
    }

    /// Atomically commits newly persisted rekey metadata into the in-memory seal.
    async fn commit_rekey_metadata(&self, _metadata: SealMetadata) -> Result<(), CoreError> {
        Err(CoreError::InvalidInput(
            "seal rekey is not supported by this seal driver".into(),
        ))
    }

    /// Returns `true` when automatic unsealing is enabled for this seal.
    fn auto_unseal_enabled(&self) -> bool {
        false
    }

    /// Unseals the node using the configured external [`RootKeyWrapper`].
    async fn auto_unseal(&self) -> Result<(), CoreError> {
        Err(CoreError::InvalidInput(
            "auto-unseal is not configured".into(),
        ))
    }

    /// Refreshes cached seal metadata while `Sealed` so peer nodes observe updates.
    async fn reload_metadata(&self, _metadata: SealMetadata) -> Result<(), CoreError> {
        Ok(())
    }

    /// Synchronizes persisted seal metadata into this node regardless of seal phase.
    ///
    /// Returns the previous [`SealState`] before the update.
    async fn sync_metadata(&self, _metadata: SealMetadata) -> Result<SealState, CoreError> {
        Ok(self.state().await)
    }

    /// Prepares a seal migration (`shamir` <-> auto-seal) without mutating in-memory state.
    async fn prepare_seal_migration(
        &self,
        _current_shares: &[SecretBytes],
        _target: SealMigrationTarget,
    ) -> Result<SealMetadata, CoreError> {
        Err(CoreError::InvalidInput(
            "seal migration is not supported by this seal driver".into(),
        ))
    }

    /// Atomically commits newly persisted seal migration metadata into the in-memory seal.
    async fn commit_seal_migration(&self, _metadata: SealMetadata) -> Result<(), CoreError> {
        Err(CoreError::InvalidInput(
            "seal migration is not supported by this seal driver".into(),
        ))
    }
}

/// Pure cryptographic cipher engine port (AEAD or future FPE).
pub trait CipherEngine: Send + Sync {
    /// Returns the algorithm implemented by this engine.
    fn algorithm(&self) -> CipherAlgorithm;

    /// Extracts version and usage metadata from self-describing ciphertexts (`None` for headerless FPE).
    fn inspect_ciphertext(
        &self,
        ciphertext: &[u8],
    ) -> Result<Option<CiphertextMetadata>, CoreError>;

    /// Encrypts plaintext under the supplied key version and context.
    fn encrypt(&self, input: &CipherInput<'_>) -> Result<CipherOutput, CoreError>;

    /// Decrypts ciphertext and returns plaintext wrapped in [`SecretBytes`].
    fn decrypt(&self, input: &CipherInput<'_>) -> Result<SecretBytes, CoreError>;
}

/// Persistent metadata, wrapped-key, policy, and token storage port.
#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError>;

    /// Persists seal metadata once; fails with [`CoreError::AlreadyInitialized`] if already set.
    async fn save_seal_metadata(&self, metadata: &SealMetadata) -> Result<(), CoreError>;

    /// Atomically updates seal metadata when the stored generation matches `expected_generation`.
    /// Returns [`CoreError::Uninitialized`] if no row exists or [`CoreError::Conflict`] on mismatch.
    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError>;

    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError>;
    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError>;
    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError>;
    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError>;

    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError>;
    async fn get_key_spec_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<KeySpec>, CoreError>;
    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError>;
    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError>;
    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError>;

    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError>;
    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError>;

    async fn list_due_rotations(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationCandidate>, CoreError>;

    /// Atomically rotates `key_spec_id` if its version matches `expected_current_version`
    /// and (when `require_due_at` is `Some(t)`) `next_rotation_at <= t`.
    async fn try_rotate_key_spec(
        &self,
        key_spec_id: Uuid,
        expected_current_version: u32,
        require_due_at: Option<OffsetDateTime>,
        new_version: KeyVersion,
        next_rotation_at: Option<OffsetDateTime>,
    ) -> Result<Option<KeySpec>, CoreError>;

    async fn list_due_purges(&self, now: OffsetDateTime) -> Result<Vec<PurgeCandidate>, CoreError>;

    /// Permanently erases wrapped key bytes and marks versions destroyed for `PendingDeletion`
    /// specs whose `delete_after <= now`.
    async fn purge_key_spec(
        &self,
        key_spec_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, CoreError>;

    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError>;

    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError>;
    /// Updates a policy's `rules` and `updated_at` in place, preserving its bindings.
    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError>;
    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError>;
    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError>;
    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError>;
    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError>;

    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError>;
    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError>;
    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError>;
    async fn list_policies_for_principal(
        &self,
        namespace_id: Uuid,
        subject_ids: &[String],
    ) -> Result<Vec<Policy>, CoreError>;

    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError>;
    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError>;
    async fn get_token_by_id(
        &self,
        namespace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ServiceTokenRecord>, CoreError>;
    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError>;
    async fn list_tokens(&self, namespace_id: Uuid) -> Result<Vec<ServiceTokenMetadata>, CoreError>;

    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError>;

    /// Emits a cross-node notification that initial seal metadata and bootstrap rows are ready.
    async fn notify_seal_metadata_changed(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Caller credential authentication port.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError>;
}

/// Tamper-evident audit sink port.
#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError>;
    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError>;
    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError>;

    /// Reopens any underlying file handle or transport connection (e.g. on SIGHUP log rotation).
    async fn reopen(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Time source abstraction enabling deterministic tests for rotation, TTLs, and purge sweeps.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// Production wall-clock implementation using [`OffsetDateTime::now_utc`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}
