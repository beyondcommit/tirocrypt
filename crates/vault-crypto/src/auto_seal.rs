//! Dual-wrapped auto-unseal [`Seal`] implementation composing [`ShamirSeal`].
//!
//! The root key (`RK`) is wrapped independently by:
//! 1. `SK_gen` (split into `T`-of-`N` Shamir recovery shares) so recovery always works offline.
//! 2. An external [`RootKeyWrapper`] bound to `auto_seal_aad(seal_type, generation)`.

use std::sync::Arc;

use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use time::OffsetDateTime;
use vault_core::{
    CoreError, RootKeyWrapper, Seal, SealInitConfig, SealInitOutput, SealMetadata,
    SealMigrationTarget, SealState, SecretBytes, UnsealProgress, WrappedKeyBlob,
};
use zeroize::Zeroizing;

use crate::seal::{
    encrypt_canary, recover_root_and_seal_key, recover_root_key, validate_init_config,
    validate_share, ShamirSeal, ROOT_KEY_LEN, SEAL_TYPE,
};
use crate::{shamir, wrap};

async fn wrap_and_verify(
    wrapper: &dyn RootKeyWrapper,
    root_key: &SecretBytes,
    generation: u32,
) -> Result<WrappedKeyBlob, CoreError> {
    let seal_type = wrapper.seal_type();
    if seal_type.is_empty() || seal_type == SEAL_TYPE {
        return Err(CoreError::InvalidInput(
            "auto-seal wrapper seal_type must be non-empty and not 'shamir'".into(),
        ));
    }
    let aad = wrap::auto_seal_aad(seal_type, generation);
    let blob = wrapper.wrap(root_key, &aad).await?;
    if blob.seal_type != seal_type {
        return Err(CoreError::CryptoError(
            "seal wrapper returned unexpected seal_type".into(),
        ));
    }
    if blob.ciphertext.is_empty() || blob.key_id.is_empty() || blob.mechanism.is_empty() {
        return Err(CoreError::CryptoError(
            "seal wrapper returned empty ciphertext, key_id, or mechanism".into(),
        ));
    }
    let unwrapped = wrapper.unwrap(&blob, &aad).await?;
    if unwrapped != *root_key {
        return Err(CoreError::CryptoError(
            "auto-seal wrap/unwrap round-trip verification failed".into(),
        ));
    }
    Ok(blob)
}

/// Composable auto-unseal driver backed by [`ShamirSeal`] and an optional [`RootKeyWrapper`].
///
/// Using `Option<Arc<dyn RootKeyWrapper>>` lets the daemon uniformly handle `shamir`,
/// `http_kms`, `pkcs11_uds`, and `shamir` <-> auto-seal migrations through one seal instance.
pub struct AutoSeal {
    inner: ShamirSeal,
    wrapper: Option<Arc<dyn RootKeyWrapper>>,
}

impl AutoSeal {
    /// Creates an uninitialized auto-unseal instance.
    pub fn new_uninitialized(wrapper: Option<Arc<dyn RootKeyWrapper>>) -> Self {
        Self {
            inner: ShamirSeal::new_uninitialized(),
            wrapper,
        }
    }

    /// Creates a `Sealed` auto-unseal instance loaded with previously persisted [`SealMetadata`].
    pub fn new_sealed(metadata: SealMetadata, wrapper: Option<Arc<dyn RootKeyWrapper>>) -> Self {
        Self {
            inner: ShamirSeal::new_sealed(metadata),
            wrapper,
        }
    }

    /// Returns the configured wrapper's static `seal_type`, or `"shamir"` when absent.
    pub fn configured_seal_type(&self) -> &'static str {
        self.wrapper.as_deref().map_or(SEAL_TYPE, RootKeyWrapper::seal_type)
    }

    fn require_matching_wrapper_for_rekey(
        &self,
        metadata: &SealMetadata,
    ) -> Result<Option<&Arc<dyn RootKeyWrapper>>, CoreError> {
        let configured = self.configured_seal_type();
        if metadata.seal_type != configured {
            return Err(CoreError::Conflict(format!(
                "persisted seal_type '{}' does not match configured seal type '{configured}'; run seal migrate first",
                metadata.seal_type
            )));
        }
        Ok(self.wrapper.as_ref())
    }
}

#[async_trait]
impl Seal for AutoSeal {
    fn seal_type(&self) -> &'static str {
        self.configured_seal_type()
    }

    fn auto_unseal_enabled(&self) -> bool {
        match self.inner.metadata() {
            Some(meta) => meta.seal_type != SEAL_TYPE && meta.auto_seal_ciphertext.is_some(),
            None => self.wrapper.is_some(),
        }
    }

    async fn state(&self) -> SealState {
        self.inner.state().await
    }

    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError> {
        if !self.inner.is_uninitialized() {
            return Err(CoreError::AlreadyInitialized);
        }
        validate_init_config(config)?;

        let mut raw_rk = Zeroizing::new([0u8; ROOT_KEY_LEN]);
        OsRng.fill_bytes(raw_rk.as_mut());
        let root_key = SecretBytes::from_slice(raw_rk.as_slice());

        let mut raw_sk = Zeroizing::new([0u8; ROOT_KEY_LEN]);
        OsRng.fill_bytes(raw_sk.as_mut());
        let seal_key = SecretBytes::from_slice(raw_sk.as_slice());

        let (wrapped_rk, wrapped_rk_nonce) = wrap::wrap_root_key(&seal_key, 1, &root_key)?;
        let shares = shamir::split_secret(&seal_key, config.threshold, config.shares)?;
        drop(seal_key);

        let (canary_ciphertext, canary_nonce) = encrypt_canary(&root_key)?;

        // Verify wrap + unwrap round-trip before mutating in-memory state so write-only
        // KMS/HSM credentials fail cleanly while leaving the seal Uninitialized.
        let metadata = if let Some(wrapper) = &self.wrapper {
            let blob = wrap_and_verify(wrapper.as_ref(), &root_key, 1).await?;
            SealMetadata {
                seal_type: blob.seal_type,
                threshold: config.threshold,
                shares: config.shares,
                canary_ciphertext,
                canary_nonce,
                generation: 1,
                wrapped_rk: Some(wrapped_rk),
                wrapped_rk_nonce: Some(wrapped_rk_nonce),
                auto_seal_ciphertext: Some(blob.ciphertext),
                auto_seal_key_id: Some(blob.key_id),
                auto_seal_mechanism: Some(blob.mechanism),
                created_at: OffsetDateTime::now_utc(),
            }
        } else {
            SealMetadata {
                seal_type: SEAL_TYPE.to_string(),
                threshold: config.threshold,
                shares: config.shares,
                canary_ciphertext,
                canary_nonce,
                generation: 1,
                wrapped_rk: Some(wrapped_rk),
                wrapped_rk_nonce: Some(wrapped_rk_nonce),
                auto_seal_ciphertext: None,
                auto_seal_key_id: None,
                auto_seal_mechanism: None,
                created_at: OffsetDateTime::now_utc(),
            }
        };

        self.inner.load_metadata(metadata.clone())?;

        Ok(SealInitOutput {
            shares,
            metadata,
            bootstrap_root_key: root_key,
        })
    }

    async fn auto_unseal(&self) -> Result<(), CoreError> {
        let Some((metadata, expected_epoch)) = self.inner.sealed_snapshot()? else {
            return Ok(());
        };

        if metadata.seal_type == SEAL_TYPE {
            return Err(CoreError::InvalidInput(
                "auto-unseal is not configured for shamir seal".into(),
            ));
        }

        let (ciphertext, key_id, mechanism) = match (
            metadata.auto_seal_ciphertext.clone(),
            metadata.auto_seal_key_id.clone(),
            metadata.auto_seal_mechanism.clone(),
        ) {
            (Some(ct), Some(kid), Some(mech)) => (ct, kid, mech),
            _ => {
                return Err(CoreError::CryptoError(
                    "incomplete auto-seal metadata".into(),
                ));
            }
        };

        let wrapper = self.wrapper.as_ref().ok_or_else(|| {
            CoreError::InvalidInput("auto-unseal wrapper is not configured".into())
        })?;
        if metadata.seal_type != wrapper.seal_type() {
            return Err(CoreError::Conflict(format!(
                "persisted seal_type '{}' does not match configured seal wrapper '{}'",
                metadata.seal_type,
                wrapper.seal_type()
            )));
        }

        let blob = WrappedKeyBlob {
            seal_type: metadata.seal_type.clone(),
            key_id,
            mechanism,
            ciphertext,
        };
        let aad = wrap::auto_seal_aad(&metadata.seal_type, metadata.generation);
        let root_key = wrapper.unwrap(&blob, &aad).await?;
        if root_key.len() != ROOT_KEY_LEN {
            return Err(CoreError::CryptoError(
                "unwrapped root key has invalid length".into(),
            ));
        }

        ShamirSeal::verify_canary(&root_key, &metadata)?;
        self.inner
            .unseal_with_metadata_match(&metadata, expected_epoch, root_key)
    }

    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError> {
        self.inner.submit_unseal_share(share).await
    }

    async fn seal(&self) -> Result<(), CoreError> {
        self.inner.seal().await
    }

    async fn root_key(&self) -> Result<SecretBytes, CoreError> {
        self.inner.root_key().await
    }

    async fn reset_progress(&self) -> Result<(), CoreError> {
        self.inner.reset_progress().await
    }

    fn progress(&self) -> u8 {
        self.inner.progress()
    }

    fn metadata(&self) -> Option<SealMetadata> {
        self.inner.metadata()
    }

    async fn reload_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.inner.reload_metadata_if_sealed(metadata)
    }

    async fn sync_metadata(&self, metadata: SealMetadata) -> Result<SealState, CoreError> {
        self.inner.sync_metadata_any_phase(metadata)
    }

    async fn prepare_rekey(
        &self,
        current_shares: &[SecretBytes],
        new_config: SealInitConfig,
    ) -> Result<SealInitOutput, CoreError> {
        validate_init_config(new_config)?;

        let metadata = self.inner.metadata().ok_or(CoreError::Uninitialized)?;
        let wrapper = self.require_matching_wrapper_for_rekey(&metadata)?;

        for share in current_shares {
            validate_share(share, metadata.shares)?;
        }

        let root_key = recover_root_key(&metadata, current_shares)?;
        let next_gen = metadata
            .generation
            .checked_add(1)
            .ok_or_else(|| CoreError::CryptoError("seal generation overflow".into()))?;

        let (auto_seal_ciphertext, auto_seal_key_id, auto_seal_mechanism) = match wrapper {
            Some(w) => {
                let blob = wrap_and_verify(w.as_ref(), &root_key, next_gen).await?;
                (Some(blob.ciphertext), Some(blob.key_id), Some(blob.mechanism))
            }
            None => (None, None, None),
        };

        let mut raw_sk = Zeroizing::new([0u8; ROOT_KEY_LEN]);
        OsRng.fill_bytes(raw_sk.as_mut());
        let seal_key = SecretBytes::from_slice(raw_sk.as_slice());

        let (wrapped_rk, wrapped_rk_nonce) = wrap::wrap_root_key(&seal_key, next_gen, &root_key)?;
        let shares = shamir::split_secret(&seal_key, new_config.threshold, new_config.shares)?;
        drop(seal_key);

        let (canary_ciphertext, canary_nonce) = encrypt_canary(&root_key)?;
        let new_metadata = SealMetadata {
            seal_type: metadata.seal_type,
            threshold: new_config.threshold,
            shares: new_config.shares,
            canary_ciphertext,
            canary_nonce,
            generation: next_gen,
            wrapped_rk: Some(wrapped_rk),
            wrapped_rk_nonce: Some(wrapped_rk_nonce),
            auto_seal_ciphertext,
            auto_seal_key_id,
            auto_seal_mechanism,
            created_at: OffsetDateTime::now_utc(),
        };

        Ok(SealInitOutput {
            shares,
            metadata: new_metadata,
            bootstrap_root_key: root_key,
        })
    }

    async fn commit_rekey_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.inner.commit_metadata_update(metadata, true)
    }

    async fn prepare_seal_migration(
        &self,
        current_shares: &[SecretBytes],
        target: SealMigrationTarget,
    ) -> Result<SealMetadata, CoreError> {
        let metadata = self.inner.metadata().ok_or(CoreError::Uninitialized)?;
        for share in current_shares {
            validate_share(share, metadata.shares)?;
        }

        // Preserve existing SK_gen so existing Shamir recovery shares stay valid across migration.
        // Note: for legacy metadata with wrapped_rk == None, SK_gen equals RK; operators can run
        // rekey afterward to separate SK_gen from RK.
        let (root_key, seal_key) = recover_root_and_seal_key(&metadata, current_shares)?;
        let next_gen = metadata
            .generation
            .checked_add(1)
            .ok_or_else(|| CoreError::CryptoError("seal generation overflow".into()))?;

        let (wrapped_rk, wrapped_rk_nonce) = wrap::wrap_root_key(&seal_key, next_gen, &root_key)?;
        drop(seal_key);

        let (canary_ciphertext, canary_nonce) = encrypt_canary(&root_key)?;

        let (seal_type, auto_seal_ciphertext, auto_seal_key_id, auto_seal_mechanism) = match target
        {
            SealMigrationTarget::Shamir => (SEAL_TYPE.to_string(), None, None, None),
            SealMigrationTarget::Auto => {
                let wrapper = self.wrapper.as_ref().ok_or_else(|| {
                    CoreError::InvalidInput("auto-unseal wrapper is not configured".into())
                })?;
                let blob = wrap_and_verify(wrapper.as_ref(), &root_key, next_gen).await?;
                (
                    blob.seal_type,
                    Some(blob.ciphertext),
                    Some(blob.key_id),
                    Some(blob.mechanism),
                )
            }
        };

        Ok(SealMetadata {
            seal_type,
            threshold: metadata.threshold,
            shares: metadata.shares,
            canary_ciphertext,
            canary_nonce,
            generation: next_gen,
            wrapped_rk: Some(wrapped_rk),
            wrapped_rk_nonce: Some(wrapped_rk_nonce),
            auto_seal_ciphertext,
            auto_seal_key_id,
            auto_seal_mechanism,
            created_at: OffsetDateTime::now_utc(),
        })
    }

    async fn commit_seal_migration(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.inner.commit_metadata_update(metadata, false)
    }
}
