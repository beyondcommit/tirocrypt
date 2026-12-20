//! Shamir threshold seal implementation with encrypted canary verification.

use std::collections::BTreeMap;
use std::sync::RwLock;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use time::OffsetDateTime;
use rand_core::{OsRng, RngCore};
use vault_core::{
    CoreError, Seal, SealInitConfig, SealInitOutput, SealMetadata, SealState, SecretBytes,
    UnsealProgress,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{kdf, shamir, wrap};

/// Static identifier for the Shamir threshold seal driver.
pub const SEAL_TYPE: &str = "shamir";

const CANARY_PLAINTEXT: &[u8] = b"vault:v1:canary-ok";
pub(crate) const ROOT_KEY_LEN: usize = 32;
const CANARY_NONCE_LEN: usize = 12;

pub(crate) fn validate_init_config(config: SealInitConfig) -> Result<(), CoreError> {
    if config.threshold == 0 || config.shares == 0 {
        return Err(CoreError::InvalidInput(
            "threshold and shares must be at least 1".into(),
        ));
    }
    if config.threshold > config.shares {
        return Err(CoreError::InvalidInput(
            "threshold must not exceed shares".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_share(share: &SecretBytes, max_shares: u8) -> Result<(), CoreError> {
    let bytes = share.as_bytes();
    if bytes.len() != 1 + ROOT_KEY_LEN || bytes[0] == 0 || bytes[0] > max_shares {
        return Err(CoreError::InvalidShare);
    }
    Ok(())
}

pub(crate) fn truncate_to_micros(ts: OffsetDateTime) -> OffsetDateTime {
    ts.replace_nanosecond((ts.nanosecond() / 1_000) * 1_000)
        .unwrap_or(ts)
}

pub(crate) fn now_utc_micros() -> OffsetDateTime {
    truncate_to_micros(OffsetDateTime::now_utc())
}

fn metadata_eq_at_micros(a: &SealMetadata, b: &SealMetadata) -> bool {
    a.seal_type == b.seal_type
        && a.threshold == b.threshold
        && a.shares == b.shares
        && a.canary_ciphertext == b.canary_ciphertext
        && a.canary_nonce == b.canary_nonce
        && a.generation == b.generation
        && a.wrapped_rk == b.wrapped_rk
        && a.wrapped_rk_nonce == b.wrapped_rk_nonce
        && a.auto_seal_ciphertext == b.auto_seal_ciphertext
        && a.auto_seal_key_id == b.auto_seal_key_id
        && a.auto_seal_mechanism == b.auto_seal_mechanism
        && truncate_to_micros(a.created_at) == truncate_to_micros(b.created_at)
}

pub(crate) fn validate_metadata_invariants(
    metadata: &SealMetadata,
    allow_legacy_unwrapped: bool,
) -> Result<(), CoreError> {
    if metadata.seal_type.is_empty() {
        return Err(CoreError::InvalidInput(
            "seal metadata seal_type must not be empty".into(),
        ));
    }
    if metadata.generation == 0 {
        return Err(CoreError::InvalidInput(
            "seal metadata generation must be at least 1".into(),
        ));
    }
    if metadata.threshold == 0 || metadata.threshold > metadata.shares {
        return Err(CoreError::InvalidInput(
            "seal metadata threshold must satisfy 1 <= threshold <= shares".into(),
        ));
    }
    if metadata.canary_nonce.len() != CANARY_NONCE_LEN {
        return Err(CoreError::InvalidInput(
            "seal canary nonce must be 12 bytes".into(),
        ));
    }
    match (&metadata.wrapped_rk, &metadata.wrapped_rk_nonce) {
        (Some(_), Some(wrapped_rk_nonce)) => {
            if wrapped_rk_nonce.len() != wrap::WRAP_NONCE_LEN {
                return Err(CoreError::InvalidInput(
                    "seal wrapped_rk_nonce must be 12 bytes".into(),
                ));
            }
        }
        (None, None) if allow_legacy_unwrapped => {}
        (None, None) => {
            return Err(CoreError::InvalidInput(
                "rekey metadata must include wrapped_rk and wrapped_rk_nonce".into(),
            ));
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(CoreError::InvalidInput(
                "seal metadata wrapped_rk and wrapped_rk_nonce must both be set or both be absent"
                    .into(),
            ));
        }
    }
    if metadata.seal_type == SEAL_TYPE {
        if metadata.auto_seal_ciphertext.is_some()
            || metadata.auto_seal_key_id.is_some()
            || metadata.auto_seal_mechanism.is_some()
        {
            return Err(CoreError::InvalidInput(
                "shamir seal metadata must not include auto_seal fields".into(),
            ));
        }
    } else {
        match (
            metadata.auto_seal_ciphertext.as_deref(),
            metadata.auto_seal_key_id.as_deref(),
            metadata.auto_seal_mechanism.as_deref(),
        ) {
            (Some(ct), Some(kid), Some(mech))
                if !ct.is_empty() && !kid.is_empty() && !mech.is_empty() => {}
            _ => {
                return Err(CoreError::InvalidInput(
                    "auto-seal metadata must include non-empty ciphertext, key_id, and mechanism"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_rekey_metadata(
    current: &SealMetadata,
    metadata: &SealMetadata,
) -> Result<(), CoreError> {
    if metadata.generation <= current.generation {
        return Err(CoreError::InvalidInput(
            "rekey metadata generation must be greater than current generation".into(),
        ));
    }
    validate_metadata_invariants(metadata, false)
}

pub(crate) fn encrypt_canary(root_key: &SecretBytes) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let canary_key = kdf::derive_seal_canary_key(root_key)?;
    let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid canary key length".into()))?;
    let mut nonce = [0u8; CANARY_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let canary_ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), CANARY_PLAINTEXT)
        .map_err(|_| CoreError::CryptoError("failed to encrypt seal canary".into()))?;
    Ok((canary_ciphertext, nonce.to_vec()))
}

/// Reconstructs both the root key (`RK`) and the generation's Shamir seal key (`SK_gen`).
///
/// For legacy metadata with `wrapped_rk == None`, `SK_gen` is the root key itself.
pub(crate) fn recover_root_and_seal_key(
    metadata: &SealMetadata,
    shares: &[SecretBytes],
) -> Result<(SecretBytes, SecretBytes), CoreError> {
    let candidate = shamir::reconstruct_secret(shares, metadata.threshold)?;
    let root_key = match (&metadata.wrapped_rk, &metadata.wrapped_rk_nonce) {
        (Some(wrapped_rk), Some(wrapped_rk_nonce)) => wrap::unwrap_root_key(
            &candidate,
            metadata.generation,
            wrapped_rk,
            wrapped_rk_nonce,
        )
        .map_err(|_| CoreError::CanaryMismatch)?,
        (None, None) => candidate.clone(),
        (Some(_), None) | (None, Some(_)) => {
            return Err(CoreError::CryptoError(
                "incomplete wrapped root key metadata".into(),
            ));
        }
    };
    ShamirSeal::verify_canary(&root_key, metadata)?;
    Ok((root_key, candidate))
}

pub(crate) fn recover_root_key(
    metadata: &SealMetadata,
    shares: &[SecretBytes],
) -> Result<SecretBytes, CoreError> {
    let (root_key, _seal_key) = recover_root_and_seal_key(metadata, shares)?;
    Ok(root_key)
}

enum SealPhase {
    Uninitialized,
    Sealed {
        metadata: SealMetadata,
        pending_shares: BTreeMap<u8, SecretBytes>,
    },
    Unsealed {
        metadata: SealMetadata,
        root_key: SecretBytes,
    },
}

struct SealStateInner {
    phase: SealPhase,
    epoch: u64,
}

/// In-memory Shamir threshold [`Seal`] implementation backed by `std::sync::RwLock`.
pub struct ShamirSeal {
    inner: RwLock<SealStateInner>,
}

impl ShamirSeal {
    /// Creates an uninitialized seal awaiting one-time [`Seal::initialize`] or [`Self::load_metadata`].
    pub fn new_uninitialized() -> Self {
        Self {
            inner: RwLock::new(SealStateInner {
                phase: SealPhase::Uninitialized,
                epoch: 0,
            }),
        }
    }

    /// Creates a `Sealed` instance loaded with previously persisted [`SealMetadata`].
    pub fn new_sealed(metadata: SealMetadata) -> Self {
        Self {
            inner: RwLock::new(SealStateInner {
                phase: SealPhase::Sealed {
                    metadata,
                    pending_shares: BTreeMap::new(),
                },
                epoch: 0,
            }),
        }
    }

    /// Loads persisted [`SealMetadata`] into an `Uninitialized` seal, transitioning it to `Sealed`.
    pub fn load_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !matches!(guard.phase, SealPhase::Uninitialized) {
            return Err(CoreError::AlreadyInitialized);
        }
        guard.phase = SealPhase::Sealed {
            metadata,
            pending_shares: BTreeMap::new(),
        };
        guard.epoch = guard.epoch.wrapping_add(1);
        Ok(())
    }

    /// Returns a clone of the current [`SealMetadata`], if initialized.
    pub fn metadata(&self) -> Option<SealMetadata> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => None,
            SealPhase::Sealed { metadata, .. } | SealPhase::Unsealed { metadata, .. } => {
                Some(metadata.clone())
            }
        }
    }

    /// Returns the number of valid distinct pending unseal shares currently held.
    pub fn progress(&self) -> u8 {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => 0,
            SealPhase::Sealed { pending_shares, .. } => pending_shares.len() as u8,
            SealPhase::Unsealed { metadata, .. } => metadata.threshold,
        }
    }

    /// Verifies that `root_key` decrypts the persisted canary ciphertext to the expected constant.
    pub fn verify_canary(root_key: &SecretBytes, metadata: &SealMetadata) -> Result<(), CoreError> {
        if metadata.canary_nonce.len() != CANARY_NONCE_LEN {
            return Err(CoreError::InvalidInput(
                "seal canary nonce must be 12 bytes".into(),
            ));
        }
        if root_key.len() != ROOT_KEY_LEN {
            return Err(CoreError::CanaryMismatch);
        }
        let canary_key = kdf::derive_seal_canary_key(root_key)?;
        let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes())
            .map_err(|_| CoreError::CryptoError("invalid canary key length".into()))?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&metadata.canary_nonce),
                metadata.canary_ciphertext.as_slice(),
            )
            .map(Zeroizing::new)
            .map_err(|_| CoreError::CanaryMismatch)?;

        if !bool::from(plaintext.as_slice().ct_eq(CANARY_PLAINTEXT)) {
            return Err(CoreError::CanaryMismatch);
        }
        Ok(())
    }

    pub(crate) fn is_uninitialized(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        matches!(guard.phase, SealPhase::Uninitialized)
    }

    /// Returns `Ok(Some((metadata, epoch)))` if `Sealed`, `Ok(None)` if `Unsealed`,
    /// or `Err(Uninitialized)` if not initialized.
    pub(crate) fn sealed_snapshot(&self) -> Result<Option<(SealMetadata, u64)>, CoreError> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Unsealed { .. } => Ok(None),
            SealPhase::Sealed { metadata, .. } => Ok(Some((metadata.clone(), guard.epoch))),
        }
    }

    pub(crate) fn unseal_with_metadata_match(
        &self,
        expected: &SealMetadata,
        expected_epoch: u64,
        root_key: SecretBytes,
    ) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Unsealed { .. } => Ok(()),
            SealPhase::Sealed { metadata, .. } => {
                if guard.epoch != expected_epoch || metadata != expected {
                    return Err(CoreError::Conflict(
                        "seal state or metadata changed during auto-unseal; retry".into(),
                    ));
                }
                Self::verify_canary(&root_key, metadata)?;
                let meta = metadata.clone();
                guard.phase = SealPhase::Unsealed {
                    metadata: meta,
                    root_key,
                };
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(())
            }
        }
    }

    pub(crate) fn reload_metadata_if_sealed(
        &self,
        metadata: SealMetadata,
    ) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Unsealed { .. } => Err(CoreError::Conflict(
                "cannot reload seal metadata while unsealed".into(),
            )),
            SealPhase::Sealed {
                metadata: current,
                pending_shares,
            } => {
                validate_metadata_invariants(&metadata, true)?;
                if metadata.generation < current.generation {
                    return Err(CoreError::Conflict(
                        "cannot reload stale seal metadata generation".into(),
                    ));
                }
                if !metadata_eq_at_micros(current, &metadata) {
                    pending_shares.clear();
                    *current = metadata;
                    guard.epoch = guard.epoch.wrapping_add(1);
                }
                Ok(())
            }
        }
    }

    pub(crate) fn sync_metadata_any_phase(
        &self,
        metadata: SealMetadata,
    ) -> Result<SealState, CoreError> {
        validate_metadata_invariants(&metadata, true)?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut guard.phase {
            SealPhase::Uninitialized => {
                guard.phase = SealPhase::Sealed {
                    metadata,
                    pending_shares: BTreeMap::new(),
                };
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(SealState::Uninitialized)
            }
            SealPhase::Sealed {
                metadata: current,
                pending_shares,
            } => {
                if metadata.generation < current.generation {
                    return Err(CoreError::Conflict(
                        "cannot sync stale seal metadata generation".into(),
                    ));
                }
                if !metadata_eq_at_micros(current, &metadata) {
                    pending_shares.clear();
                    *current = metadata;
                    guard.epoch = guard.epoch.wrapping_add(1);
                }
                Ok(SealState::Sealed)
            }
            SealPhase::Unsealed {
                metadata: current,
                root_key,
            } => {
                if metadata.generation < current.generation {
                    return Err(CoreError::Conflict(
                        "cannot sync stale seal metadata generation".into(),
                    ));
                }
                if metadata.generation == current.generation {
                    return if metadata_eq_at_micros(current, &metadata) {
                        Ok(SealState::Unsealed)
                    } else {
                        Err(CoreError::Conflict(
                            "seal metadata differs at same generation".into(),
                        ))
                    };
                }
                Self::verify_canary(root_key, &metadata)?;
                *current = metadata;
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(SealState::Unsealed)
            }
        }
    }

    pub(crate) fn commit_metadata_update(
        &self,
        metadata: SealMetadata,
        require_same_seal_type: bool,
    ) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed {
                metadata: current,
                pending_shares,
            } => {
                validate_rekey_metadata(current, &metadata)?;
                if require_same_seal_type && metadata.seal_type != current.seal_type {
                    return Err(CoreError::Conflict(
                        "rekey metadata seal_type must match current seal_type; run seal migrate first"
                            .into(),
                    ));
                }
                *current = metadata;
                pending_shares.clear();
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(())
            }
            SealPhase::Unsealed {
                metadata: current,
                root_key,
            } => {
                validate_rekey_metadata(current, &metadata)?;
                if require_same_seal_type && metadata.seal_type != current.seal_type {
                    return Err(CoreError::Conflict(
                        "rekey metadata seal_type must match current seal_type; run seal migrate first"
                            .into(),
                    ));
                }
                Self::verify_canary(root_key, &metadata)?;
                *current = metadata;
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(())
            }
        }
    }
}

impl Default for ShamirSeal {
    fn default() -> Self {
        Self::new_uninitialized()
    }
}

#[async_trait]
impl Seal for ShamirSeal {
    fn seal_type(&self) -> &'static str {
        SEAL_TYPE
    }

    async fn state(&self) -> SealState {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => SealState::Uninitialized,
            SealPhase::Sealed { .. } => SealState::Sealed,
            SealPhase::Unsealed { .. } => SealState::Unsealed,
        }
    }

    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !matches!(guard.phase, SealPhase::Uninitialized) {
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

        let metadata = SealMetadata {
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
            created_at: now_utc_micros(),
        };

        // Transition immediately to Sealed without retaining root_key in memory.
        guard.phase = SealPhase::Sealed {
            metadata: metadata.clone(),
            pending_shares: BTreeMap::new(),
        };
        guard.epoch = guard.epoch.wrapping_add(1);

        Ok(SealInitOutput {
            shares,
            metadata,
            bootstrap_root_key: root_key,
        })
    }

    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Unsealed { metadata, .. } => Ok(UnsealProgress {
                sealed: false,
                threshold: metadata.threshold,
                progress: metadata.threshold,
            }),
            SealPhase::Sealed {
                metadata,
                pending_shares,
            } => {
                validate_share(&share, metadata.shares)?;

                let share_id = share.as_bytes()[0];
                pending_shares.entry(share_id).or_insert(share);

                let threshold = metadata.threshold;
                if pending_shares.len() < usize::from(threshold) {
                    return Ok(UnsealProgress {
                        sealed: true,
                        threshold,
                        progress: pending_shares.len() as u8,
                    });
                }

                let collected: Vec<SecretBytes> = pending_shares.values().cloned().collect();
                let candidate_rk = match recover_root_key(metadata, &collected) {
                    Ok(rk) => rk,
                    Err(err) => {
                        pending_shares.clear();
                        return Err(err);
                    }
                };

                let meta = metadata.clone();
                guard.phase = SealPhase::Unsealed {
                    metadata: meta,
                    root_key: candidate_rk,
                };
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(UnsealProgress {
                    sealed: false,
                    threshold,
                    progress: threshold,
                })
            }
        }
    }

    async fn seal(&self) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match std::mem::replace(&mut guard.phase, SealPhase::Uninitialized) {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed {
                metadata,
                mut pending_shares,
            } => {
                pending_shares.clear();
                guard.phase = SealPhase::Sealed {
                    metadata,
                    pending_shares,
                };
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(())
            }
            SealPhase::Unsealed { metadata, root_key } => {
                drop(root_key);
                guard.phase = SealPhase::Sealed {
                    metadata,
                    pending_shares: BTreeMap::new(),
                };
                guard.epoch = guard.epoch.wrapping_add(1);
                Ok(())
            }
        }
    }

    async fn root_key(&self) -> Result<SecretBytes, CoreError> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed { .. } => Err(CoreError::Sealed),
            SealPhase::Unsealed { root_key, .. } => Ok(root_key.clone()),
        }
    }

    async fn reset_progress(&self) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut guard.phase {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed { pending_shares, .. } => {
                pending_shares.clear();
                Ok(())
            }
            SealPhase::Unsealed { .. } => Ok(()),
        }
    }

    fn progress(&self) -> u8 {
        Self::progress(self)
    }

    fn metadata(&self) -> Option<SealMetadata> {
        Self::metadata(self)
    }

    async fn prepare_rekey(
        &self,
        current_shares: &[SecretBytes],
        new_config: SealInitConfig,
    ) -> Result<SealInitOutput, CoreError> {
        validate_init_config(new_config)?;

        let metadata = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            match &guard.phase {
                SealPhase::Uninitialized => return Err(CoreError::Uninitialized),
                SealPhase::Sealed { metadata, .. } | SealPhase::Unsealed { metadata, .. } => {
                    metadata.clone()
                }
            }
        };

        if metadata.seal_type != SEAL_TYPE {
            return Err(CoreError::Conflict(
                "persisted seal_type does not match shamir seal driver; run seal migrate first"
                    .into(),
            ));
        }

        for share in current_shares {
            validate_share(share, metadata.shares)?;
        }

        let root_key = recover_root_key(&metadata, current_shares)?;
        let next_gen = metadata
            .generation
            .checked_add(1)
            .ok_or_else(|| CoreError::CryptoError("seal generation overflow".into()))?;

        let mut raw_sk = Zeroizing::new([0u8; ROOT_KEY_LEN]);
        OsRng.fill_bytes(raw_sk.as_mut());
        let seal_key = SecretBytes::from_slice(raw_sk.as_slice());

        let (wrapped_rk, wrapped_rk_nonce) = wrap::wrap_root_key(&seal_key, next_gen, &root_key)?;
        let shares = shamir::split_secret(&seal_key, new_config.threshold, new_config.shares)?;
        drop(seal_key);

        let (canary_ciphertext, canary_nonce) = encrypt_canary(&root_key)?;
        let new_metadata = SealMetadata {
            seal_type: SEAL_TYPE.to_string(),
            threshold: new_config.threshold,
            shares: new_config.shares,
            canary_ciphertext,
            canary_nonce,
            generation: next_gen,
            wrapped_rk: Some(wrapped_rk),
            wrapped_rk_nonce: Some(wrapped_rk_nonce),
            auto_seal_ciphertext: None,
            auto_seal_key_id: None,
            auto_seal_mechanism: None,
            created_at: now_utc_micros(),
        };

        Ok(SealInitOutput {
            shares,
            metadata: new_metadata,
            bootstrap_root_key: root_key,
        })
    }

    async fn commit_rekey_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.commit_metadata_update(metadata, true)
    }

    async fn reload_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.reload_metadata_if_sealed(metadata)
    }

    async fn sync_metadata(&self, metadata: SealMetadata) -> Result<SealState, CoreError> {
        self.sync_metadata_any_phase(metadata)
    }
}
