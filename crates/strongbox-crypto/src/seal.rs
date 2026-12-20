//! Shamir threshold seal implementation with encrypted canary verification.

use std::collections::BTreeMap;
use std::sync::RwLock;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use chrono::Utc;
use rand_core::{OsRng, RngCore};
use strongbox_core::{
    CoreError, Seal, SealInitConfig, SealInitOutput, SealMetadata, SealState, SecretBytes,
    UnsealProgress,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{kdf, shamir};

/// Static identifier for the Shamir threshold seal driver.
pub const SEAL_TYPE: &str = "shamir";

const CANARY_PLAINTEXT: &[u8] = b"strongbox:v1:canary-ok";
const ROOT_KEY_LEN: usize = 32;
const CANARY_NONCE_LEN: usize = 12;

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

/// In-memory Shamir threshold [`Seal`] implementation backed by `std::sync::RwLock`.
pub struct ShamirSeal {
    inner: RwLock<SealPhase>,
}

impl ShamirSeal {
    /// Creates an uninitialized seal awaiting one-time [`Seal::initialize`] or [`Self::load_metadata`].
    pub fn new_uninitialized() -> Self {
        Self {
            inner: RwLock::new(SealPhase::Uninitialized),
        }
    }

    /// Creates a `Sealed` instance loaded with previously persisted [`SealMetadata`].
    pub fn new_sealed(metadata: SealMetadata) -> Self {
        Self {
            inner: RwLock::new(SealPhase::Sealed {
                metadata,
                pending_shares: BTreeMap::new(),
            }),
        }
    }

    /// Loads persisted [`SealMetadata`] into an `Uninitialized` seal, transitioning it to `Sealed`.
    pub fn load_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !matches!(*guard, SealPhase::Uninitialized) {
            return Err(CoreError::AlreadyInitialized);
        }
        *guard = SealPhase::Sealed {
            metadata,
            pending_shares: BTreeMap::new(),
        };
        Ok(())
    }

    /// Returns a clone of the current [`SealMetadata`], if initialized.
    pub fn metadata(&self) -> Option<SealMetadata> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &*guard {
            SealPhase::Uninitialized => None,
            SealPhase::Sealed { metadata, .. } | SealPhase::Unsealed { metadata, .. } => {
                Some(metadata.clone())
            }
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
        match &*guard {
            SealPhase::Uninitialized => SealState::Uninitialized,
            SealPhase::Sealed { .. } => SealState::Sealed,
            SealPhase::Unsealed { .. } => SealState::Unsealed,
        }
    }

    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !matches!(*guard, SealPhase::Uninitialized) {
            return Err(CoreError::AlreadyInitialized);
        }

        let mut raw_rk = Zeroizing::new([0u8; ROOT_KEY_LEN]);
        OsRng.fill_bytes(raw_rk.as_mut());
        let root_key = SecretBytes::from_slice(raw_rk.as_slice());

        let shares = shamir::split_secret(&root_key, config.threshold, config.shares)?;

        let canary_key = kdf::derive_seal_canary_key(&root_key)?;
        let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes())
            .map_err(|_| CoreError::CryptoError("invalid canary key length".into()))?;
        let mut nonce = [0u8; CANARY_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let canary_ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), CANARY_PLAINTEXT)
            .map_err(|_| CoreError::CryptoError("failed to encrypt seal canary".into()))?;

        let metadata = SealMetadata {
            seal_type: SEAL_TYPE.to_string(),
            threshold: config.threshold,
            shares: config.shares,
            canary_ciphertext,
            canary_nonce: nonce.to_vec(),
            created_at: Utc::now(),
        };

        // Transition immediately to Sealed without retaining root_key in memory.
        *guard = SealPhase::Sealed {
            metadata: metadata.clone(),
            pending_shares: BTreeMap::new(),
        };

        Ok(SealInitOutput {
            shares,
            metadata,
            bootstrap_root_key: root_key,
        })
    }

    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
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
                let bytes = share.as_bytes();
                if bytes.len() < 2 || bytes[0] == 0 {
                    return Err(CoreError::InvalidShare);
                }
                if let Some(existing) = pending_shares.values().next() {
                    if bytes.len() != existing.len() {
                        return Err(CoreError::InvalidShare);
                    }
                }

                let share_id = bytes[0];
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
                let candidate_rk = match shamir::reconstruct_secret(&collected, threshold) {
                    Ok(rk) => rk,
                    Err(err) => {
                        pending_shares.clear();
                        return Err(err);
                    }
                };
                if let Err(err) = Self::verify_canary(&candidate_rk, metadata) {
                    pending_shares.clear();
                    return Err(err);
                }

                let meta = metadata.clone();
                *guard = SealPhase::Unsealed {
                    metadata: meta,
                    root_key: candidate_rk,
                };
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
        match std::mem::replace(&mut *guard, SealPhase::Uninitialized) {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed {
                metadata,
                mut pending_shares,
            } => {
                pending_shares.clear();
                *guard = SealPhase::Sealed {
                    metadata,
                    pending_shares,
                };
                Ok(())
            }
            SealPhase::Unsealed { metadata, root_key } => {
                drop(root_key);
                *guard = SealPhase::Sealed {
                    metadata,
                    pending_shares: BTreeMap::new(),
                };
                Ok(())
            }
        }
    }

    async fn root_key(&self) -> Result<SecretBytes, CoreError> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &*guard {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed { .. } => Err(CoreError::Sealed),
            SealPhase::Unsealed { root_key, .. } => Ok(root_key.clone()),
        }
    }

    async fn reset_progress(&self) -> Result<(), CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            SealPhase::Uninitialized => Err(CoreError::Uninitialized),
            SealPhase::Sealed { pending_shares, .. } => {
                pending_shares.clear();
                Ok(())
            }
            SealPhase::Unsealed { .. } => Ok(()),
        }
    }
}
