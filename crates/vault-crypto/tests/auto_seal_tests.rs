use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use vault_core::{
    CoreError, RootKeyWrapper, Seal, SealInitConfig, SealMetadata, SealMigrationTarget, SealState,
    SecretBytes, WrappedKeyBlob,
};
use vault_crypto::{auto_seal_aad, AutoSeal, ShamirSeal};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("future unexpectedly returned Pending"),
    }
}

struct MockWrapper {
    seal_type: &'static str,
    key_id: String,
    key: [u8; 32],
    fail_wrap: AtomicBool,
    fail_unwrap: AtomicBool,
    corrupt_unwrap: AtomicBool,
    wrap_calls: AtomicUsize,
    unwrap_calls: AtomicUsize,
}

impl MockWrapper {
    fn new(seal_type: &'static str, key_id: &str, key_byte: u8) -> Self {
        Self {
            seal_type,
            key_id: key_id.to_string(),
            key: [key_byte; 32],
            fail_wrap: AtomicBool::new(false),
            fail_unwrap: AtomicBool::new(false),
            corrupt_unwrap: AtomicBool::new(false),
            wrap_calls: AtomicUsize::new(0),
            unwrap_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl RootKeyWrapper for MockWrapper {
    fn seal_type(&self) -> &'static str {
        self.seal_type
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        self.wrap_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_wrap.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("mock wrap outage".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad,
                },
            )
            .map_err(|_| CoreError::CryptoError("mock wrap failed".into()))?;
        let mut envelope = Vec::with_capacity(12 + ct.len());
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ct);
        Ok(WrappedKeyBlob {
            seal_type: self.seal_type.to_string(),
            key_id: self.key_id.clone(),
            mechanism: "mock-aes-gcm".to_string(),
            ciphertext: envelope,
        })
    }

    async fn unwrap(
        &self,
        blob: &WrappedKeyBlob,
        aad: &[u8],
    ) -> Result<SecretBytes, CoreError> {
        self.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_unwrap.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("mock unwrap outage".into()));
        }
        if blob.seal_type != self.seal_type || blob.key_id != self.key_id {
            return Err(CoreError::CryptoError("mock wrapper metadata mismatch".into()));
        }
        if blob.ciphertext.len() < 12 {
            return Err(CoreError::CryptoError("truncated mock ciphertext".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
        let (nonce, ct) = blob.ciphertext.split_at(12);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload { msg: ct, aad },
            )
            .map_err(|_| CoreError::CryptoError("mock unwrap authentication failed".into()))?;
        if self.corrupt_unwrap.load(Ordering::SeqCst) {
            let mut corrupted = pt;
            corrupted[0] ^= 0xFF;
            return Ok(SecretBytes::new(corrupted));
        }
        Ok(SecretBytes::new(pt))
    }
}

#[test]
fn init_write_only_unwrap_failure_leaves_uninitialized() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x42));
    wrapper.fail_unwrap.store(true, Ordering::SeqCst);

    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    assert!(seal.auto_unseal_enabled());

    let err = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap_err();
    assert!(matches!(err, CoreError::StorageError(_)));
    assert_eq!(block_on(seal.state()), SealState::Uninitialized);
    assert_eq!(seal.metadata(), None);
    assert_eq!(wrapper.wrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wrapper.unwrap_calls.load(Ordering::SeqCst), 1);

    // Corrupted unwrap round-trip must also fail closed and leave Uninitialized.
    wrapper.fail_unwrap.store(false, Ordering::SeqCst);
    wrapper.corrupt_unwrap.store(true, Ordering::SeqCst);
    let err = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap_err();
    assert!(matches!(err, CoreError::CryptoError(_)));
    assert_eq!(block_on(seal.state()), SealState::Uninitialized);
    assert_eq!(seal.metadata(), None);
}

#[test]
fn init_auto_unseal_seal_stays_sealed_and_retry_succeeds() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x55));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));

    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    assert_eq!(init.metadata.seal_type, "pkcs11_uds");
    assert_eq!(init.metadata.generation, 1);
    assert!(init.metadata.auto_seal_ciphertext.is_some());
    assert_eq!(
        init.metadata.auto_seal_key_id.as_deref(),
        Some("wrap-key-1")
    );
    assert_eq!(
        init.metadata.auto_seal_mechanism.as_deref(),
        Some("mock-aes-gcm")
    );
    assert_eq!(init.shares.len(), 3);
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert!(seal.auto_unseal_enabled());

    // First auto-unseal transitions to Unsealed with the exact bootstrap RK.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Calling auto_unseal again while Unsealed is an idempotent no-op.
    let unwrap_before = wrapper.unwrap_calls.load(Ordering::SeqCst);
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(wrapper.unwrap_calls.load(Ordering::SeqCst), unwrap_before);

    // Emergency seal zeroizes RK and stays Sealed until explicitly unsealed again.
    block_on(seal.seal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()).unwrap_err(), CoreError::Sealed);

    // Explicit auto-unseal retry succeeds and recovers the same RK.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn wrapper_outage_fails_closed_while_shamir_recovery_still_unseals() {
    let wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x77));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Simulate external KMS outage during auto_unseal.
    wrapper.fail_unwrap.store(true, Ordering::SeqCst);
    assert!(block_on(seal.auto_unseal()).is_err());
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()).unwrap_err(), CoreError::Sealed);

    // Shamir recovery shares must unseal cleanly while the wrapper is completely offline.
    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert!(p1.sealed);
    assert_eq!(p1.progress, 1);
    let p2 = block_on(seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!p2.sealed);
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Booting a fresh Sealed node without any wrapper configured can still recover via shares.
    let offline_seal = AutoSeal::new_sealed(init.metadata, None);
    assert!(offline_seal.auto_unseal_enabled());
    assert!(block_on(offline_seal.auto_unseal()).is_err());
    assert_eq!(block_on(offline_seal.state()), SealState::Sealed);
    block_on(offline_seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    let done = block_on(offline_seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(
        block_on(offline_seal.root_key()).unwrap(),
        init.bootstrap_root_key
    );
}

#[test]
fn aad_generation_and_seal_type_mismatch_rejected() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x33));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Tampering with generation breaks auto_seal_aad("pkcs11_uds", generation).
    let mut wrong_gen = init.metadata.clone();
    wrong_gen.generation = 2;
    let sealed_wrong_gen = AutoSeal::new_sealed(wrong_gen, Some(wrapper.clone()));
    assert!(block_on(sealed_wrong_gen.auto_unseal()).is_err());
    assert_eq!(block_on(sealed_wrong_gen.state()), SealState::Sealed);

    // Re-wrapping under a different seal_type AAD must fail unwrap when loaded as pkcs11_uds.
    let wrong_aad = auto_seal_aad("http_kms", 1);
    let transplanted_blob = block_on(wrapper.wrap(&init.bootstrap_root_key, &wrong_aad)).unwrap();
    let mut wrong_type_aad_meta = init.metadata.clone();
    wrong_type_aad_meta.auto_seal_ciphertext = Some(transplanted_blob.ciphertext);
    let sealed_wrong_aad = AutoSeal::new_sealed(wrong_type_aad_meta, Some(wrapper.clone()));
    assert!(block_on(sealed_wrong_aad.auto_unseal()).is_err());
    assert_eq!(block_on(sealed_wrong_aad.state()), SealState::Sealed);

    // Persisted seal_type mismatch against configured wrapper returns Conflict.
    let http_wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x33));
    let sealed_mismatch = AutoSeal::new_sealed(init.metadata, Some(http_wrapper));
    assert!(matches!(
        block_on(sealed_mismatch.auto_unseal()).unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(block_on(sealed_mismatch.state()), SealState::Sealed);
}

#[test]
fn rekey_rotates_recovery_shares_and_auto_seal_blob_and_guards_mismatch() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x61));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    let old_auto_ct = init.metadata.auto_seal_ciphertext.clone().unwrap();

    // Seal-type mismatch must return Conflict without mutating state.
    let mismatch_wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x99));
    let mismatch_seal = AutoSeal::new_sealed(init.metadata.clone(), Some(mismatch_wrapper));
    let err = block_on(mismatch_seal.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
    assert_eq!(mismatch_seal.metadata(), Some(init.metadata.clone()));

    // Prepare rekey does NOT mutate in-memory metadata until committed.
    let rekey = block_on(seal.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 3,
            shares: 4,
        },
    ))
    .unwrap();
    assert_eq!(rekey.metadata.generation, 2);
    assert_eq!(rekey.metadata.seal_type, "pkcs11_uds");
    assert_eq!(rekey.bootstrap_root_key, init.bootstrap_root_key);
    assert_ne!(
        rekey.metadata.auto_seal_ciphertext.as_deref(),
        Some(old_auto_ct.as_slice())
    );
    assert_eq!(seal.metadata(), Some(init.metadata.clone()));

    // Commit rekey updates metadata.
    block_on(seal.commit_rekey_metadata(rekey.metadata.clone())).unwrap();
    assert_eq!(seal.metadata(), Some(rekey.metadata));

    // Old Shamir recovery shares are now rejected.
    block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[2].clone())),
        Err(CoreError::CanaryMismatch)
    );
    assert_eq!(block_on(seal.state()), SealState::Sealed);

    // Auto-unseal works with the new generation-2 wrapped blob.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // New recovery shares also work after sealing again.
    block_on(seal.seal()).unwrap();
    block_on(seal.submit_unseal_share(rekey.shares[0].clone())).unwrap();
    block_on(seal.submit_unseal_share(rekey.shares[1].clone())).unwrap();
    let done = block_on(seal.submit_unseal_share(rekey.shares[3].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn migrate_shamir_to_auto_to_shamir_preserves_existing_shares_and_rk() {
    let shamir_only = AutoSeal::new_uninitialized(None);
    assert!(!shamir_only.auto_unseal_enabled());

    let init = block_on(shamir_only.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    assert_eq!(init.metadata.seal_type, "shamir");
    assert_eq!(init.metadata.generation, 1);

    // Migrate shamir (gen 1) -> pkcs11_uds (gen 2) using the same shares.
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x88));
    let seal = AutoSeal::new_sealed(init.metadata.clone(), Some(wrapper.clone()));
    assert!(!seal.auto_unseal_enabled());

    let auto_meta = block_on(seal.prepare_seal_migration(&init.shares[..2], SealMigrationTarget::Auto))
        .unwrap();
    assert_eq!(auto_meta.generation, 2);
    assert_eq!(auto_meta.seal_type, "pkcs11_uds");
    assert!(auto_meta.auto_seal_ciphertext.is_some());
    assert_eq!(auto_meta.threshold, init.metadata.threshold);
    assert_eq!(auto_meta.shares, init.metadata.shares);
    // In-memory state must not change before commit.
    assert_eq!(seal.metadata(), Some(init.metadata.clone()));

    block_on(seal.commit_seal_migration(auto_meta.clone())).unwrap();
    assert!(seal.auto_unseal_enabled());
    assert_eq!(seal.metadata(), Some(auto_meta.clone()));

    // Auto-unseal now recovers the original RK.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Original Shamir shares remain valid for recovery at generation 2.
    block_on(seal.seal()).unwrap();
    block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    let recovered = block_on(seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!recovered.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Migrate pkcs11_uds (gen 2) -> shamir (gen 3), clearing auto_seal_* fields.
    let shamir_meta =
        block_on(seal.prepare_seal_migration(&init.shares[1..3], SealMigrationTarget::Shamir))
            .unwrap();
    assert_eq!(shamir_meta.generation, 3);
    assert_eq!(shamir_meta.seal_type, "shamir");
    assert_eq!(shamir_meta.auto_seal_ciphertext, None);
    assert_eq!(shamir_meta.auto_seal_key_id, None);
    assert_eq!(shamir_meta.auto_seal_mechanism, None);

    block_on(seal.commit_seal_migration(shamir_meta.clone())).unwrap();
    assert!(!seal.auto_unseal_enabled());
    assert_eq!(seal.metadata(), Some(shamir_meta));

    // Sealing again leaves auto_unseal unavailable, while original shares still unseal RK.
    block_on(seal.seal()).unwrap();
    assert!(block_on(seal.auto_unseal()).is_err());
    block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    let done = block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn reload_metadata_updates_sealed_and_clears_stale_shares_but_rejects_unsealed() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x29));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Submit 1 share against generation 1.
    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(p1.progress, 1);
    assert_eq!(seal.progress(), 1);

    // Reloading identical metadata preserves pending share progress.
    block_on(seal.reload_metadata(init.metadata.clone())).unwrap();
    assert_eq!(seal.progress(), 1);

    // Prepare a generation-2 rekey externally and reload it while Sealed.
    let peer = AutoSeal::new_sealed(init.metadata.clone(), Some(wrapper));
    let rekey = block_on(peer.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    block_on(seal.reload_metadata(rekey.metadata.clone())).unwrap();
    assert_eq!(seal.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(seal.progress(), 0);

    // Auto-unseal uses the freshly reloaded generation-2 metadata.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Reloading while Unsealed must return Conflict.
    assert!(matches!(
        block_on(seal.reload_metadata(init.metadata)).unwrap_err(),
        CoreError::Conflict(_)
    ));
}

#[test]
fn reload_metadata_rejects_stale_generation_and_invalid_shape_preserving_progress() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x41));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Advance to generation 2 and submit 1 pending share.
    let rekey = block_on(seal.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    block_on(seal.commit_rekey_metadata(rekey.metadata.clone())).unwrap();
    block_on(seal.submit_unseal_share(rekey.shares[0].clone())).unwrap();
    assert_eq!(seal.progress(), 1);

    // Stale generation reload must fail with Conflict and keep pending share intact.
    assert!(matches!(
        block_on(seal.reload_metadata(init.metadata)).unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(seal.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(seal.progress(), 1);

    // Empty auto_seal_key_id or seal_type must be rejected without clearing pending share.
    let mut empty_kid = rekey.metadata.clone();
    empty_kid.auto_seal_key_id = Some(String::new());
    assert!(matches!(
        block_on(seal.reload_metadata(empty_kid)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    assert_eq!(seal.progress(), 1);

    let mut empty_seal_type = rekey.metadata.clone();
    empty_seal_type.seal_type = String::new();
    assert!(matches!(
        block_on(seal.reload_metadata(empty_seal_type)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    assert_eq!(seal.progress(), 1);
}

#[test]
fn concurrent_seal_during_auto_unseal_returns_conflict_and_stays_sealed() {
    struct GatedWrapper {
        inner: MockWrapper,
        release_unwrap: Arc<AtomicBool>,
    }

    struct GateFuture<F> {
        release: Arc<AtomicBool>,
        fut: Option<F>,
    }

    impl<F: Future + Unpin> Future for GateFuture<F> {
        type Output = F::Output;

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if !self.release.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            let fut = self.fut.as_mut().expect("future present");
            std::pin::Pin::new(fut).poll(cx)
        }
    }

    #[async_trait]
    impl RootKeyWrapper for GatedWrapper {
        fn seal_type(&self) -> &'static str {
            self.inner.seal_type()
        }

        fn key_id(&self) -> &str {
            self.inner.key_id()
        }

        async fn wrap(
            &self,
            plaintext: &SecretBytes,
            aad: &[u8],
        ) -> Result<WrappedKeyBlob, CoreError> {
            self.inner.wrap(plaintext, aad).await
        }

        async fn unwrap(
            &self,
            blob: &WrappedKeyBlob,
            aad: &[u8],
        ) -> Result<SecretBytes, CoreError> {
            let result = self.inner.unwrap(blob, aad).await;
            GateFuture {
                release: Arc::clone(&self.release_unwrap),
                fut: Some(Box::pin(async move { result })),
            }
            .await
        }
    }

    let release_unwrap = Arc::new(AtomicBool::new(true));
    let wrapper = Arc::new(GatedWrapper {
        inner: MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x67),
        release_unwrap: Arc::clone(&release_unwrap),
    });
    let seal = AutoSeal::new_uninitialized(Some(wrapper));
    block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Suspend auto_unseal() while awaiting wrapper.unwrap(), call seal(), then resume unwrap.
    release_unwrap.store(false, Ordering::SeqCst);
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(seal.auto_unseal());
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

    block_on(seal.seal()).unwrap();
    release_unwrap.store(true, Ordering::SeqCst);
    let res = match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("gated auto_unseal did not resolve after release"),
    };
    assert!(matches!(res, Err(CoreError::Conflict(_))), "got {res:?}");
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()).unwrap_err(), CoreError::Sealed);
}

#[test]
fn initialize_checks_already_initialized_before_validating_config() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x19));
    let seal = AutoSeal::new_uninitialized(Some(wrapper));
    block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    let err = block_on(seal.initialize(SealInitConfig {
        threshold: 0,
        shares: 0,
    }))
    .unwrap_err();
    assert_eq!(err, CoreError::AlreadyInitialized);
}

#[test]
fn commit_rekey_metadata_rejects_seal_type_change() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x2B));
    let seal = AutoSeal::new_uninitialized(Some(wrapper));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    let migrated = block_on(seal.prepare_seal_migration(&init.shares[..2], SealMigrationTarget::Shamir))
        .unwrap();
    let err = block_on(seal.commit_rekey_metadata(migrated)).unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
    assert_eq!(seal.metadata(), Some(init.metadata));
}

#[test]
fn migrate_legacy_v01_wrapped_rk_none_to_auto_preserves_shares_and_auto_unseal() {
    use vault_crypto::{kdf, shamir};

    let legacy_rk = SecretBytes::from_slice(&[0x5A; 32]);
    let legacy_shares = shamir::split_secret(&legacy_rk, 2, 3).unwrap();
    let canary_key = kdf::derive_seal_canary_key(&legacy_rk).unwrap();
    let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes()).unwrap();
    let nonce = [0x12u8; 12];
    let canary_ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), b"vault:v1:canary-ok".as_ref())
        .unwrap();

    let legacy_meta = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext,
        canary_nonce: nonce.to_vec(),
        generation: 1,
        wrapped_rk: None,
        wrapped_rk_nonce: None,
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: time::OffsetDateTime::UNIX_EPOCH,
    };

    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x91));
    let seal = AutoSeal::new_sealed(legacy_meta, Some(wrapper));
    let auto_meta =
        block_on(seal.prepare_seal_migration(&legacy_shares[..2], SealMigrationTarget::Auto))
            .unwrap();
    assert_eq!(auto_meta.generation, 2);
    assert_eq!(auto_meta.seal_type, "pkcs11_uds");
    assert!(auto_meta.wrapped_rk.is_some());
    assert!(auto_meta.wrapped_rk_nonce.is_some());
    assert!(auto_meta.auto_seal_ciphertext.is_some());

    block_on(seal.commit_seal_migration(auto_meta)).unwrap();

    // Auto-unseal recovers the original legacy RK.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.root_key()).unwrap(), legacy_rk);

    // Original Shamir shares continue to unseal cleanly after sealing.
    block_on(seal.seal()).unwrap();
    block_on(seal.submit_unseal_share(legacy_shares[1].clone())).unwrap();
    let done = block_on(seal.submit_unseal_share(legacy_shares[2].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), legacy_rk);
}

#[test]
fn redacted_debug_omits_secret_and_ciphertext_bytes() {
    let blob = WrappedKeyBlob {
        seal_type: "pkcs11_uds".to_string(),
        key_id: "wrap-key-1".to_string(),
        mechanism: "aes-gcm".to_string(),
        ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let blob_debug = format!("{blob:?}");
    assert!(blob_debug.contains("REDACTED"), "got {blob_debug}");
    assert!(!blob_debug.contains("222"));
    assert!(!blob_debug.contains("173"));
    assert!(!blob_debug.contains("deadbeef"));

    let meta = SealMetadata {
        seal_type: "pkcs11_uds".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0xCA, 0xFE],
        canary_nonce: vec![0xBA, 0xBE],
        generation: 1,
        wrapped_rk: Some(vec![0x12, 0x34, 0x56]),
        wrapped_rk_nonce: Some(vec![0x78, 0x9A]),
        auto_seal_ciphertext: Some(vec![0xFE, 0xED, 0xFA, 0xCE]),
        auto_seal_key_id: Some("wrap-key-1".to_string()),
        auto_seal_mechanism: Some("aes-gcm".to_string()),
        created_at: time::OffsetDateTime::UNIX_EPOCH,
    };
    let meta_debug = format!("{meta:?}");
    for needle in ["202", "254", "186", "190", "18", "52", "86", "120", "154", "254", "237", "250", "206"] {
        assert!(
            !meta_debug.contains(&format!("{needle},")) && !meta_debug.contains(&format!("[{needle}")),
            "leaked byte {needle} in {meta_debug}"
        );
    }
    assert_eq!(meta_debug.matches("REDACTED").count(), 5, "got {meta_debug}");
    assert!(meta_debug.contains("wrap-key-1"));
    assert!(meta_debug.contains("aes-gcm"));
}

#[test]
fn sync_metadata_uninitialized_transitions_to_sealed_and_returns_uninitialized() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x31));
    let origin = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(origin.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Invalid metadata while Uninitialized fails without mutating phase.
    let peer = AutoSeal::new_uninitialized(Some(wrapper));
    let mut bad_meta = init.metadata.clone();
    bad_meta.seal_type = String::new();
    assert!(matches!(
        block_on(peer.sync_metadata(bad_meta)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    assert_eq!(block_on(peer.state()), SealState::Uninitialized);
    assert_eq!(peer.metadata(), None);

    // Valid metadata transitions Uninitialized -> Sealed and returns Uninitialized.
    let prev = block_on(peer.sync_metadata(init.metadata.clone())).unwrap();
    assert_eq!(prev, SealState::Uninitialized);
    assert_eq!(block_on(peer.state()), SealState::Sealed);
    assert_eq!(peer.metadata(), Some(init.metadata));
    block_on(peer.auto_unseal()).unwrap();
    assert_eq!(block_on(peer.root_key()).unwrap(), init.bootstrap_root_key);

    // ShamirSeal directly: transitions Uninitialized -> Sealed and accepts legacy wrapped_rk: None.
    use vault_crypto::{kdf, shamir};
    let legacy_rk = SecretBytes::from_slice(&[0x4D; 32]);
    let legacy_shares = shamir::split_secret(&legacy_rk, 2, 3).unwrap();
    let canary_key = kdf::derive_seal_canary_key(&legacy_rk).unwrap();
    let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes()).unwrap();
    let nonce = [0x24u8; 12];
    let canary_ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), b"vault:v1:canary-ok".as_ref())
        .unwrap();
    let legacy_meta = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext,
        canary_nonce: nonce.to_vec(),
        generation: 1,
        wrapped_rk: None,
        wrapped_rk_nonce: None,
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: time::OffsetDateTime::UNIX_EPOCH,
    };

    let shamir_peer = ShamirSeal::new_uninitialized();
    let prev = block_on(shamir_peer.sync_metadata(legacy_meta.clone())).unwrap();
    assert_eq!(prev, SealState::Uninitialized);
    assert_eq!(block_on(shamir_peer.state()), SealState::Sealed);
    assert_eq!(shamir_peer.metadata(), Some(legacy_meta));
    block_on(shamir_peer.submit_unseal_share(legacy_shares[0].clone())).unwrap();
    let done = block_on(shamir_peer.submit_unseal_share(legacy_shares[1].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(shamir_peer.root_key()).unwrap(), legacy_rk);
}

#[test]
fn sync_metadata_sealed_updates_monotonic_clears_shares_and_rejects_regression() {
    let wrapper = Arc::new(MockWrapper::new("pkcs11_uds", "wrap-key-1", 0x44));
    let seal = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();

    // Submit 1 pending share against generation 1.
    block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(seal.progress(), 1);

    // Syncing identical metadata keeps pending share intact.
    assert_eq!(
        block_on(seal.sync_metadata(init.metadata.clone())).unwrap(),
        SealState::Sealed
    );
    assert_eq!(seal.progress(), 1);

    // Higher generation clears pending shares and replaces metadata.
    let peer = AutoSeal::new_sealed(init.metadata.clone(), Some(wrapper));
    let rekey = block_on(peer.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_eq!(
        block_on(seal.sync_metadata(rekey.metadata.clone())).unwrap(),
        SealState::Sealed
    );
    assert_eq!(seal.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(seal.progress(), 0);

    // Submit 1 pending share against generation 2.
    block_on(seal.submit_unseal_share(rekey.shares[0].clone())).unwrap();
    assert_eq!(seal.progress(), 1);

    // Stale generation regression is rejected without clearing progress or mutating metadata.
    assert!(matches!(
        block_on(seal.sync_metadata(init.metadata)).unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(seal.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(seal.progress(), 1);

    // Invalid metadata is rejected without clearing progress or mutating metadata.
    let mut bad_meta = rekey.metadata.clone();
    bad_meta.auto_seal_key_id = Some(String::new());
    assert!(matches!(
        block_on(seal.sync_metadata(bad_meta)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    assert_eq!(seal.metadata(), Some(rekey.metadata));
    assert_eq!(seal.progress(), 1);
}

#[test]
fn sync_metadata_unsealed_idempotent_same_gen_and_rejects_same_gen_diff() {
    let wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x52));
    let seal = AutoSeal::new_uninitialized(Some(wrapper));
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Unsealed);

    // Identical same-generation metadata is idempotent.
    assert_eq!(
        block_on(seal.sync_metadata(init.metadata.clone())).unwrap(),
        SealState::Unsealed
    );
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
    assert_eq!(seal.metadata(), Some(init.metadata.clone()));

    // Differing same-generation metadata is rejected with Conflict and preserves RK/metadata.
    let mut differing = init.metadata.clone();
    differing.auto_seal_key_id = Some("other-key-id".to_string());
    assert!(matches!(
        block_on(seal.sync_metadata(differing)).unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
    assert_eq!(seal.metadata(), Some(init.metadata));
}

#[test]
fn sync_metadata_unsealed_higher_gen_verifies_canary_and_preserves_rk() {
    let wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x63));
    let peer1 = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init = block_on(peer1.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    block_on(peer1.auto_unseal()).unwrap();
    let rk_before = block_on(peer1.root_key()).unwrap();
    assert_eq!(rk_before, init.bootstrap_root_key);

    // Peer2 performs a rekey (gen 2, http_kms) and a migration (gen 3, shamir).
    let peer2 = AutoSeal::new_sealed(init.metadata.clone(), Some(wrapper));
    let rekey = block_on(peer2.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 3,
            shares: 4,
        },
    ))
    .unwrap();
    block_on(peer2.commit_rekey_metadata(rekey.metadata.clone())).unwrap();

    let prev = block_on(peer1.sync_metadata(rekey.metadata.clone())).unwrap();
    assert_eq!(prev, SealState::Unsealed);
    assert_eq!(block_on(peer1.state()), SealState::Unsealed);
    assert_eq!(block_on(peer1.root_key()).unwrap(), rk_before);
    assert_eq!(peer1.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(peer1.metadata().unwrap().generation, 2);
    assert_eq!(peer1.metadata().unwrap().seal_type, "http_kms");

    // Stale generation regression while Unsealed is rejected.
    assert!(matches!(
        block_on(peer1.sync_metadata(init.metadata)).unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(peer1.metadata(), Some(rekey.metadata.clone()));

    // Migration to shamir at gen 3 updates seal_type live while preserving RK.
    let shamir_meta = block_on(
        peer2.prepare_seal_migration(&rekey.shares[..3], SealMigrationTarget::Shamir),
    )
    .unwrap();
    assert_eq!(
        block_on(peer1.sync_metadata(shamir_meta.clone())).unwrap(),
        SealState::Unsealed
    );
    assert_eq!(block_on(peer1.state()), SealState::Unsealed);
    assert_eq!(block_on(peer1.root_key()).unwrap(), rk_before);
    assert_eq!(peer1.metadata(), Some(shamir_meta));

    // ShamirSeal directly: higher-gen rekey sync verifies canary and preserves RK.
    let s1 = ShamirSeal::new_uninitialized();
    let s_init = block_on(s1.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    block_on(s1.submit_unseal_share(s_init.shares[0].clone())).unwrap();
    block_on(s1.submit_unseal_share(s_init.shares[1].clone())).unwrap();
    let s_rk = block_on(s1.root_key()).unwrap();
    let s2 = ShamirSeal::new_sealed(s_init.metadata);
    let s_rekey = block_on(s2.prepare_rekey(
        &s_init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_eq!(
        block_on(s1.sync_metadata(s_rekey.metadata.clone())).unwrap(),
        SealState::Unsealed
    );
    assert_eq!(block_on(s1.root_key()).unwrap(), s_rk);
    assert_eq!(s1.metadata(), Some(s_rekey.metadata));
}

#[test]
fn sync_metadata_unsealed_rejects_foreign_canary_leaving_rk_and_metadata_unchanged() {
    let wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x74));
    let node1 = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let init1 = block_on(node1.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    block_on(node1.auto_unseal()).unwrap();
    let rk1 = block_on(node1.root_key()).unwrap();

    // Independent foreign cluster with a different RK rekeyed to generation 2.
    let foreign = AutoSeal::new_uninitialized(Some(wrapper));
    let foreign_init = block_on(foreign.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    let foreign_rekey = block_on(foreign.prepare_rekey(
        &foreign_init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_ne!(foreign_rekey.bootstrap_root_key, rk1);
    assert_eq!(foreign_rekey.metadata.generation, 2);

    // Syncing higher-gen foreign metadata must fail closed on canary verification.
    let err = block_on(node1.sync_metadata(foreign_rekey.metadata)).unwrap_err();
    assert_eq!(err, CoreError::CanaryMismatch);
    assert_eq!(block_on(node1.state()), SealState::Unsealed);
    assert_eq!(block_on(node1.root_key()).unwrap(), rk1);
    assert_eq!(node1.metadata(), Some(init1.metadata.clone()));

    // Corrupt canary on a higher-gen ShamirSeal metadata also fails closed without mutating RK.
    let s1 = ShamirSeal::new_uninitialized();
    let s_init = block_on(s1.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    block_on(s1.submit_unseal_share(s_init.shares[0].clone())).unwrap();
    block_on(s1.submit_unseal_share(s_init.shares[1].clone())).unwrap();
    let s_rk = block_on(s1.root_key()).unwrap();
    let mut bad_gen2 = s_init.metadata.clone();
    bad_gen2.generation = 2;
    bad_gen2.canary_ciphertext[0] ^= 0xFF;
    assert_eq!(
        block_on(s1.sync_metadata(bad_gen2)).unwrap_err(),
        CoreError::CanaryMismatch
    );
    assert_eq!(block_on(s1.state()), SealState::Unsealed);
    assert_eq!(block_on(s1.root_key()).unwrap(), s_rk);
    assert_eq!(s1.metadata(), Some(s_init.metadata));
}

#[test]
fn sync_metadata_tolerates_microsecond_truncated_created_at_and_emits_micros() {
    let wrapper = Arc::new(MockWrapper::new("http_kms", "kms-key-1", 0x85));
    let auto_origin = AutoSeal::new_uninitialized(Some(wrapper.clone()));
    let auto_init = block_on(auto_origin.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    assert_eq!(auto_init.metadata.created_at.nanosecond() % 1_000, 0);

    let auto_rekey = block_on(auto_origin.prepare_rekey(
        &auto_init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_eq!(auto_rekey.metadata.created_at.nanosecond() % 1_000, 0);

    let auto_migrated = block_on(
        auto_origin.prepare_seal_migration(&auto_init.shares[..2], SealMigrationTarget::Shamir),
    )
    .unwrap();
    assert_eq!(auto_migrated.created_at.nanosecond() % 1_000, 0);

    let shamir_origin = ShamirSeal::new_uninitialized();
    let shamir_init = block_on(shamir_origin.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    assert_eq!(shamir_init.metadata.created_at.nanosecond() % 1_000, 0);

    let shamir_rekey = block_on(shamir_origin.prepare_rekey(
        &shamir_init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_eq!(shamir_rekey.metadata.created_at.nanosecond() % 1_000, 0);

    // Simulate legacy/in-memory metadata carrying sub-microsecond precision that Postgres truncates.
    let sub_micro_ts =
        time::OffsetDateTime::from_unix_timestamp_nanos(1_766_200_000_123_456_789).unwrap();
    let micro_ts =
        time::OffsetDateTime::from_unix_timestamp_nanos(1_766_200_000_123_456_000).unwrap();
    let next_micro_ts =
        time::OffsetDateTime::from_unix_timestamp_nanos(1_766_200_000_123_457_000).unwrap();

    let mut sub_micro_meta = auto_init.metadata.clone();
    sub_micro_meta.created_at = sub_micro_ts;
    let mut pg_roundtripped = sub_micro_meta.clone();
    pg_roundtripped.created_at = micro_ts;

    let seal = AutoSeal::new_sealed(sub_micro_meta.clone(), Some(wrapper));
    block_on(seal.submit_unseal_share(auto_init.shares[0].clone())).unwrap();
    assert_eq!(seal.progress(), 1);

    // Sealed: microsecond-truncated created_at must NOT clear pending shares.
    block_on(seal.reload_metadata(pg_roundtripped.clone())).unwrap();
    assert_eq!(seal.progress(), 1);
    assert_eq!(
        block_on(seal.sync_metadata(pg_roundtripped.clone())).unwrap(),
        SealState::Sealed
    );
    assert_eq!(seal.progress(), 1);

    // Unsealed: microsecond-truncated created_at must stay idempotent without Conflict.
    block_on(seal.auto_unseal()).unwrap();
    assert_eq!(
        block_on(seal.sync_metadata(pg_roundtripped)).unwrap(),
        SealState::Unsealed
    );
    assert_eq!(
        block_on(seal.root_key()).unwrap(),
        auto_init.bootstrap_root_key
    );

    // A full-microsecond difference at the same generation must still fail with Conflict.
    let mut diff_micro = sub_micro_meta.clone();
    diff_micro.created_at = next_micro_ts;
    assert!(matches!(
        block_on(seal.sync_metadata(diff_micro)).unwrap_err(),
        CoreError::Conflict(_)
    ));

    // Invalid canary_nonce and wrapped_rk_nonce lengths are rejected by validate_metadata_invariants.
    let mut bad_canary_nonce = sub_micro_meta.clone();
    bad_canary_nonce.canary_nonce = vec![0xAA; 11];
    assert!(matches!(
        block_on(seal.sync_metadata(bad_canary_nonce)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));

    let mut bad_wrap_nonce = sub_micro_meta;
    bad_wrap_nonce.wrapped_rk_nonce = Some(vec![0xBB; 11]);
    assert!(matches!(
        block_on(seal.sync_metadata(bad_wrap_nonce)).unwrap_err(),
        CoreError::InvalidInput(_)
    ));
}
