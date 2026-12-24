use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use sha2::{Digest, Sha256};
use vault_audit::verify_events;
use vault_auth::TokenAuthenticator;
use vault_core::{
    Action, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditSink, AuthMethod, AuthRequest,
    Authenticator, BoxStream, ChainStatus, CipherAlgorithm, Clock, CoreError, Effect,
    InvalidationEvent, KeySpec, KeyState, KeyUsageFlags, KeyVersion, Namespace, Pagination, Policy,
    PolicyBinding, PolicyRule, Principal, PurgeCandidate, RootKeyWrapper, RotationCandidate,
    RotationPolicy, Seal, SealMetadata, SealMigrationTarget, SealState, SecretBytes,
    ServiceTokenMetadata, ServiceTokenRecord, StorageBackend, SubjectType, VersionState,
    WrappedKeyBlob,
};
use vault_core::types::{SealInitConfig, SealInitOutput, UnsealProgress};
use vault_crypto::{
    derive_namespace_kek, encode_hex_32, wrap_dek, AutoSeal, CipherRegistry, ShamirSeal,
};
use vault_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    GenerateDataKeyRequest, InitRequest, KeyCache, RekeyInitRequest, RekeyUpdateRequest,
    RequestContext, RewrapRequest, ServiceConfig, UpdateKeySpecPolicyRequest, ValidatePolicyRequest,
    VaultMetrics, VaultService,
};
use vault_storage::InMemoryStorage;
use uuid::Uuid;

struct MockClock {
    now: RwLock<OffsetDateTime>,
}

impl MockClock {
    fn new(now: OffsetDateTime) -> Self {
        Self {
            now: RwLock::new(now),
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.write().unwrap();
        *guard += delta;
    }
}

impl Clock for MockClock {
    fn now(&self) -> OffsetDateTime {
        *self.now.read().unwrap()
    }
}

struct FaultableAuditSink {
    fail: AtomicBool,
    events: RwLock<Vec<AuditEvent>>,
}

impl FaultableAuditSink {
    fn new() -> Self {
        Self {
            fail: AtomicBool::new(false),
            events: RwLock::new(Vec::new()),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    fn events(&self) -> Vec<AuditEvent> {
        self.events.read().unwrap().clone()
    }
}

#[async_trait]
impl AuditSink for FaultableAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(CoreError::AuditUnavailable("injected audit failure".into()));
        }
        self.events.write().unwrap().push(event.clone());
        Ok(())
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let events = self.events.read().unwrap();
        let last = events
            .iter()
            .rev()
            .find(|e| e.node_id == node_id && e.chain_status == ChainStatus::Signed);
        let Some(event) = last else {
            return Ok(None);
        };
        let hash = vault_crypto::decode_hex_32(&event.event_hash)?;
        Ok(Some((event.seq, hash)))
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        let events = self.events.read().unwrap();
        let filtered: Vec<AuditEvent> = events
            .iter()
            .filter(|e| q.namespace_id.is_none_or(|ns| e.namespace_id == Some(ns)))
            .filter(|e| q.action.as_deref().is_none_or(|a| e.action == a))
            .filter(|e| {
                q.key_spec
                    .as_deref()
                    .is_none_or(|k| e.resource_key_spec.as_deref() == Some(k))
            })
            .filter(|e| q.from.is_none_or(|f| e.timestamp >= f))
            .filter(|e| q.to.is_none_or(|t| e.timestamp <= t))
            .cloned()
            .collect();
        let total = filtered.len() as u64;
        let offset = q.offset as usize;
        let limit = q.limit as usize;
        let page = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();
        Ok(AuditPage {
            events: page,
            total,
            offset: q.offset,
            limit: q.limit,
        })
    }
}

struct Harness {
    service: VaultService,
    storage: Arc<InMemoryStorage>,
    seal: Arc<ShamirSeal>,
    audit: Arc<FaultableAuditSink>,
    clock: Arc<MockClock>,
    auth: TokenAuthenticator,
}

fn start_time() -> OffsetDateTime {
    time::macros::datetime!(2026-12-20 00:00:00.123456789 UTC)
}

fn make_harness() -> Harness {
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(ShamirSeal::new_uninitialized());
    let ciphers = Arc::new(CipherRegistry::new_default());
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let config = ServiceConfig {
        node_id: "node-test-1".into(),
        enable_scheduler: false,
        ..ServiceConfig::default()
    };
    let service = VaultService::new(
        config,
        storage.clone(),
        seal.clone(),
        ciphers,
        audit.clone(),
        clock.clone(),
    );
    let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock.clone());
    Harness {
        service,
        storage,
        seal,
        audit,
        clock,
        auth,
    }
}

fn ctx(principal: Principal, req_id: &str) -> RequestContext {
    RequestContext {
        principal,
        request_id: req_id.into(),
        client_addr: Some("127.0.0.1".into()),
    }
}

async fn init_and_unseal(h: &Harness) -> (Vec<SecretBytes>, Principal) {
    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert_eq!(init.shares.len(), 3);
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    let p1 = h.service.unseal(init.shares[0].clone()).await.unwrap();
    assert!(p1.sealed);
    assert_eq!(p1.progress, 1);

    let p2 = h.service.unseal(init.shares[1].clone()).await.unwrap();
    assert!(!p2.sealed);
    assert_eq!(p2.progress, 2);

    let principal = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("bootstrap principal");
    (init.shares, principal)
}

fn default_key_req(ns: &str, name: &str) -> CreateKeySpecRequest {
    CreateKeySpecRequest {
        namespace: ns.into(),
        name: name.into(),
        algorithm: CipherAlgorithm::HkdfAes256Gcm,
        ff1_format: None,
        allowed_ops: KeyUsageFlags::ALL,
        require_aad: false,
        max_payload_bytes: 65_536,
        rotation_policy: RotationPolicy::default(),
    }
}

#[tokio::test]
async fn full_lifecycle_init_unseal_encrypt_decrypt_rewrap_datakey_seal() {
    let h = make_harness();
    assert_eq!(h.service.seal_status().await.state, SealState::Uninitialized);
    assert!(h.service.audit_pubkey().await.is_none());

    let (_shares, admin) = init_and_unseal(&h).await;
    assert_eq!(h.service.health().await.seal_state, SealState::Unsealed);
    let pubkey = h.service.audit_pubkey().await.expect("audit pubkey");

    let ns = h
        .service
        .create_namespace(&ctx(admin.clone(), "r-ns"), "payments".into())
        .await
        .unwrap();
    assert_eq!(ns.name, "payments");
    assert_eq!(
        h.service.list_namespaces(&ctx(admin.clone(), "r-lns")).await.unwrap().len(),
        2
    );
    assert_eq!(
        h.service
            .get_namespace(&ctx(admin.clone(), "r-gns"), "payments".into())
            .await
            .unwrap()
            .id,
        ns.id
    );

    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r-ck"), default_key_req("payments", "card-pan"))
        .await
        .unwrap();
    assert_eq!(spec.current_version, 1);

    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-enc"),
            EncryptRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                plaintext: SecretBytes::from_slice(b"4111-1111-1111-1111"),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(enc.key_version, 1);

    let dec = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r-dec"),
            DecryptRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                ciphertext: enc.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.plaintext.as_bytes(), b"4111-1111-1111-1111");
    assert_eq!(dec.key_version, 1);

    // Explicit mismatched key_version rejected.
    let mismatch = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r-mis"),
            DecryptRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                ciphertext: enc.ciphertext.clone(),
                aad: None,
                key_version: Some(9),
            },
        )
        .await;
    assert!(matches!(mismatch, Err(CoreError::InvalidInput(_))));

    let rotated = h
        .service
        .rotate_key_spec(&ctx(admin.clone(), "r-rot"), "payments".into(), "card-pan".into())
        .await
        .unwrap();
    assert_eq!(rotated.current_version, 2);

    let rw = h
        .service
        .rewrap(
            &ctx(admin.clone(), "r-rw"),
            RewrapRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                ciphertext: enc.ciphertext,
                aad: None,
                key_version: Some(1),
            },
        )
        .await
        .unwrap();
    assert_eq!(rw.key_version, 2);

    let dec2 = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r-dec2"),
            DecryptRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                ciphertext: rw.ciphertext,
                aad: None,
                key_version: Some(2),
            },
        )
        .await
        .unwrap();
    assert_eq!(dec2.plaintext.as_bytes(), b"4111-1111-1111-1111");

    // Envelope data key generation (with and without plaintext).
    let dk = h
        .service
        .generate_data_key(
            &ctx(admin.clone(), "r-gdk"),
            GenerateDataKeyRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                aad: None,
                return_plaintext: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(dk.key_version, 2);
    let dk_plain = dk.plaintext.expect("plaintext requested");
    assert_eq!(dk_plain.len(), 32);

    let dk_no_plain = h
        .service
        .generate_data_key(
            &ctx(admin.clone(), "r-gdk2"),
            GenerateDataKeyRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                aad: None,
                return_plaintext: false,
            },
        )
        .await
        .unwrap();
    assert!(dk_no_plain.plaintext.is_none());

    let unwrapped_dk = h
        .service
        .decrypt_data_key(
            &ctx(admin.clone(), "r-ddk"),
            DecryptDataKeyRequest {
                namespace: "payments".into(),
                key_spec: "card-pan".into(),
                wrapped_key: dk.wrapped_key,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(unwrapped_dk.plaintext, dk_plain);

    // Seal
    let seal_resp = h.service.seal(&ctx(admin, "r-seal")).await.unwrap();
    assert!(seal_resp.sealed);
    assert!(seal_resp.audit_warning.is_none());
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    // Verify full audit chain offline.
    let report = verify_events(&h.audit.events(), &pubkey).unwrap();
    assert!(report.unsealed_pending_events >= 2);
    assert!(report.signed_events >= 10);
}

#[tokio::test]
async fn sealed_and_uninitialized_reject_all_data_and_control_ops() {
    let h = make_harness();
    let fake_admin = Principal {
        id: "admin".into(),
        auth_method: AuthMethod::ScopedToken,
        namespace_scope: None,
        allowed_namespaces: vec!["*".into()],
        roles: vec![],
        direct_policy_ids: vec![],
    };

    // Uninitialized
    assert_eq!(
        h.service
            .create_namespace(&ctx(fake_admin.clone(), "u1"), "ns1".into())
            .await,
        Err(CoreError::Uninitialized)
    );
    assert_eq!(
        h.service
            .encrypt(
                &ctx(fake_admin.clone(), "u2"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    plaintext: SecretBytes::from_slice(b"hi"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::Uninitialized)
    );
    assert_eq!(
        h.service
            .decrypt(
                &ctx(fake_admin.clone(), "u3"),
                DecryptRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    ciphertext: vec![1, 2, 3],
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::Uninitialized)
    );
    assert_eq!(
        h.service
            .generate_data_key(
                &ctx(fake_admin.clone(), "u4"),
                GenerateDataKeyRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    aad: None,
                    return_plaintext: true,
                },
            )
            .await,
        Err(CoreError::Uninitialized)
    );
    assert_eq!(
        h.service
            .create_policy(
                &ctx(fake_admin.clone(), "u5"),
                CreatePolicyRequest {
                    namespace: "default".into(),
                    name: "p1".into(),
                    rules: vec![],
                },
            )
            .await,
        Err(CoreError::Uninitialized)
    );
    assert_eq!(
        h.service
            .query_audit(&ctx(fake_admin.clone(), "u6"), None, AuditQuery::default())
            .await,
        Err(CoreError::Uninitialized)
    );

    // Initialize (starts Sealed)
    let _init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    assert_eq!(
        h.service
            .create_namespace(&ctx(fake_admin.clone(), "s1"), "ns1".into())
            .await,
        Err(CoreError::Sealed)
    );
    assert_eq!(
        h.service
            .create_key_spec(&ctx(fake_admin.clone(), "s2"), default_key_req("default", "k1"))
            .await,
        Err(CoreError::Sealed)
    );
    assert_eq!(
        h.service
            .encrypt(
                &ctx(fake_admin.clone(), "s3"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    plaintext: SecretBytes::from_slice(b"hi"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::Sealed)
    );
    assert_eq!(
        h.service
            .rewrap(
                &ctx(fake_admin.clone(), "s4"),
                RewrapRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    ciphertext: vec![1, 2, 3],
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::Sealed)
    );
    assert_eq!(
        h.service
            .decrypt_data_key(
                &ctx(fake_admin.clone(), "s5"),
                DecryptDataKeyRequest {
                    namespace: "default".into(),
                    key_spec: "k1".into(),
                    wrapped_key: vec![1, 2, 3],
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::Sealed)
    );
    assert_eq!(
        h.service
            .list_tokens(&ctx(fake_admin, "s6"), "default".into())
            .await,
        Err(CoreError::Sealed)
    );
}

#[tokio::test]
async fn fail_closed_audit_returns_audit_unavailable_and_leaks_no_data() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "k1"))
        .await
        .unwrap();

    let good_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"secret-value"),
                aad: None,
            },
        )
        .await
        .unwrap();

    let events_before = h.audit.events().len();
    h.audit.set_fail(true);

    let enc_err = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r3"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"new-secret"),
                aad: None,
            },
        )
        .await;
    assert!(matches!(enc_err, Err(CoreError::AuditUnavailable(_))));

    let dec_err = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r4"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                ciphertext: good_ct.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await;
    assert!(matches!(dec_err, Err(CoreError::AuditUnavailable(_))));
    assert_eq!(h.audit.events().len(), events_before);

    // Recover audit sink -> chain must remain strictly contiguous and valid.
    h.audit.set_fail(false);
    h.service
        .encrypt(
            &ctx(admin, "r5"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"after-recovery"),
                aad: None,
            },
        )
        .await
        .unwrap();

    let pubkey = h.service.audit_pubkey().await.unwrap();
    verify_events(&h.audit.events(), &pubkey).unwrap();
}

#[tokio::test]
async fn emergency_seal_succeeds_and_zeroizes_even_when_audit_sink_down() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "k1"))
        .await
        .unwrap();
    // Populate DEK and NS_KEK caches.
    h.service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"warm-cache"),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert!(!h.service.cache().is_empty());

    h.audit.set_fail(true);
    let resp = h.service.seal(&ctx(admin.clone(), "r-seal")).await.unwrap();
    assert!(resp.sealed);
    assert!(resp.audit_warning.is_some());
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);
    assert_eq!(h.seal.root_key().await, Err(CoreError::Sealed));
    assert!(h.service.cache().is_empty());

    // System shutdown helper is also fail-safe when audit sink is down.
    let shutdown_resp = h.service.system_seal_on_shutdown().await;
    assert!(shutdown_resp.sealed);
    assert!(shutdown_resp.audit_warning.is_some());
}

#[tokio::test]
async fn payload_boundary_zero_exact_and_plus_one() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let mut req = default_key_req("default", "bounded-key");
    req.max_payload_bytes = 32;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), req)
        .await
        .unwrap();

    // 0 bytes allowed
    let enc0 = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "bounded-key".into(),
                plaintext: SecretBytes::new(vec![]),
                aad: None,
            },
        )
        .await
        .unwrap();
    let dec0 = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r3"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "bounded-key".into(),
                ciphertext: enc0.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert!(dec0.plaintext.is_empty());

    // Exact max_payload_bytes (32) allowed
    let payload_exact = vec![0xAB; 32];
    let enc32 = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r4"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "bounded-key".into(),
                plaintext: SecretBytes::from_slice(&payload_exact),
                aad: None,
            },
        )
        .await
        .unwrap();
    let dec32 = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r5"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "bounded-key".into(),
                ciphertext: enc32.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec32.plaintext.as_bytes(), payload_exact.as_slice());

    // max_payload_bytes + 1 (33) rejected with PayloadTooLarge
    let err = h
        .service
        .encrypt(
            &ctx(admin, "r6"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "bounded-key".into(),
                plaintext: SecretBytes::from_slice(&[0xCD; 33]),
                aad: None,
            },
        )
        .await;
    assert_eq!(
        err,
        Err(CoreError::PayloadTooLarge {
            max: 32,
            actual: 33
        })
    );
}

#[tokio::test]
async fn min_rotation_interval_enforced_at_creation() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    // auto_rotate without interval_secs rejected
    let mut missing = default_key_req("default", "rot-missing");
    missing.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: None,
        next_rotation_at: None,
    };
    assert!(matches!(
        h.service.create_key_spec(&ctx(admin.clone(), "r1"), missing).await,
        Err(CoreError::InvalidInput(_))
    ));

    // Below min_rotation_interval_secs (3600) rejected
    let mut too_short = default_key_req("default", "rot-short");
    too_short.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: Some(3_599),
        next_rotation_at: None,
    };
    assert!(matches!(
        h.service.create_key_spec(&ctx(admin.clone(), "r2"), too_short).await,
        Err(CoreError::InvalidInput(_))
    ));

    // Exact minimum accepted
    let mut ok = default_key_req("default", "rot-ok");
    ok.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: Some(3_600),
        next_rotation_at: None,
    };
    let created = h
        .service
        .create_key_spec(&ctx(admin, "r3"), ok)
        .await
        .unwrap();
    assert!(created.rotation_policy.next_rotation_at.is_some());
}

#[tokio::test]
async fn mock_clock_scheduled_rotation_advances_version_and_rewraps() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    let mut req = default_key_req("default", "auto-key");
    req.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: Some(3_600),
        next_rotation_at: None,
    };
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), req)
        .await
        .unwrap();

    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "auto-key".into(),
                plaintext: SecretBytes::from_slice(b"rotate-me"),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(enc.key_version, 1);

    let scheduler = h.service.scheduler();
    assert_eq!(scheduler.tick_once().await.unwrap(), 0);

    h.clock.advance(Duration::seconds(3_600));
    assert_eq!(scheduler.tick_once().await.unwrap(), 1);

    let spec = h
        .service
        .get_key_spec(&ctx(admin.clone(), "r3"), "default".into(), "auto-key".into())
        .await
        .unwrap();
    assert_eq!(spec.current_version, 2);

    let rw = h
        .service
        .rewrap(
            &ctx(admin.clone(), "r4"),
            RewrapRequest {
                namespace: "default".into(),
                key_spec: "auto-key".into(),
                ciphertext: enc.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(rw.key_version, 2);

    let dec = h
        .service
        .decrypt(
            &ctx(admin, "r5"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "auto-key".into(),
                ciphertext: rw.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.plaintext.as_bytes(), b"rotate-me");
}

#[tokio::test]
async fn concurrent_scheduler_ticks_rotate_exactly_once() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    let mut req = default_key_req("default", "race-key");
    req.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: Some(3_600),
        next_rotation_at: None,
    };
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), req)
        .await
        .unwrap();

    h.clock.advance(Duration::seconds(3_600));

    let s1 = h.service.scheduler();
    let s2 = h.service.scheduler();
    let s3 = h.service.scheduler();
    let (r1, r2, r3) = tokio::join!(s1.tick_once(), s2.tick_once(), s3.tick_once());
    let total_rotated = r1.unwrap() + r2.unwrap() + r3.unwrap();
    assert_eq!(total_rotated, 1);

    let spec = h
        .service
        .get_key_spec(&ctx(admin, "r2"), "default".into(), "race-key".into())
        .await
        .unwrap();
    assert_eq!(spec.current_version, 2);
}

#[tokio::test]
async fn min_decryption_version_and_purge_old_versions_block_old_ciphertexts() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "aged"))
        .await
        .unwrap();

    let enc_v1 = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "aged".into(),
                plaintext: SecretBytes::from_slice(b"v1-data"),
                aad: None,
            },
        )
        .await
        .unwrap();
    h.service
        .rotate_key_spec(&ctx(admin.clone(), "r3"), "default".into(), "aged".into())
        .await
        .unwrap();
    let enc_v2 = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r4"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "aged".into(),
                plaintext: SecretBytes::from_slice(b"v2-data"),
                aad: None,
            },
        )
        .await
        .unwrap();

    h.service
        .update_key_spec_policy(
            &ctx(admin.clone(), "r5"),
            UpdateKeySpecPolicyRequest {
                namespace: "default".into(),
                name: "aged".into(),
                allowed_ops: None,
                min_decryption_version: Some(2),
                require_aad: None,
                max_payload_bytes: None,
                rotation_policy: None,
                state: None,
            },
        )
        .await
        .unwrap();

    let err = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r6"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "aged".into(),
                ciphertext: enc_v1.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await;
    assert_eq!(
        err,
        Err(CoreError::KeyVersionTooOld {
            version: 1,
            min_version: 2
        })
    );

    let purged = h
        .service
        .purge_old_versions(&ctx(admin.clone(), "r7"), "default".into(), "aged".into())
        .await
        .unwrap();
    assert_eq!(purged, 1);

    let v1 = h.storage.get_key_version(spec.id, 1).await.unwrap().unwrap();
    assert_eq!(v1.state, VersionState::Destroyed);
    assert!(v1.wrapped_dek.is_empty());

    let dec_v2 = h
        .service
        .decrypt(
            &ctx(admin, "r8"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "aged".into(),
                ciphertext: enc_v2.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec_v2.plaintext.as_bytes(), b"v2-data");
}

#[tokio::test]
async fn soft_delete_grace_period_cancel_and_purge_after_expiry() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "ephemeral"))
        .await
        .unwrap();

    // Grace period bounds enforced
    assert!(matches!(
        h.service
            .schedule_key_deletion(
                &ctx(admin.clone(), "r2"),
                "default".into(),
                "ephemeral".into(),
                Some(3_600),
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));
    assert!(matches!(
        h.service
            .schedule_key_deletion(
                &ctx(admin.clone(), "r3"),
                "default".into(),
                "ephemeral".into(),
                Some(7_776_001),
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));

    // Schedule deletion (min 24h)
    let pending = h
        .service
        .schedule_key_deletion(
            &ctx(admin.clone(), "r4"),
            "default".into(),
            "ephemeral".into(),
            Some(86_400),
        )
        .await
        .unwrap();
    assert!(matches!(pending.state, KeyState::PendingDeletion { .. }));

    // Crypto rejected while PendingDeletion
    assert_eq!(
        h.service
            .encrypt(
                &ctx(admin.clone(), "r5"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "ephemeral".into(),
                    plaintext: SecretBytes::from_slice(b"nope"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::KeyPendingDeletion)
    );

    // Cancel restores to Disabled
    let canceled = h
        .service
        .cancel_key_deletion(&ctx(admin.clone(), "r6"), "default".into(), "ephemeral".into())
        .await
        .unwrap();
    assert_eq!(canceled.state, KeyState::Disabled);

    // Re-schedule and purge after grace period expires
    h.service
        .schedule_key_deletion(
            &ctx(admin.clone(), "r7"),
            "default".into(),
            "ephemeral".into(),
            Some(86_400),
        )
        .await
        .unwrap();

    let scheduler = h.service.scheduler();
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 0);

    h.clock.advance(Duration::seconds(86_400));
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 1);

    let v1 = h.storage.get_key_version(spec.id, 1).await.unwrap().unwrap();
    assert_eq!(v1.state, VersionState::Destroyed);
    assert!(v1.wrapped_dek.is_empty());
}

#[tokio::test]
async fn datakey_usage_enforced_decrypt_cannot_unwrap_datakey_and_rewrap_checks_rewrap_datakey() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let default_ns = h
        .service
        .get_namespace(&ctx(admin.clone(), "r-ns"), "default".into())
        .await
        .unwrap();

    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "dk-key"))
        .await
        .unwrap();

    let dk = h
        .service
        .generate_data_key(
            &ctx(admin.clone(), "r2"),
            GenerateDataKeyRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                aad: None,
                return_plaintext: true,
            },
        )
        .await
        .unwrap();
    let dk_plain = dk.plaintext.unwrap();

    // Direct decrypt cannot unwrap a DataKey envelope.
    let err = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r3"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                ciphertext: dk.wrapped_key.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await;
    assert!(err.is_err());

    // Direct encrypt ciphertext cannot be unwrapped via decrypt_data_key.
    let direct_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r3b"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                plaintext: SecretBytes::from_slice(&[1u8; 32]),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert!(h
        .service
        .decrypt_data_key(
            &ctx(admin.clone(), "r3c"),
            DecryptDataKeyRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                wrapped_key: direct_ct.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .is_err());

    // Rotate so rewrap moves v1 -> v2.
    h.service
        .rotate_key_spec(&ctx(admin.clone(), "r4"), "default".into(), "dk-key".into())
        .await
        .unwrap();

    // Token with ONLY Action::Rewrap (not RewrapDataKey) must be denied rewrapping a DataKey!
    let rewrap_only_pol = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r5"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "direct-rewrap-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "dk-key".into(),
                    actions: vec![Action::Rewrap],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let tok_direct = h
        .service
        .create_token(
            &ctx(admin.clone(), "r6"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "direct-rewrap-tok".into(),
                policy_ids: vec![rewrap_only_pol.id],
                ttl_secs: 600,
            },
        )
        .await
        .unwrap();
    let p_direct = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(tok_direct.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    let denied = h
        .service
        .rewrap(
            &ctx(p_direct, "r7"),
            RewrapRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                ciphertext: dk.wrapped_key.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await;
    assert_eq!(denied, Err(CoreError::PermissionDenied));

    // Token with Action::RewrapDataKey succeeds and preserves DataKey usage!
    let dk_rewrap_pol = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r8"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "dk-rewrap-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "dk-key".into(),
                    actions: vec![Action::RewrapDataKey],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let tok_dk = h
        .service
        .create_token(
            &ctx(admin.clone(), "r9"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "dk-rewrap-tok".into(),
                policy_ids: vec![dk_rewrap_pol.id],
                ttl_secs: 600,
            },
        )
        .await
        .unwrap();
    let p_dk = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(tok_dk.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p_dk.namespace_scope, Some(default_ns.id));

    let rewrapped = h
        .service
        .rewrap(
            &ctx(p_dk, "r10"),
            RewrapRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                ciphertext: dk.wrapped_key,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(rewrapped.key_version, 2);

    // Rewrapped envelope must still be DataKey domain (unwrappable by decrypt_data_key, rejected by decrypt).
    let unwrapped = h
        .service
        .decrypt_data_key(
            &ctx(admin.clone(), "r11"),
            DecryptDataKeyRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                wrapped_key: rewrapped.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(unwrapped.plaintext, dk_plain);
    assert!(h
        .service
        .decrypt(
            &ctx(admin, "r12"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "dk-key".into(),
                ciphertext: rewrapped.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .is_err());
}

#[tokio::test]
async fn batch_partial_failure_succeeds_valid_items_and_reports_per_item_error() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let mut req = default_key_req("default", "batch-key");
    req.max_payload_bytes = 16;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), req)
        .await
        .unwrap();

    let enc_results = h
        .service
        .batch_encrypt(
            &ctx(admin.clone(), "r2"),
            "default".into(),
            "batch-key".into(),
            vec![
                BatchEncryptItem {
                    plaintext: SecretBytes::from_slice(b"good-1"),
                    aad: None,
                },
                BatchEncryptItem {
                    plaintext: SecretBytes::from_slice(&[0u8; 17]),
                    aad: None,
                },
                BatchEncryptItem {
                    plaintext: SecretBytes::from_slice(b"good-2"),
                    aad: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(enc_results.len(), 3);
    let ct1 = enc_results[0].as_ref().unwrap().ciphertext.clone();
    assert_eq!(
        enc_results[1].as_ref().unwrap_err(),
        &CoreError::PayloadTooLarge {
            max: 16,
            actual: 17
        }
    );
    let ct3 = enc_results[2].as_ref().unwrap().ciphertext.clone();

    let dec_results = h
        .service
        .batch_decrypt(
            &ctx(admin.clone(), "r3"),
            "default".into(),
            "batch-key".into(),
            vec![
                BatchDecryptItem {
                    ciphertext: ct1.clone(),
                    aad: None,
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: b"corrupted".to_vec(),
                    aad: None,
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: ct3,
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(dec_results[0].as_ref().unwrap().plaintext.as_bytes(), b"good-1");
    assert!(dec_results[1].is_err());
    assert_eq!(dec_results[2].as_ref().unwrap().plaintext.as_bytes(), b"good-2");

    h.service
        .rotate_key_spec(&ctx(admin.clone(), "r4"), "default".into(), "batch-key".into())
        .await
        .unwrap();
    let rw_results = h
        .service
        .batch_rewrap(
            &ctx(admin, "r5"),
            "default".into(),
            "batch-key".into(),
            vec![
                BatchRewrapItem {
                    ciphertext: ct1.clone(),
                    aad: None,
                    key_version: None,
                },
                BatchRewrapItem {
                    ciphertext: ct1,
                    aad: Some(b"wrong".to_vec()),
                    key_version: None,
                },
                BatchRewrapItem {
                    ciphertext: b"bad".to_vec(),
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(rw_results[0].as_ref().unwrap().key_version, 2);
    assert!(rw_results[1].is_err());
    assert!(rw_results[2].is_err());

    let events = h.audit.events();
    for action in ["data.batch_encrypt.item", "data.batch_rewrap.item"] {
        let event = events.iter().find(|e| e.action == action).unwrap();
        assert_eq!(event.resource_key_spec.as_deref(), Some("batch-key"));
        assert_eq!(event.resource_key_version, Some(1));
        assert_eq!(event.outcome, AuditOutcome::Error);
    }
}

#[tokio::test]
async fn cache_miss_on_newer_key_version_fetches_from_storage() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "ha-key"))
        .await
        .unwrap();

    // Warm cache at version 1.
    let _v1_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r2"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "ha-key".into(),
                plaintext: SecretBytes::from_slice(b"v1"),
                aad: None,
            },
        )
        .await
        .unwrap();

    // Simulate another HA node rotating directly in storage (bypassing local cache invalidation).
    let rk = h.seal.root_key().await.unwrap();
    let ns_kek = derive_namespace_kek(&rk, spec.namespace_id).unwrap();
    let dek_v2 = SecretBytes::from_slice(&[0x42; 32]);
    let (wrapped_dek, wrap_nonce) =
        wrap_dek(&ns_kek, spec.namespace_id, spec.id, 2, spec.algorithm, &dek_v2).unwrap();
    let now = h.clock.now();
    h.storage
        .try_rotate_key_spec(
            spec.id,
            1,
            None,
            vault_core::KeyVersion {
                key_spec_id: spec.id,
                version: 2,
                wrapped_dek,
                wrap_nonce,
                state: VersionState::Active,
                created_at: now,
            },
            None,
        )
        .await
        .unwrap()
        .expect("rotated in storage");

    // Encrypt a ciphertext externally under version 2.
    let engine = CipherRegistry::new_default().get(spec.algorithm).unwrap();
    let ct_v2 = engine
        .encrypt(&vault_core::CipherInput {
            namespace_id: spec.namespace_id,
            key_spec_id: spec.id,
            version: 2,
            dek: &dek_v2,
            payload: b"from-peer-node",
            aad_or_tweak: None,
            usage: vault_core::CipherUsage::Direct,
            explicit_version: None,
            params: &spec.algorithm_params,
        })
        .unwrap();

    // Local node (with stale cached KeySpec at v1) must miss cache on v2, fetch from storage, and decrypt!
    let dec = h
        .service
        .decrypt(
            &ctx(admin, "r3"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "ha-key".into(),
                ciphertext: ct_v2.bytes,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.key_version, 2);
    assert_eq!(dec.plaintext.as_bytes(), b"from-peer-node");
}

#[tokio::test]
async fn rbac_cross_namespace_and_token_admin_delegation() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let ns_a = h
        .service
        .create_namespace(&ctx(admin.clone(), "r1"), "ns-a".into())
        .await
        .unwrap();
    let ns_b = h
        .service
        .create_namespace(&ctx(admin.clone(), "r2"), "ns-b".into())
        .await
        .unwrap();

    h.service
        .create_key_spec(&ctx(admin.clone(), "r3"), default_key_req("ns-a", "k1"))
        .await
        .unwrap();
    h.service
        .create_key_spec(&ctx(admin.clone(), "r4"), default_key_req("ns-b", "k1"))
        .await
        .unwrap();

    let pol_tok_admin = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r5"),
            CreatePolicyRequest {
                namespace: "ns-a".into(),
                name: "tok-admin".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::TokenAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pol_a_enc = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r6"),
            CreatePolicyRequest {
                namespace: "ns-a".into(),
                name: "enc-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "k1".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pol_a_sysadmin = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r7"),
            CreatePolicyRequest {
                namespace: "ns-a".into(),
                name: "sys-esc".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::SystemAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pol_b_enc = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r8"),
            CreatePolicyRequest {
                namespace: "ns-b".into(),
                name: "enc-b".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();

    let binding = h
        .service
        .bind_policy(
            &ctx(admin.clone(), "r9"),
            BindPolicyRequest {
                namespace: "ns-a".into(),
                policy_name: "tok-admin".into(),
                subject_type: SubjectType::Role,
                subject_id: "ns-a-admins".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(binding.namespace_id, ns_a.id);

    let tok_admin_principal = Principal {
        id: "alice".into(),
        auth_method: AuthMethod::OidcJwt,
        namespace_scope: None,
        allowed_namespaces: vec!["ns-a".into()],
        roles: vec!["ns-a-admins".into()],
        direct_policy_ids: vec![],
    };

    // TokenAdmin can delegate ns-a encrypt-only policy.
    let issued = h
        .service
        .create_token(
            &ctx(tok_admin_principal.clone(), "r10"),
            CreateTokenRequest {
                namespace: "ns-a".into(),
                name: "svc-a".into(),
                policy_ids: vec![pol_a_enc.id],
                ttl_secs: 300,
            },
        )
        .await
        .unwrap();

    // TokenAdmin CANNOT escalate to SystemAdmin policy.
    assert_eq!(
        h.service
            .create_token(
                &ctx(tok_admin_principal.clone(), "r11"),
                CreateTokenRequest {
                    namespace: "ns-a".into(),
                    name: "esc".into(),
                    policy_ids: vec![pol_a_sysadmin.id],
                    ttl_secs: 300,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // TokenAdmin CANNOT attach a policy from ns-b.
    assert_eq!(
        h.service
            .create_token(
                &ctx(tok_admin_principal.clone(), "r12"),
                CreateTokenRequest {
                    namespace: "ns-a".into(),
                    name: "cross".into(),
                    policy_ids: vec![pol_b_enc.id],
                    ttl_secs: 300,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // Issued token works in ns-a, rejected in ns-b.
    let svc_principal = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(issued.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    h.service
        .encrypt(
            &ctx(svc_principal.clone(), "r13"),
            EncryptRequest {
                namespace: "ns-a".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"ok"),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .encrypt(
                &ctx(svc_principal, "r14"),
                EncryptRequest {
                    namespace: "ns-b".into(),
                    key_spec: "k1".into(),
                    plaintext: SecretBytes::from_slice(b"no"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // TTL exceeding token_max_ttl_secs rejected.
    assert!(matches!(
        h.service
            .create_token(
                &ctx(tok_admin_principal, "r15"),
                CreateTokenRequest {
                    namespace: "ns-a".into(),
                    name: "too-long".into(),
                    policy_ids: vec![pol_a_enc.id],
                    ttl_secs: 86_401,
                },
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));

    // Unbind revokes Alice's TokenAdmin access.
    assert_eq!(
        h.service
            .list_tokens(&ctx(admin.clone(), "r16"), "ns-a".into())
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(h
        .service
        .revoke_token(&ctx(admin.clone(), "r17"), "ns-a".into(), issued.metadata.id)
        .await
        .unwrap());
    h.service
        .unbind_policy(&ctx(admin.clone(), "r18"), "ns-a".into(), binding.id)
        .await
        .unwrap();
    assert_eq!(pol_tok_admin.namespace_id, ns_a.id);
    assert_ne!(ns_a.id, ns_b.id);
}

#[tokio::test]
async fn require_aad_enforced_and_aad_sha256_logged_without_raw_aad() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let mut req = default_key_req("default", "aad-key");
    req.require_aad = true;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), req)
        .await
        .unwrap();

    // Missing AAD rejected.
    assert_eq!(
        h.service
            .encrypt(
                &ctx(admin.clone(), "r2"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "aad-key".into(),
                    plaintext: SecretBytes::from_slice(b"sensitive"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::AadRequired)
    );
    // Empty AAD rejected.
    assert_eq!(
        h.service
            .encrypt(
                &ctx(admin.clone(), "r3"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "aad-key".into(),
                    plaintext: SecretBytes::from_slice(b"sensitive"),
                    aad: Some(vec![]),
                },
            )
            .await,
        Err(CoreError::AadRequired)
    );

    let raw_aad = b"super-secret-tenant-context-42";
    let expected_hash = encode_hex_32(&Sha256::digest(raw_aad).into());

    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-aad-enc"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "aad-key".into(),
                plaintext: SecretBytes::from_slice(b"sensitive"),
                aad: Some(raw_aad.to_vec()),
            },
        )
        .await
        .unwrap();

    let dec = h
        .service
        .decrypt(
            &ctx(admin, "r-aad-dec"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "aad-key".into(),
                ciphertext: enc.ciphertext,
                aad: Some(raw_aad.to_vec()),
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.plaintext.as_bytes(), b"sensitive");

    let events = h.audit.events();
    let enc_event = events
        .iter()
        .find(|e| e.request_id == "r-aad-enc" && e.outcome == AuditOutcome::Success)
        .expect("encrypt audit event");
    assert_eq!(enc_event.aad_sha256.as_deref(), Some(expected_hash.as_str()));

    let dec_event = events
        .iter()
        .find(|e| e.request_id == "r-aad-dec" && e.outcome == AuditOutcome::Success)
        .expect("decrypt audit event");
    assert_eq!(dec_event.aad_sha256.as_deref(), Some(expected_hash.as_str()));

    // Raw AAD string must never appear anywhere in any audit event.
    for ev in &events {
        let json = format!("{ev:?}");
        assert!(!json.contains("super-secret-tenant-context-42"));
    }
}

#[tokio::test]
async fn audit_chain_truncates_to_micros_and_verifies_across_seal_unseal_cycle() {
    let h = make_harness();
    let (shares, admin) = init_and_unseal(&h).await;
    let pubkey = h.service.audit_pubkey().await.unwrap();

    h.service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "k1"))
        .await
        .unwrap();
    h.service.seal(&ctx(admin.clone(), "r-seal")).await.unwrap();

    // Re-unseal with shares 1 and 2 (different subset).
    let p1 = h.service.unseal(shares[1].clone()).await.unwrap();
    assert!(p1.sealed);
    let p2 = h.service.unseal(shares[2].clone()).await.unwrap();
    assert!(!p2.sealed);

    h.service
        .encrypt(
            &ctx(admin, "r-after"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "k1".into(),
                plaintext: SecretBytes::from_slice(b"post-reunseal"),
                aad: None,
            },
        )
        .await
        .unwrap();

    let events = h.audit.events();
    for ev in &events {
        assert_eq!(ev.timestamp.nanosecond() % 1_000, 0);
    }

    let report = verify_events(&events, &pubkey).unwrap();
    assert!(report.unsealed_pending_events >= 3);
    assert!(report.signed_events >= 4);
}

#[tokio::test]
async fn batch_decrypt_and_batch_rewrap_enforce_state_and_ops_after_refresh() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let engine = CipherRegistry::new_default()
        .get(CipherAlgorithm::HkdfAes256Gcm)
        .unwrap();
    let rk = h.seal.root_key().await.unwrap();

    // Helper: create a key, warm cache at v1, rotate directly in storage to v2, and return (spec, ct_v1, ct_v2).
    async fn setup_stale_key(
        h: &Harness,
        admin: &Principal,
        engine: &Arc<dyn vault_core::CipherEngine>,
        rk: &SecretBytes,
        name: &str,
    ) -> (vault_core::KeySpec, Vec<u8>, Vec<u8>) {
        let spec = h
            .service
            .create_key_spec(&ctx(admin.clone(), "ck"), default_key_req("default", name))
            .await
            .unwrap();
        let ct_v1 = h
            .service
            .encrypt(
                &ctx(admin.clone(), "e1"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: name.into(),
                    plaintext: SecretBytes::from_slice(b"v1"),
                    aad: None,
                },
            )
            .await
            .unwrap()
            .ciphertext;

        let ns_kek = derive_namespace_kek(rk, spec.namespace_id).unwrap();
        let dek_v2 = SecretBytes::from_slice(&[0x55; 32]);
        let (wrapped_dek, wrap_nonce) =
            wrap_dek(&ns_kek, spec.namespace_id, spec.id, 2, spec.algorithm, &dek_v2).unwrap();
        let rotated = h
            .storage
            .try_rotate_key_spec(
                spec.id,
                1,
                None,
                vault_core::KeyVersion {
                    key_spec_id: spec.id,
                    version: 2,
                    wrapped_dek,
                    wrap_nonce,
                    state: VersionState::Active,
                    created_at: h.clock.now(),
                },
                None,
            )
            .await
            .unwrap()
            .expect("rotated in storage");
        let ct_v2 = engine
            .encrypt(&vault_core::CipherInput {
                namespace_id: spec.namespace_id,
                key_spec_id: spec.id,
                version: 2,
                dek: &dek_v2,
                payload: b"v2",
                aad_or_tweak: None,
                usage: vault_core::CipherUsage::Direct,
                explicit_version: None,
                params: &spec.algorithm_params,
            })
            .unwrap()
            .bytes;
        (rotated, ct_v1, ct_v2)
    }

    // 1. batch_decrypt refreshes to Disabled on item 0 -> both item 0 and item 1 (v1) fail.
    let (mut spec_dec_dis, ct1, ct2) =
        setup_stale_key(&h, &admin, &engine, &rk, "bd-disabled").await;
    spec_dec_dis.state = KeyState::Disabled;
    h.storage.update_key_spec(&spec_dec_dis).await.unwrap();

    let res = h
        .service
        .batch_decrypt(
            &ctx(admin.clone(), "bd1"),
            "default".into(),
            "bd-disabled".into(),
            vec![
                BatchDecryptItem {
                    ciphertext: ct2,
                    aad: None,
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: ct1,
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res[0].as_ref().unwrap_err(), &CoreError::KeyDisabled);
    assert_eq!(res[1].as_ref().unwrap_err(), &CoreError::KeyDisabled);

    // 2. batch_decrypt refreshes to revoked DECRYPT op on item 0 -> both items fail.
    let (mut spec_dec_ops, ct1, ct2) = setup_stale_key(&h, &admin, &engine, &rk, "bd-ops").await;
    spec_dec_ops.allowed_ops = KeyUsageFlags::ENCRYPT;
    h.storage.update_key_spec(&spec_dec_ops).await.unwrap();

    let res = h
        .service
        .batch_decrypt(
            &ctx(admin.clone(), "bd2"),
            "default".into(),
            "bd-ops".into(),
            vec![
                BatchDecryptItem {
                    ciphertext: ct2,
                    aad: None,
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: ct1,
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res[0].as_ref().unwrap_err(), &CoreError::PermissionDenied);
    assert_eq!(res[1].as_ref().unwrap_err(), &CoreError::PermissionDenied);

    // 3. batch_rewrap refreshes to Disabled on item 0 -> both items fail.
    let (mut spec_rw_dis, ct1, ct2) =
        setup_stale_key(&h, &admin, &engine, &rk, "br-disabled").await;
    spec_rw_dis.state = KeyState::Disabled;
    h.storage.update_key_spec(&spec_rw_dis).await.unwrap();

    let res = h
        .service
        .batch_rewrap(
            &ctx(admin.clone(), "br1"),
            "default".into(),
            "br-disabled".into(),
            vec![
                BatchRewrapItem {
                    ciphertext: ct2,
                    aad: None,
                    key_version: None,
                },
                BatchRewrapItem {
                    ciphertext: ct1,
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res[0].as_ref().unwrap_err(), &CoreError::KeyDisabled);
    assert_eq!(res[1].as_ref().unwrap_err(), &CoreError::KeyDisabled);

    // 4. batch_rewrap refreshes to revoked REWRAP op on item 0 -> both items fail.
    let (mut spec_rw_ops, ct1, ct2) = setup_stale_key(&h, &admin, &engine, &rk, "br-ops").await;
    spec_rw_ops.allowed_ops = KeyUsageFlags::ENCRYPT;
    h.storage.update_key_spec(&spec_rw_ops).await.unwrap();

    let res = h
        .service
        .batch_rewrap(
            &ctx(admin, "br2"),
            "default".into(),
            "br-ops".into(),
            vec![
                BatchRewrapItem {
                    ciphertext: ct2,
                    aad: None,
                    key_version: None,
                },
                BatchRewrapItem {
                    ciphertext: ct1,
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(res[0].as_ref().unwrap_err(), &CoreError::PermissionDenied);
    assert_eq!(res[1].as_ref().unwrap_err(), &CoreError::PermissionDenied);
}

#[tokio::test]
async fn run_purges_once_skips_when_sealed_or_uninitialized() {
    let h = make_harness();
    let scheduler = h.service.scheduler();

    // Uninitialized -> skips cleanly
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 0);

    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    // Initialized but Sealed -> skips cleanly
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 0);

    // Unseal, create key, schedule deletion, advance past grace period, then seal.
    assert!(h.service.unseal(init.shares[0].clone()).await.unwrap().sealed);
    assert!(!h.service.unseal(init.shares[1].clone()).await.unwrap().sealed);
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r1"), default_key_req("default", "purge-me"))
        .await
        .unwrap();
    h.service
        .schedule_key_deletion(
            &ctx(admin.clone(), "r2"),
            "default".into(),
            "purge-me".into(),
            Some(86_400),
        )
        .await
        .unwrap();
    h.clock.advance(Duration::seconds(86_400));

    h.service.seal(&ctx(admin, "r-seal")).await.unwrap();
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    // Due purge must NOT run while Sealed.
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 0);
    let v1_sealed = h.storage.get_key_version(spec.id, 1).await.unwrap().unwrap();
    assert_eq!(v1_sealed.state, VersionState::Active);
    assert!(!v1_sealed.wrapped_dek.is_empty());
    assert!(h.audit.events().iter().all(|e| e.action != "key.purge"));

    // Once unsealed again, due purge executes normally.
    assert!(h.service.unseal(init.shares[0].clone()).await.unwrap().sealed);
    assert!(!h.service.unseal(init.shares[1].clone()).await.unwrap().sealed);
    assert_eq!(scheduler.run_purges_once().await.unwrap(), 1);
    let v1_purged = h.storage.get_key_version(spec.id, 1).await.unwrap().unwrap();
    assert_eq!(v1_purged.state, VersionState::Destroyed);
    assert!(v1_purged.wrapped_dek.is_empty());
}

#[test]
fn cache_epoch_rejects_stale_secret_insert_after_clear() {
    let clock = Arc::new(MockClock::new(start_time()));
    let cache = KeyCache::new(30, 100, clock);
    let ns_id = Uuid::now_v7();
    let spec_id = Uuid::now_v7();

    let epoch0 = cache.epoch();
    cache.clear_and_zeroize();
    let epoch1 = cache.epoch();
    assert_ne!(epoch0, epoch1);

    let kek = SecretBytes::from_slice(&[0x11; 32]);
    let dek = SecretBytes::from_slice(&[0x22; 32]);
    let tok_key = SecretBytes::from_slice(&[0x33; 32]);

    assert!(!cache.insert_ns_kek_if_epoch(ns_id, kek.clone(), epoch0));
    assert!(!cache.insert_dek_if_epoch(spec_id, 1, dek.clone(), epoch0));
    assert!(!cache.set_token_hash_key_if_epoch(tok_key.clone(), epoch0));
    assert!(cache.get_ns_kek(ns_id).is_none());
    assert!(cache.get_dek(spec_id, 1).is_none());
    assert!(cache.get_token_hash_key().is_none());
    assert!(cache.is_empty());

    assert!(cache.insert_ns_kek_if_epoch(ns_id, kek.clone(), epoch1));
    assert!(cache.insert_dek_if_epoch(spec_id, 1, dek.clone(), epoch1));
    assert!(cache.set_token_hash_key_if_epoch(tok_key.clone(), epoch1));
    assert_eq!(cache.get_ns_kek(ns_id), Some(kek));
    assert_eq!(cache.get_dek(spec_id, 1), Some(dek));
    assert_eq!(cache.get_token_hash_key(), Some(tok_key));
}

#[tokio::test]
async fn policy_admin_cannot_create_or_bind_system_admin_policy() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    // SystemAdmin can create a policy containing Action::SystemAdmin.
    let sys_policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-sys-pol"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "extra-sys-admin".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::SystemAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();

    // Create a PolicyAdmin-only principal in "default".
    let pol_admin_policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-pol-admin-def"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "policy-admin-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::PolicyAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pol_admin_tok = h
        .service
        .create_token(
            &ctx(admin.clone(), "r-pol-admin-tok"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "policy-admin-svc".into(),
                policy_ids: vec![pol_admin_policy.id],
                ttl_secs: 3_600,
            },
        )
        .await
        .unwrap();
    let pol_admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(pol_admin_tok.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("policy-admin principal");

    // PolicyAdmin cannot create a policy containing Action::SystemAdmin.
    assert!(matches!(
        h.service
            .create_policy(
                &ctx(pol_admin.clone(), "r-esc-create"),
                CreatePolicyRequest {
                    namespace: "default".into(),
                    name: "escalated".into(),
                    rules: vec![PolicyRule {
                        effect: Effect::Allow,
                        key_spec_pattern: "*".into(),
                        actions: vec![Action::SystemAdmin],
                        algorithms: Vec::new(),
                    }],
                },
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    ));

    // PolicyAdmin cannot bind an existing policy containing Action::SystemAdmin.
    assert!(matches!(
        h.service
            .bind_policy(
                &ctx(pol_admin.clone(), "r-esc-bind"),
                BindPolicyRequest {
                    namespace: "default".into(),
                    policy_name: sys_policy.name.clone(),
                    subject_type: SubjectType::Principal,
                    subject_id: pol_admin.id.clone(),
                },
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    ));

    // SystemAdmin can still bind the SystemAdmin policy.
    h.service
        .bind_policy(
            &ctx(admin, "r-admin-bind"),
            BindPolicyRequest {
                namespace: "default".into(),
                policy_name: sys_policy.name,
                subject_type: SubjectType::Principal,
                subject_id: "principal:ops-backup".into(),
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn extreme_rotation_interval_and_bootstrap_ttl_return_invalid_input_without_panicking() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    for bad_interval in [u64::MAX, i64::MAX as u64] {
        let mut req = default_key_req("default", "bad-rot");
        req.rotation_policy = RotationPolicy {
            auto_rotate: true,
            interval_secs: Some(bad_interval),
            next_rotation_at: None,
        };
        assert!(matches!(
            h.service
                .create_key_spec(&ctx(admin.clone(), "r-bad-rot-on"), req)
                .await
                .unwrap_err(),
            CoreError::InvalidInput(_)
        ));

        let mut req_off = default_key_req("default", "bad-rot-off");
        req_off.rotation_policy = RotationPolicy {
            auto_rotate: false,
            interval_secs: Some(bad_interval),
            next_rotation_at: None,
        };
        assert!(matches!(
            h.service
                .create_key_spec(&ctx(admin.clone(), "r-bad-rot-off"), req_off)
                .await
                .unwrap_err(),
            CoreError::InvalidInput(_)
        ));
    }

    // Invalid bootstrap_token_ttl_secs must fail BEFORE seal.initialize().
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(ShamirSeal::new_uninitialized());
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(
        time::macros::datetime!(2026-12-20 00:00:00 UTC),
    ));
    let cfg = ServiceConfig {
        bootstrap_token_ttl_secs: u64::MAX,
        ..Default::default()
    };
    let svc = VaultService::new(
        cfg,
        storage,
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit,
        clock,
    );
    assert!(matches!(
        svc.init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    assert_eq!(seal.state().await, SealState::Uninitialized);
}

struct ConflictRekeyStorage {
    inner: Arc<InMemoryStorage>,
    fail_rekey_update: AtomicBool,
    fail_get_seal_metadata: AtomicBool,
}

#[async_trait]
impl StorageBackend for ConflictRekeyStorage {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError> {
        if self.fail_get_seal_metadata.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("injected get_seal_metadata failure".into()));
        }
        self.inner.get_seal_metadata().await
    }
    async fn save_seal_metadata(&self, metadata: &SealMetadata) -> Result<(), CoreError> {
        self.inner.save_seal_metadata(metadata).await
    }
    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError> {
        if self.fail_rekey_update.load(Ordering::SeqCst) {
            return Err(CoreError::Conflict("stale generation CAS".into()));
        }
        self.inner
            .update_seal_metadata(expected_generation, metadata)
            .await
    }
    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError> {
        self.inner.create_namespace(ns).await
    }
    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError> {
        self.inner.get_namespace_by_name(name).await
    }
    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError> {
        self.inner.get_namespace_by_id(id).await
    }
    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError> {
        self.inner.list_namespaces().await
    }
    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError> {
        self.inner.create_key_spec(spec, initial_version).await
    }
    async fn get_key_spec_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<KeySpec>, CoreError> {
        self.inner.get_key_spec_by_name(namespace_id, name).await
    }
    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError> {
        self.inner.get_key_spec_by_id(id).await
    }
    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError> {
        self.inner.list_key_specs(namespace_id).await
    }
    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError> {
        self.inner.update_key_spec(spec).await
    }
    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError> {
        self.inner.get_key_version(key_spec_id, version).await
    }
    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError> {
        self.inner.list_key_versions(key_spec_id).await
    }
    async fn list_due_rotations(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationCandidate>, CoreError> {
        self.inner.list_due_rotations(now).await
    }
    async fn try_rotate_key_spec(
        &self,
        key_spec_id: Uuid,
        expected_current_version: u32,
        require_due_at: Option<OffsetDateTime>,
        new_version: KeyVersion,
        next_rotation_at: Option<OffsetDateTime>,
    ) -> Result<Option<KeySpec>, CoreError> {
        self.inner
            .try_rotate_key_spec(
                key_spec_id,
                expected_current_version,
                require_due_at,
                new_version,
                next_rotation_at,
            )
            .await
    }
    async fn list_due_purges(&self, now: OffsetDateTime) -> Result<Vec<PurgeCandidate>, CoreError> {
        self.inner.list_due_purges(now).await
    }
    async fn purge_key_spec(&self, key_spec_id: Uuid, now: OffsetDateTime) -> Result<bool, CoreError> {
        self.inner.purge_key_spec(key_spec_id, now).await
    }
    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError> {
        self.inner
            .purge_old_versions(key_spec_id, below_version)
            .await
    }
    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        self.inner.create_policy(policy).await
    }
    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        self.inner.update_policy(policy).await
    }
    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError> {
        self.inner.get_policy_by_name(namespace_id, name).await
    }
    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError> {
        self.inner.get_policy_by_id(id).await
    }
    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError> {
        self.inner.list_policies(namespace_id).await
    }
    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError> {
        self.inner.delete_policy(namespace_id, name).await
    }
    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError> {
        self.inner.create_policy_binding(binding).await
    }
    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        self.inner
            .delete_policy_binding(namespace_id, binding_id)
            .await
    }
    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        self.inner.list_bindings_for_policy(policy_id).await
    }
    async fn list_policies_for_principal(
        &self,
        namespace_id: Uuid,
        subject_ids: &[String],
    ) -> Result<Vec<Policy>, CoreError> {
        self.inner
            .list_policies_for_principal(namespace_id, subject_ids)
            .await
    }
    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError> {
        self.inner.create_token(token).await
    }
    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        self.inner.get_token_by_hash(hash).await
    }
    async fn get_token_by_id(
        &self,
        namespace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        self.inner.get_token_by_id(namespace_id, id).await
    }
    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        self.inner.revoke_token(namespace_id, id, revoked_at).await
    }
    async fn list_tokens(&self, namespace_id: Uuid) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        self.inner.list_tokens(namespace_id).await
    }
    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError> {
        self.inner.subscribe_invalidations().await
    }
}

#[tokio::test]
async fn rekey_full_lifecycle_invalidates_old_shares_and_preserves_ciphertext() {
    let h = make_harness();
    let (old_shares, admin) = init_and_unseal(&h).await;
    let pubkey = h.service.audit_pubkey().await.expect("audit pubkey");

    let status0 = h.service.seal_status().await;
    assert_eq!(status0.generation, 1);
    assert_eq!(status0.progress, 2);

    // Encrypt pre-rekey data.
    h.service
        .create_key_spec(&ctx(admin.clone(), "r-ck"), default_key_req("default", "rk-key"))
        .await
        .unwrap();
    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-enc"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "rk-key".into(),
                plaintext: SecretBytes::from_slice(b"survives-rekey"),
                aad: None,
            },
        )
        .await
        .unwrap();

    // Init rekey (3 -> 2) -> (5 -> 3).
    assert!(!h.service.rekey_status().await.active);
    let init_r = h
        .service
        .rekey_init(
            &ctx(admin.clone(), "r-rk-init"),
            RekeyInitRequest {
                new_shares: 5,
                new_threshold: 3,
            },
        )
        .await
        .unwrap();
    let init_dbg = format!("{init_r:?}");
    assert!(init_dbg.contains("REDACTED"));
    assert!(!init_dbg.contains(&init_r.nonce));
    assert!(init_r.status.active);
    assert_eq!(init_r.status.progress, 0);
    assert_eq!(init_r.status.required_threshold, 2);
    assert_eq!(init_r.status.new_shares, 5);
    assert_eq!(init_r.status.new_threshold, 3);
    assert_eq!(init_r.status.generation, 1);

    // Duplicate init rejected while active.
    assert!(matches!(
        h.service
            .rekey_init(
                &ctx(admin.clone(), "r-rk-init2"),
                RekeyInitRequest {
                    new_shares: 4,
                    new_threshold: 2,
                },
            )
            .await
            .unwrap_err(),
        CoreError::Conflict(_)
    ));

    // Partial share advances to 1.
    let u1 = h
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce.clone(),
            share: old_shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!u1.complete);
    assert_eq!(u1.status.progress, 1);
    assert!(u1.shares.is_none());

    // Duplicate share does not advance progress.
    let dup = h
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce.clone(),
            share: old_shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!dup.complete);
    assert_eq!(dup.status.progress, 1);

    // Wrong nonce rejected.
    assert!(matches!(
        h.service
            .rekey_update(RekeyUpdateRequest {
                nonce: "wrong-nonce".into(),
                share: old_shares[1].clone(),
            })
            .await
            .unwrap_err(),
        CoreError::InvalidInput(_)
    ));

    // Cancel clears and zeroizes session.
    let cancelled = h
        .service
        .rekey_cancel(&ctx(admin.clone(), "r-rk-cancel"))
        .await
        .unwrap();
    assert!(!cancelled.active);
    assert_eq!(cancelled.progress, 0);
    assert!(matches!(
        h.service
            .rekey_update(RekeyUpdateRequest {
                nonce: init_r.nonce.clone(),
                share: old_shares[1].clone(),
            })
            .await
            .unwrap_err(),
        CoreError::InvalidInput(_)
    ));

    // Bad share length rejected without crashing.
    let init_r2 = h
        .service
        .rekey_init(
            &ctx(admin.clone(), "r-rk-init3"),
            RekeyInitRequest {
                new_shares: 5,
                new_threshold: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .rekey_update(RekeyUpdateRequest {
                nonce: init_r2.nonce.clone(),
                share: SecretBytes::from_slice(&[1, 2, 3]),
            })
            .await
            .unwrap_err(),
        CoreError::InvalidShare
    );

    // Out-of-range share ID rejected.
    let mut bad_id = old_shares[0].as_bytes().to_vec();
    bad_id[0] = 99;
    assert_eq!(
        h.service
            .rekey_update(RekeyUpdateRequest {
                nonce: init_r2.nonce.clone(),
                share: SecretBytes::new(bad_id),
            })
            .await
            .unwrap_err(),
        CoreError::InvalidShare
    );

    // Complete rekey with two distinct old shares.
    let u_a = h
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r2.nonce.clone(),
            share: old_shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!u_a.complete);
    let u_b = h
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r2.nonce.clone(),
            share: old_shares[2].clone(),
        })
        .await
        .unwrap();
    assert!(u_b.complete);
    assert!(u_b.audit_warning.is_none());
    assert!(!u_b.status.active);
    assert_eq!(u_b.status.generation, 2);
    let new_shares = u_b.shares.expect("new shares returned once");
    assert_eq!(new_shares.len(), 5);

    // Seal status reflects generation 2.
    assert_eq!(h.service.seal_status().await.generation, 2);
    assert!(!h.service.rekey_status().await.active);

    // Verify sys.rekey_complete audit details are safe and signed.
    let events = h.audit.events();
    let rekey_ev = events
        .iter()
        .find(|e| e.action == "sys.rekey_complete")
        .expect("sys.rekey_complete event");
    assert_eq!(rekey_ev.outcome, AuditOutcome::Success);
    assert_eq!(
        rekey_ev.details,
        Some(serde_json::json!({
            "generation": 2,
            "shares": 5,
            "threshold": 3,
        }))
    );
    let signed: Vec<AuditEvent> = events
        .into_iter()
        .filter(|e| e.chain_status == ChainStatus::Signed)
        .collect();
    verify_events(&signed, &pubkey).expect("signed audit chain must verify");

    // Re-seal: old shares MUST fail to unseal (new threshold is 3, so canary fails on 3rd share).
    h.service.seal(&ctx(admin.clone(), "r-seal")).await.unwrap();
    assert_eq!(h.service.seal_status().await.progress, 0);
    assert!(h.service.unseal(old_shares[0].clone()).await.unwrap().sealed);
    assert!(h.service.unseal(old_shares[1].clone()).await.unwrap().sealed);
    assert_eq!(
        h.service.unseal(old_shares[2].clone()).await.unwrap_err(),
        CoreError::CanaryMismatch
    );
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    // New shares unseal cleanly (3 of 5).
    assert!(h.service.unseal(new_shares[0].clone()).await.unwrap().sealed);
    assert!(h.service.unseal(new_shares[2].clone()).await.unwrap().sealed);
    let done = h.service.unseal(new_shares[4].clone()).await.unwrap();
    assert!(!done.sealed);
    assert_eq!(h.service.seal_status().await.state, SealState::Unsealed);

    // Pre-rekey ciphertext still decrypts cleanly.
    let dec = h
        .service
        .decrypt(
            &ctx(admin, "r-dec"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "rk-key".into(),
                ciphertext: enc.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.plaintext.as_bytes(), b"survives-rekey");
}

#[tokio::test]
async fn rekey_stale_generation_cas_conflict_leaves_seal_metadata_unchanged() {
    let inner = Arc::new(InMemoryStorage::new());
    let storage = Arc::new(ConflictRekeyStorage {
        inner,
        fail_rekey_update: AtomicBool::new(true),
        fail_get_seal_metadata: AtomicBool::new(false),
    });
    let seal = Arc::new(ShamirSeal::new_uninitialized());
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-cas".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit,
        clock.clone(),
    );
    let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock);

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    service.unseal(init.shares[0].clone()).await.unwrap();
    service.unseal(init.shares[1].clone()).await.unwrap();
    let admin = auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let meta_before = seal.metadata().unwrap();

    let init_r = service
        .rekey_init(
            &ctx(admin.clone(), "r-cas-init"),
            RekeyInitRequest {
                new_shares: 4,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    let err = service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));

    // Session cleared, ShamirSeal metadata untouched, old shares still unseal.
    assert!(!service.rekey_status().await.active);
    assert_eq!(seal.metadata(), Some(meta_before));
    service.seal(&ctx(admin, "r-cas-seal")).await.unwrap();
    service.unseal(init.shares[0].clone()).await.unwrap();
    let done = service.unseal(init.shares[2].clone()).await.unwrap();
    assert!(!done.sealed);
}

struct FailingCommitSeal {
    inner: ShamirSeal,
}

#[async_trait]
impl Seal for FailingCommitSeal {
    fn seal_type(&self) -> &'static str {
        self.inner.seal_type()
    }
    async fn state(&self) -> SealState {
        self.inner.state().await
    }
    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError> {
        self.inner.initialize(config).await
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
    async fn prepare_rekey(
        &self,
        current_shares: &[SecretBytes],
        new_config: SealInitConfig,
    ) -> Result<SealInitOutput, CoreError> {
        self.inner.prepare_rekey(current_shares, new_config).await
    }
    async fn commit_rekey_metadata(&self, _metadata: SealMetadata) -> Result<(), CoreError> {
        Err(CoreError::Internal("simulated in-memory commit failure".into()))
    }
}

#[tokio::test]
async fn rekey_returns_new_shares_and_warning_when_in_memory_commit_fails() {
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(FailingCommitSeal {
        inner: ShamirSeal::new_uninitialized(),
    });
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-commit-fail".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        clock.clone(),
    );
    let auth = TokenAuthenticator::new(storage.clone(), seal, clock);

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    service.unseal(init.shares[0].clone()).await.unwrap();
    service.unseal(init.shares[1].clone()).await.unwrap();
    let admin = auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    let init_r = service
        .rekey_init(
            &ctx(admin, "r-cf-init"),
            RekeyInitRequest {
                new_shares: 4,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    let u1 = service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!u1.complete);

    let u2 = service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .expect("must return Ok with new shares so generation 2 is not locked out");
    assert!(u2.complete);
    assert_eq!(u2.status.generation, 2);
    assert!(!u2.status.active);
    let new_shares = u2.shares.expect("new shares must be returned");
    assert_eq!(new_shares.len(), 4);
    let warning = u2.audit_warning.expect("warning must report commit failure");
    assert!(warning.contains("simulated in-memory commit failure"));

    // Storage actually holds generation 2 and session is cleared.
    assert_eq!(storage.get_seal_metadata().await.unwrap().unwrap().generation, 2);
    assert!(!service.rekey_status().await.active);
    assert!(audit.events().iter().any(|e| e.action == "sys.rekey_complete"));
}

#[tokio::test]
async fn forensic_audit_emits_failed_crypto_ops_and_safe_token_create_details() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let pubkey = h.service.audit_pubkey().await.expect("audit pubkey");

    let mut req = default_key_req("default", "forensic-key");
    req.require_aad = true;
    req.max_payload_bytes = 16;
    let spec = h
        .service
        .create_key_spec(&ctx(admin.clone(), "r-fk"), req)
        .await
        .unwrap();

    // Missing AAD on encrypt -> AuditOutcome::Error / AAD_REQUIRED.
    assert_eq!(
        h.service
            .encrypt(
                &ctx(admin.clone(), "r-enc-noaad"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    plaintext: SecretBytes::from_slice(b"hi"),
                    aad: None,
                },
            )
            .await
            .unwrap_err(),
        CoreError::AadRequired
    );
    // Payload too large -> AuditOutcome::Error / PAYLOAD_TOO_LARGE.
    assert!(matches!(
        h.service
            .encrypt(
                &ctx(admin.clone(), "r-enc-big"),
                EncryptRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    plaintext: SecretBytes::from_slice(&[0u8; 32]),
                    aad: Some(b"ctx".to_vec()),
                },
            )
            .await
            .unwrap_err(),
        CoreError::PayloadTooLarge { .. }
    ));

    // Valid encrypt then tampered decrypt with AAD -> CryptoError + aad_sha256.
    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-enc-ok"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "forensic-key".into(),
                plaintext: SecretBytes::from_slice(b"secret"),
                aad: Some(b"tenant-a".to_vec()),
            },
        )
        .await
        .unwrap();
    let expected_aad_sha = encode_hex_32(&Sha256::digest(b"tenant-b").into());
    assert!(matches!(
        h.service
            .decrypt(
                &ctx(admin.clone(), "r-dec-badaad"),
                DecryptRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    ciphertext: enc.ciphertext.clone(),
                    aad: Some(b"tenant-b".to_vec()),
                    key_version: None,
                },
            )
            .await
            .unwrap_err(),
        CoreError::CryptoError(_)
    ));

    // Wrong usage on decrypt_data_key -> InvalidInput.
    assert!(matches!(
        h.service
            .decrypt_data_key(
                &ctx(admin.clone(), "r-ddk-wrong"),
                DecryptDataKeyRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    wrapped_key: enc.ciphertext.clone(),
                    aad: Some(b"tenant-a".to_vec()),
                    key_version: None,
                },
            )
            .await
            .unwrap_err(),
        CoreError::InvalidInput(_)
    ));

    // Disable key -> KeyDisabled audited as Denied.
    h.service
        .update_key_spec_policy(
            &ctx(admin.clone(), "r-disable"),
            UpdateKeySpecPolicyRequest {
                namespace: "default".into(),
                name: "forensic-key".into(),
                allowed_ops: None,
                min_decryption_version: None,
                require_aad: None,
                max_payload_bytes: None,
                rotation_policy: None,
                state: Some(KeyState::Disabled),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .generate_data_key(
                &ctx(admin.clone(), "r-gdk-disabled"),
                GenerateDataKeyRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    aad: Some(b"ctx".to_vec()),
                    return_plaintext: true,
                },
            )
            .await
            .unwrap_err(),
        CoreError::KeyDisabled
    );

    // Fail-closed: if audit sink fails while recording a failed crypto op, return AuditUnavailable.
    h.audit.set_fail(true);
    assert!(matches!(
        h.service
            .rewrap(
                &ctx(admin.clone(), "r-rw-auditfail"),
                RewrapRequest {
                    namespace: "default".into(),
                    key_spec: "forensic-key".into(),
                    ciphertext: enc.ciphertext,
                    aad: Some(b"tenant-a".to_vec()),
                    key_version: None,
                },
            )
            .await
            .unwrap_err(),
        CoreError::AuditUnavailable(_)
    ));
    h.audit.set_fail(false);

    // Token creation emits safe details (no raw token).
    let policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-pol"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "reader".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::KeyRead],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let tok = h
        .service
        .create_token(
            &ctx(admin.clone(), "r-tok"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "safe-tok".into(),
                policy_ids: vec![policy.id],
                ttl_secs: 7_200,
            },
        )
        .await
        .unwrap();
    let raw_tok_str = std::str::from_utf8(tok.token.as_bytes()).unwrap();

    // Auth failure helper emits auth.failed and increments metric.
    h.service
        .record_auth_failure(
            Some(AuthMethod::ScopedToken),
            "r-authfail".into(),
            Some("10.0.0.5".into()),
            "UNAUTHENTICATED",
        )
        .await
        .unwrap();

    let events = h.audit.events();
    let by_req = |id: &str| events.iter().find(|e| e.request_id == id).unwrap();

    let noaad = by_req("r-enc-noaad");
    assert_eq!(noaad.outcome, AuditOutcome::Error);
    assert_eq!(noaad.error_code.as_deref(), Some("AAD_REQUIRED"));
    assert_eq!(noaad.namespace_id, Some(spec.namespace_id));
    assert_eq!(noaad.resource_key_spec.as_deref(), Some("forensic-key"));

    let big = by_req("r-enc-big");
    assert_eq!(big.outcome, AuditOutcome::Error);
    assert_eq!(big.error_code.as_deref(), Some("PAYLOAD_TOO_LARGE"));

    let bad_aad = by_req("r-dec-badaad");
    assert_eq!(bad_aad.outcome, AuditOutcome::Error);
    assert_eq!(bad_aad.error_code.as_deref(), Some("CRYPTO_ERROR"));
    assert_eq!(bad_aad.resource_key_version, Some(1));
    assert_eq!(bad_aad.aad_sha256.as_deref(), Some(expected_aad_sha.as_str()));

    let ddk_wrong = by_req("r-ddk-wrong");
    assert_eq!(ddk_wrong.outcome, AuditOutcome::Error);
    assert_eq!(ddk_wrong.error_code.as_deref(), Some("INVALID_INPUT"));

    let gdk_dis = by_req("r-gdk-disabled");
    assert_eq!(gdk_dis.outcome, AuditOutcome::Denied);
    assert_eq!(gdk_dis.error_code.as_deref(), Some("KEY_DISABLED"));

    let tok_ev = by_req("r-tok");
    assert_eq!(tok_ev.action, "token.create");
    assert_eq!(
        tok_ev.details,
        Some(serde_json::json!({
            "target_token_id": tok.metadata.id,
            "policy_ids": [policy.id],
            "ttl_secs": 7_200u64,
        }))
    );
    assert!(!serde_json::to_string(tok_ev).unwrap().contains(raw_tok_str));

    let af = by_req("r-authfail");
    assert_eq!(af.action, "auth.failed");
    assert_eq!(af.outcome, AuditOutcome::Denied);
    assert_eq!(af.error_code.as_deref(), Some("UNAUTHENTICATED"));
    assert_eq!(af.auth_method, Some(AuthMethod::ScopedToken));

    let signed: Vec<AuditEvent> = events
        .into_iter()
        .filter(|e| e.chain_status == ChainStatus::Signed)
        .collect();
    verify_events(&signed, &pubkey).expect("signed audit chain must verify");
}

#[tokio::test]
async fn day2_update_policy_list_bindings_and_key_versions_enforce_rbac_and_hygiene() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    // Create PolicyAdmin-only principal.
    let pol_admin_pol = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-pa"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "pol-admin".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::PolicyAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pa_tok = h
        .service
        .create_token(
            &ctx(admin.clone(), "r-pa-tok"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "pa-svc".into(),
                policy_ids: vec![pol_admin_pol.id],
                ttl_secs: 3_600,
            },
        )
        .await
        .unwrap();
    let pol_admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(pa_tok.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Create target policy & binding.
    let app_pol = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-app-pol"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "app-rw".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "app-*".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let binding = h
        .service
        .bind_policy(
            &ctx(admin.clone(), "r-bind"),
            BindPolicyRequest {
                namespace: "default".into(),
                policy_name: "app-rw".into(),
                subject_type: SubjectType::Principal,
                subject_id: "principal:app-1".into(),
            },
        )
        .await
        .unwrap();

    // PolicyAdmin can update non-SystemAdmin policy in place while preserving bindings.
    let updated = h
        .service
        .update_policy(
            &ctx(pol_admin.clone(), "r-upd"),
            "default".into(),
            "app-rw".into(),
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "app-*".into(),
                actions: vec![Action::Encrypt, Action::Decrypt],
                algorithms: Vec::new(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(updated.id, app_pol.id);
    assert_eq!(updated.rules[0].actions.len(), 2);

    let bindings = h
        .service
        .list_policy_bindings(&ctx(pol_admin.clone(), "r-lb"), "default".into(), "app-rw".into())
        .await
        .unwrap();
    assert_eq!(bindings, vec![binding]);

    // PolicyAdmin CANNOT escalate a policy to include Action::SystemAdmin.
    assert_eq!(
        h.service
            .update_policy(
                &ctx(pol_admin.clone(), "r-esc"),
                "default".into(),
                "app-rw".into(),
                vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::SystemAdmin],
                    algorithms: Vec::new(),
                }],
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    );
    // PolicyAdmin CANNOT tamper with an existing SystemAdmin policy either.
    assert_eq!(
        h.service
            .update_policy(
                &ctx(pol_admin, "r-esc-sys"),
                "default".into(),
                "system-admin".into(),
                vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::KeyRead],
                    algorithms: Vec::new(),
                }],
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    );

    // list_key_versions returns metadata only (no wrapped_dek / wrap_nonce).
    h.service
        .create_key_spec(&ctx(admin.clone(), "r-kv-ck"), default_key_req("default", "ver-key"))
        .await
        .unwrap();
    h.service
        .rotate_key_spec(&ctx(admin.clone(), "r-kv-rot"), "default".into(), "ver-key".into())
        .await
        .unwrap();
    let versions = h
        .service
        .list_key_versions(&ctx(admin, "r-kv-list"), "default".into(), "ver-key".into())
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].version, 1);
    assert_eq!(versions[0].state, VersionState::DecryptOnly);
    assert_eq!(versions[1].version, 2);
    assert_eq!(versions[1].state, VersionState::Active);
    let json = serde_json::to_string(&versions).unwrap();
    assert!(!json.contains("wrapped_dek"));
    assert!(!json.contains("wrap_nonce"));
}

#[tokio::test]
async fn pagination_boundaries_across_list_apis() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    for i in 0..4 {
        h.service
            .create_namespace(&ctx(admin.clone(), &format!("r-ns-{i}")), format!("ns-{i}"))
            .await
            .unwrap();
        h.service
            .create_key_spec(
                &ctx(admin.clone(), &format!("r-k-{i}")),
                default_key_req("default", &format!("key-{i}")),
            )
            .await
            .unwrap();
        let pol = h
            .service
            .create_policy(
                &ctx(admin.clone(), &format!("r-p-{i}")),
                CreatePolicyRequest {
                    namespace: "default".into(),
                    name: format!("pol-{i}"),
                    rules: vec![PolicyRule {
                        effect: Effect::Allow,
                        key_spec_pattern: "*".into(),
                        actions: vec![Action::KeyRead],
                        algorithms: Vec::new(),
                    }],
                },
            )
            .await
            .unwrap();
        h.service
            .create_token(
                &ctx(admin.clone(), &format!("r-t-{i}")),
                CreateTokenRequest {
                    namespace: "default".into(),
                    name: format!("tok-{i}"),
                    policy_ids: vec![pol.id],
                    ttl_secs: 3_600,
                },
            )
            .await
            .unwrap();
    }

    // Namespaces: 1 default + 4 created = 5 total.
    let ns_p1 = h
        .service
        .list_namespaces_paged(&ctx(admin.clone(), "r-np1"), Pagination { offset: 0, limit: 2 })
        .await
        .unwrap();
    assert_eq!(ns_p1.total, 5);
    assert_eq!(ns_p1.items.len(), 2);
    assert_eq!(ns_p1.next_offset, Some(2));
    let ns_p2 = h
        .service
        .list_namespaces_paged(&ctx(admin.clone(), "r-np2"), Pagination { offset: 4, limit: 2 })
        .await
        .unwrap();
    assert_eq!(ns_p2.items.len(), 1);
    assert_eq!(ns_p2.next_offset, None);
    let ns_empty = h
        .service
        .list_namespaces_paged(&ctx(admin.clone(), "r-np3"), Pagination { offset: 10, limit: 0 })
        .await
        .unwrap();
    assert!(ns_empty.items.is_empty());
    assert_eq!(ns_empty.next_offset, None);

    // Keys: 4 total, exact boundary with limit=2.
    let k_p1 = h
        .service
        .list_key_specs_paged(
            &ctx(admin.clone(), "r-kp1"),
            "default".into(),
            Pagination { offset: 0, limit: 2 },
        )
        .await
        .unwrap();
    assert_eq!(k_p1.total, 4);
    assert_eq!(k_p1.next_offset, Some(2));
    let k_p2 = h
        .service
        .list_key_specs_paged(
            &ctx(admin.clone(), "r-kp2"),
            "default".into(),
            Pagination { offset: 2, limit: 2 },
        )
        .await
        .unwrap();
    assert_eq!(k_p2.items.len(), 2);
    assert_eq!(k_p2.next_offset, None);

    // Policies: 1 system-admin + 4 created = 5 total; limit > 500 clamped cleanly.
    let p_all = h
        .service
        .list_policies_paged(
            &ctx(admin.clone(), "r-pp"),
            "default".into(),
            Pagination { offset: 0, limit: 999 },
        )
        .await
        .unwrap();
    assert_eq!(p_all.total, 5);
    assert_eq!(p_all.items.len(), 5);
    assert_eq!(p_all.next_offset, None);

    // Tokens: 1 bootstrap + 4 created = 5 total.
    let t_p1 = h
        .service
        .list_tokens_paged(
            &ctx(admin, "r-tp"),
            "default".into(),
            Pagination { offset: 0, limit: 3 },
        )
        .await
        .unwrap();
    assert_eq!(t_p1.total, 5);
    assert_eq!(t_p1.items.len(), 3);
    assert_eq!(t_p1.next_offset, Some(3));
}

#[tokio::test]
async fn metrics_prometheus_render_and_service_hooks() {
    let m = VaultMetrics::new();
    m.record_request("encrypt", "ok", 0.002);
    m.record_request("encrypt", "error", 0.25);
    m.record_auth_failure("token");
    m.record_cache_hit();
    m.record_cache_miss();
    m.record_cache_miss();
    m.record_rotation(true);
    m.record_rotation(false);
    m.record_rate_limited("unseal");
    m.record_tls_reload(true);

    let out = m.render_prometheus(SealState::Unsealed);
    assert!(out.contains("tirocrypt_seal_state{state=\"unsealed\"} 1"));
    assert!(out.contains("tirocrypt_seal_state{state=\"sealed\"} 0"));
    assert!(out.contains("tirocrypt_seal_state{state=\"uninitialized\"} 0"));
    assert!(out.contains("tirocrypt_requests_total{op=\"encrypt\",outcome=\"ok\"} 1"));
    assert!(out.contains("tirocrypt_requests_total{op=\"encrypt\",outcome=\"error\"} 1"));
    assert!(out.contains("tirocrypt_request_duration_seconds_bucket{op=\"encrypt\",le=\"0.0025\"} 1"));
    assert!(out.contains("tirocrypt_request_duration_seconds_bucket{op=\"encrypt\",le=\"0.25\"} 2"));
    assert!(out.contains("tirocrypt_request_duration_seconds_bucket{op=\"encrypt\",le=\"+Inf\"} 2"));
    assert!(out.contains("tirocrypt_request_duration_seconds_count{op=\"encrypt\"} 2"));
    assert!(out.contains("tirocrypt_auth_failures_total{method=\"token\"} 1"));
    assert!(out.contains("tirocrypt_cache_hits_total 1"));
    assert!(out.contains("tirocrypt_cache_misses_total 2"));
    assert!(out.contains("tirocrypt_rotations_total{outcome=\"ok\"} 1"));
    assert!(out.contains("tirocrypt_rotations_total{outcome=\"error\"} 1"));
    assert!(out.contains("tirocrypt_rate_limited_total{tier=\"unseal\"} 1"));
    assert!(out.contains("tirocrypt_tls_reloads_total{outcome=\"ok\"} 1"));

    // Verify VaultService wires cache + scheduler + auth failure + reopen hooks.
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    let mut req = default_key_req("default", "sched-m");
    req.rotation_policy = RotationPolicy {
        auto_rotate: true,
        interval_secs: Some(3_600),
        next_rotation_at: None,
    };
    h.service
        .create_key_spec(&ctx(admin.clone(), "r-sm"), req)
        .await
        .unwrap();
    // Second call within cache TTL exercises cache hits for namespace, policies, and KEK.
    h.service
        .get_key_spec(&ctx(admin, "r-sm-get"), "default".into(), "sched-m".into())
        .await
        .unwrap();
    h.clock.advance(Duration::seconds(3_601));
    assert_eq!(h.service.scheduler().tick_once().await.unwrap(), 1);
    h.service
        .record_auth_failure(Some(AuthMethod::Mtls), "r-af".into(), None, "UNAUTHENTICATED")
        .await
        .unwrap();
    h.service.reopen_audit_sinks().await.unwrap();

    let svc_out = h
        .service
        .metrics()
        .render_prometheus(h.service.seal_status().await.state);
    assert!(svc_out.contains("tirocrypt_rotations_total{outcome=\"ok\"} 1"));
    assert!(svc_out.contains("tirocrypt_auth_failures_total{method=\"mtls\"} 1"));
    assert!(
        svc_out.contains("tirocrypt_cache_hits_total ")
            && !svc_out.contains("tirocrypt_cache_hits_total 0\n")
    );
    assert!(
        svc_out.contains("tirocrypt_cache_misses_total ")
            && !svc_out.contains("tirocrypt_cache_misses_total 0\n")
    );
}

#[tokio::test]
async fn rekey_post_commit_audit_failure_still_returns_new_shares() {
    struct FailOnActionAuditSink {
        inner: FaultableAuditSink,
        fail_action: &'static str,
    }

    #[async_trait]
    impl AuditSink for FailOnActionAuditSink {
        async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
            if event.action == self.fail_action {
                return Err(CoreError::AuditUnavailable("disk full on rekey_complete".into()));
            }
            self.inner.record(event).await
        }
        async fn last_chain_link(
            &self,
            node_id: &str,
        ) -> Result<Option<(u64, [u8; 32])>, CoreError> {
            self.inner.last_chain_link(node_id).await
        }
        async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
            self.inner.query(q).await
        }
    }

    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(ShamirSeal::new_uninitialized());
    let audit = Arc::new(FailOnActionAuditSink {
        inner: FaultableAuditSink::new(),
        fail_action: "sys.rekey_complete",
    });
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-rk-auditfail".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit,
        clock.clone(),
    );
    let auth = TokenAuthenticator::new(storage, seal.clone(), clock);

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    service.unseal(init.shares[0].clone()).await.unwrap();
    service.unseal(init.shares[1].clone()).await.unwrap();
    let admin = auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    let init_r = service
        .rekey_init(
            &ctx(admin.clone(), "r-rk-af-init"),
            RekeyInitRequest {
                new_shares: 4,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    let u1 = service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!u1.complete);
    assert!(u1.audit_warning.is_none());

    let u2 = service
        .rekey_update(RekeyUpdateRequest {
            nonce: init_r.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .expect("post-commit audit failure must NOT drop new shares");
    assert!(u2.complete);
    assert!(u2.audit_warning.is_some());
    assert_eq!(u2.status.generation, 2);
    let new_shares = u2.shares.expect("new shares must still be returned");
    assert_eq!(new_shares.len(), 4);

    // Seal and prove old shares fail while returned new shares unseal cleanly.
    service.seal(&ctx(admin, "r-rk-af-seal")).await.unwrap();
    assert!(service.unseal(init.shares[0].clone()).await.unwrap().sealed);
    assert_eq!(
        service.unseal(init.shares[1].clone()).await.unwrap_err(),
        CoreError::CanaryMismatch
    );
    assert!(service.unseal(new_shares[0].clone()).await.unwrap().sealed);
    let unsealed = service.unseal(new_shares[3].clone()).await.unwrap();
    assert!(!unsealed.sealed);
    assert_eq!(service.seal_status().await.generation, 2);
}

#[tokio::test]
async fn batch_forensic_audit_records_upfront_error_and_item_error_counts() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    let mut req = default_key_req("default", "batch-forensic");
    req.require_aad = true;
    h.service
        .create_key_spec(&ctx(admin.clone(), "r-bf-ck"), req)
        .await
        .unwrap();

    let secret_pt = b"super-secret-batch-pt";
    let raw_aad = b"super-secret-batch-aad";
    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-bf-enc"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "batch-forensic".into(),
                plaintext: SecretBytes::from_slice(secret_pt),
                aad: Some(raw_aad.to_vec()),
            },
        )
        .await
        .unwrap();

    // Partial failure in batch_decrypt: 1 valid + 1 wrong AAD + 1 missing AAD.
    let partial = h
        .service
        .batch_decrypt(
            &ctx(admin.clone(), "r-bf-partial"),
            "default".into(),
            "batch-forensic".into(),
            vec![
                BatchDecryptItem {
                    ciphertext: enc.ciphertext.clone(),
                    aad: Some(raw_aad.to_vec()),
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: enc.ciphertext.clone(),
                    aad: Some(b"wrong-aad".to_vec()),
                    key_version: None,
                },
                BatchDecryptItem {
                    ciphertext: enc.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                },
            ],
        )
        .await
        .unwrap();
    assert!(partial[0].is_ok());
    assert!(matches!(partial[1], Err(CoreError::CryptoError(_))));
    assert!(matches!(partial[2], Err(CoreError::AadRequired)));

    // All-failed batch_decrypt emits AuditOutcome::Error with error_counts.
    let all_fail = h
        .service
        .batch_decrypt(
            &ctx(admin.clone(), "r-bf-allfail"),
            "default".into(),
            "batch-forensic".into(),
            vec![BatchDecryptItem {
                ciphertext: enc.ciphertext.clone(),
                aad: None,
                key_version: None,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(all_fail[0], Err(CoreError::AadRequired)));

    // Disable key -> upfront batch_encrypt failure emits audit_crypto_error (Denied / KEY_DISABLED).
    h.service
        .update_key_spec_policy(
            &ctx(admin.clone(), "r-bf-disable"),
            UpdateKeySpecPolicyRequest {
                namespace: "default".into(),
                name: "batch-forensic".into(),
                allowed_ops: None,
                min_decryption_version: None,
                require_aad: None,
                max_payload_bytes: None,
                rotation_policy: None,
                state: Some(KeyState::Disabled),
            },
        )
        .await
        .unwrap();
    let err = h
        .service
        .batch_encrypt(
            &ctx(admin, "r-bf-enc-dis"),
            "default".into(),
            "batch-forensic".into(),
            vec![BatchEncryptItem {
                plaintext: SecretBytes::from_slice(secret_pt),
                aad: Some(raw_aad.to_vec()),
            }],
        )
        .await
        .unwrap_err();
    assert_eq!(err, CoreError::KeyDisabled);

    let events = h.audit.events();
    let by_req = |id: &str| {
        events
            .iter()
            .find(|e| e.request_id == id && !e.action.ends_with(".item"))
            .unwrap()
    };

    let failures: Vec<_> = events
        .iter()
        .filter(|e| e.request_id == "r-bf-partial" && e.action == "data.batch_decrypt.item")
        .collect();
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[0].outcome, AuditOutcome::Error);
    assert_eq!(failures[0].error_code.as_deref(), Some("CRYPTO_ERROR"));
    assert_eq!(failures[0].resource_key_version, Some(enc.key_version));
    assert_eq!(
        failures[0].aad_sha256,
        Some(encode_hex_32(&Sha256::digest(b"wrong-aad").into()))
    );
    assert_eq!(failures[1].aad_sha256, None);
    assert!(!serde_json::to_string(&failures)
        .unwrap()
        .contains("wrong-aad"));

    let partial_ev = by_req("r-bf-partial");
    assert_eq!(partial_ev.action, "data.batch_decrypt");
    assert_eq!(partial_ev.outcome, AuditOutcome::Success);
    assert_eq!(partial_ev.error_code.as_deref(), Some("PARTIAL_FAILURE"));
    assert_eq!(
        partial_ev.details,
        Some(serde_json::json!({
            "total": 3,
            "succeeded": 1,
            "failed": 2,
            "error_counts": {
                "AAD_REQUIRED": 1,
                "CRYPTO_ERROR": 1,
            }
        }))
    );
    let partial_json = serde_json::to_string(partial_ev).unwrap();
    assert!(!partial_json.contains("super-secret-batch-pt"));
    assert!(!partial_json.contains("super-secret-batch-aad"));

    let allfail_ev = by_req("r-bf-allfail");
    assert_eq!(allfail_ev.outcome, AuditOutcome::Error);
    assert_eq!(allfail_ev.error_code.as_deref(), Some("ALL_FAILED"));
    assert_eq!(
        allfail_ev.details,
        Some(serde_json::json!({
            "total": 1,
            "succeeded": 0,
            "failed": 1,
            "error_counts": {
                "AAD_REQUIRED": 1,
            }
        }))
    );

    let enc_dis_ev = by_req("r-bf-enc-dis");
    assert_eq!(enc_dis_ev.action, "data.batch_encrypt");
    assert_eq!(enc_dis_ev.outcome, AuditOutcome::Denied);
    assert_eq!(enc_dis_ev.error_code.as_deref(), Some("KEY_DISABLED"));
    assert_eq!(enc_dis_ev.resource_key_spec.as_deref(), Some("batch-forensic"));
}

// ---------------------------------------------------------------------------
// Auto-Unseal Lifecycle, Migration, and Audit Tests
// ---------------------------------------------------------------------------

struct MockRootKeyWrapper {
    seal_type: &'static str,
    key_id: String,
    key: [u8; 32],
    fail_wrap: AtomicBool,
    fail_unwrap: AtomicBool,
    /// When non-zero, decrements on each `unwrap` and fails once it reaches 0.
    fail_unwrap_after: std::sync::atomic::AtomicUsize,
}

impl MockRootKeyWrapper {
    fn new(seal_type: &'static str, key_id: &str, key_byte: u8) -> Self {
        Self {
            seal_type,
            key_id: key_id.to_string(),
            key: [key_byte; 32],
            fail_wrap: AtomicBool::new(false),
            fail_unwrap: AtomicBool::new(false),
            fail_unwrap_after: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }

    fn keystream_block(key: &[u8; 32], aad: &[u8], tag_kind: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(key);
        h.update(tag_kind);
        h.update((aad.len() as u64).to_be_bytes());
        h.update(aad);
        h.finalize().into()
    }

    fn mac_tag(key: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(key);
        h.update(b"mock-mac");
        h.update((aad.len() as u64).to_be_bytes());
        h.update(aad);
        h.update((ct.len() as u64).to_be_bytes());
        h.update(ct);
        h.finalize().into()
    }
}

#[async_trait]
impl RootKeyWrapper for MockRootKeyWrapper {
    fn seal_type(&self) -> &'static str {
        self.seal_type
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        if self.fail_wrap.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("mock wrap outage".into()));
        }
        let ks = Self::keystream_block(&self.key, aad, b"mock-enc");
        let pt = plaintext.as_bytes();
        let mut ct = Vec::with_capacity(pt.len() + 32);
        for (i, b) in pt.iter().enumerate() {
            ct.push(b ^ ks[i % ks.len()]);
        }
        let tag = Self::mac_tag(&self.key, aad, &ct);
        ct.extend_from_slice(&tag);
        Ok(WrappedKeyBlob {
            seal_type: self.seal_type.to_string(),
            key_id: self.key_id.clone(),
            mechanism: "mock-sha256-ctr".to_string(),
            ciphertext: ct,
        })
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        if self.fail_unwrap.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("mock unwrap outage".into()));
        }
        let rem = self.fail_unwrap_after.load(Ordering::SeqCst);
        if rem != usize::MAX {
            if rem == 0 {
                return Err(CoreError::StorageError("mock unwrap delayed outage".into()));
            }
            self.fail_unwrap_after.store(rem - 1, Ordering::SeqCst);
        }
        if blob.seal_type != self.seal_type || blob.key_id != self.key_id || blob.ciphertext.len() < 32 {
            return Err(CoreError::CryptoError("mock wrapper metadata mismatch".into()));
        }
        let split = blob.ciphertext.len() - 32;
        let (ct, tag) = blob.ciphertext.split_at(split);
        let expected_tag = Self::mac_tag(&self.key, aad, ct);
        if tag != expected_tag {
            return Err(CoreError::CryptoError("mock unwrap authentication failed".into()));
        }
        let ks = Self::keystream_block(&self.key, aad, b"mock-enc");
        let mut pt = Vec::with_capacity(ct.len());
        for (i, b) in ct.iter().enumerate() {
            pt.push(b ^ ks[i % ks.len()]);
        }
        Ok(SecretBytes::from_slice(&pt))
    }
}

struct AutoHarness {
    service: VaultService,
    storage: Arc<InMemoryStorage>,
    seal: Arc<AutoSeal>,
    audit: Arc<FaultableAuditSink>,
    auth: TokenAuthenticator,
}

fn make_auto_harness(wrapper: Option<Arc<MockRootKeyWrapper>>) -> AutoHarness {
    let storage = Arc::new(InMemoryStorage::new());
    let dyn_wrapper = wrapper.map(|w| w as Arc<dyn RootKeyWrapper>);
    let seal = Arc::new(AutoSeal::new_uninitialized(dyn_wrapper));
    let ciphers = Arc::new(CipherRegistry::new_default());
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-auto-1".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        ciphers,
        audit.clone(),
        clock.clone(),
    );
    let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock);
    AutoHarness {
        service,
        storage,
        seal,
        audit,
        auth,
    }
}

struct FailOnActionAuditSink {
    inner: FaultableAuditSink,
    fail_action: &'static str,
    enabled: AtomicBool,
}

impl FailOnActionAuditSink {
    fn new(fail_action: &'static str) -> Self {
        Self {
            inner: FaultableAuditSink::new(),
            fail_action,
            enabled: AtomicBool::new(true),
        }
    }
}

#[async_trait]
impl AuditSink for FailOnActionAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        if self.enabled.load(Ordering::SeqCst) && event.action == self.fail_action {
            return Err(CoreError::AuditUnavailable("injected action audit failure".into()));
        }
        self.inner.record(event).await
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        self.inner.last_chain_link(node_id).await
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        self.inner.query(q).await
    }
}

#[tokio::test]
async fn auto_seal_init_auto_unseals_and_audits_safely() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "key-v1", 0x42));
    let h = make_auto_harness(Some(wrapper));

    let pre = h.service.seal_status().await;
    assert_eq!(pre.state, SealState::Uninitialized);
    assert_eq!(pre.seal_type, "mock_kms");
    assert!(pre.auto_unseal_enabled);

    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert!(init.auto_unseal_warning.is_none());
    assert_eq!(init.shares.len(), 3);
    assert_eq!(init.metadata.seal_type, "mock_kms");

    let status = h.service.seal_status().await;
    assert_eq!(status.state, SealState::Unsealed);
    assert_eq!(status.seal_type, "mock_kms");
    assert!(status.auto_unseal_enabled);
    assert_eq!(status.generation, 1);

    let pubkey = h.service.audit_pubkey().await.expect("audit pubkey");
    let events = h.audit.events();
    let init_ev = events.iter().find(|e| e.action == "sys.init").unwrap();
    assert_eq!(init_ev.chain_status, ChainStatus::UnsealedPending);
    let auto_ev = events
        .iter()
        .find(|e| e.action == "sys.auto_unseal_complete")
        .unwrap();
    assert_eq!(auto_ev.chain_status, ChainStatus::Signed);
    assert!(auto_ev.signature.is_some());
    assert_eq!(
        auto_ev.details,
        Some(serde_json::json!({
            "seal_type": "mock_kms",
            "generation": 1,
            "key_id": "key-v1",
        }))
    );

    // Verify signed chain passes verification and contains zero secret bytes.
    let signed: Vec<_> = events
        .iter()
        .filter(|e| e.chain_status == ChainStatus::Signed)
        .cloned()
        .collect();
    verify_events(&signed, &pubkey).unwrap();

    let ev_json = serde_json::to_string(&events).unwrap();
    let token_str = std::str::from_utf8(init.bootstrap_token.as_bytes()).unwrap();
    assert!(!ev_json.contains(token_str));
    if let Some(ct) = &init.metadata.auto_seal_ciphertext {
        assert!(!ev_json.contains(&encode_hex_32(ct[..32].try_into().unwrap())));
    }

    // Bootstrap token works immediately.
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .expect("bootstrap principal");
    let ns = h
        .service
        .create_namespace(&ctx(admin, "r-auto-ns"), "apps".into())
        .await
        .unwrap();
    assert_eq!(ns.name, "apps");
}

#[tokio::test]
async fn auto_seal_init_with_write_only_wrapper_persists_nothing() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "write-only", 0x33));
    wrapper.fail_unwrap.store(true, Ordering::SeqCst);
    let h = make_auto_harness(Some(wrapper));

    let err = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::StorageError(_)));
    assert!(h.storage.get_seal_metadata().await.unwrap().is_none());
    assert_eq!(h.service.seal_status().await.state, SealState::Uninitialized);
    assert!(h.service.seal_status().await.auto_unseal_enabled);
}

#[tokio::test]
async fn auto_seal_init_post_persist_unwrap_failure_returns_credentials_and_stays_sealed() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "flaky", 0x55));
    // Allow initialize()'s wrap/unwrap round-trip (1st unwrap), fail post-persist auto_unseal (2nd unwrap).
    wrapper.fail_unwrap_after.store(1, Ordering::SeqCst);
    let h = make_auto_harness(Some(wrapper.clone()));

    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .expect("init must still return shares and bootstrap token");
    assert_eq!(init.shares.len(), 3);
    assert!(!init.bootstrap_token.as_bytes().is_empty());
    let warning = init.auto_unseal_warning.expect("auto_unseal_warning");
    assert!(warning.contains("Sealed"));
    assert!(warning.contains("STORAGE_ERROR"));
    assert!(!warning.contains("mock unwrap delayed outage"));
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    let events = h.audit.events();
    let failed = events
        .iter()
        .find(|e| e.action == "sys.auto_unseal_failed")
        .expect("sys.auto_unseal_failed");
    assert_eq!(failed.outcome, AuditOutcome::Error);
    assert_eq!(failed.error_code.as_deref(), Some("STORAGE_ERROR"));
    assert_eq!(
        failed.details,
        Some(serde_json::json!({
            "seal_type": "mock_kms",
            "generation": 1,
            "key_id": "flaky",
        }))
    );

    // Recovery shares still unseal while wrapper is failing.
    h.service.unseal(init.shares[0].clone()).await.unwrap();
    let progress = h.service.unseal(init.shares[1].clone()).await.unwrap();
    assert!(!progress.sealed);
    assert_eq!(h.service.seal_status().await.state, SealState::Unsealed);
}

#[tokio::test]
async fn auto_seal_init_post_persist_audit_failure_returns_credentials_and_fails_safe_sealed() {
    let storage = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "audit-fail", 0x66));
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(
        wrapper as Arc<dyn RootKeyWrapper>,
    )));
    let audit = Arc::new(FailOnActionAuditSink::new("sys.auto_unseal_complete"));
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-auto-af".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        clock.clone(),
    );

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .expect("init must return credentials even when post-persist audit fails");
    assert_eq!(init.shares.len(), 3);
    assert!(init.auto_unseal_warning.is_some());
    assert_eq!(service.seal_status().await.state, SealState::Sealed);
    assert!(service.cache().get_token_hash_key().is_none());
    assert!(!service.audit_chain().has_keypair().await);

    // Once audit recovers, manual auto_unseal succeeds cleanly.
    audit.enabled.store(false, Ordering::SeqCst);
    let st = service.auto_unseal().await.unwrap();
    assert_eq!(st.state, SealState::Unsealed);
    let auth = TokenAuthenticator::new(storage, seal, clock);
    assert!(auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn auto_seal_stays_sealed_after_seal_supports_retry_outage_and_shamir_recovery() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "key-main", 0x77));
    let h = make_auto_harness(Some(wrapper.clone()));

    // Uninitialized auto_unseal returns Uninitialized.
    assert_eq!(
        h.service.auto_unseal().await.unwrap_err(),
        CoreError::Uninitialized
    );

    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Idempotent auto_unseal while already Unsealed does not emit duplicate audit events.
    let before_count = h
        .audit
        .events()
        .iter()
        .filter(|e| e.action == "sys.auto_unseal_complete")
        .count();
    assert_eq!(
        h.service.auto_unseal().await.unwrap().state,
        SealState::Unsealed
    );
    let after_count = h
        .audit
        .events()
        .iter()
        .filter(|e| e.action == "sys.auto_unseal_complete")
        .count();
    assert_eq!(before_count, after_count);

    // Emergency seal stays Sealed (never re-unseals automatically).
    h.service.seal(&ctx(admin.clone(), "r-seal")).await.unwrap();
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);

    // Wrapper outage on auto_unseal keeps node Sealed and emits sys.auto_unseal_failed.
    wrapper.fail_unwrap.store(true, Ordering::SeqCst);
    let err = h.service.auto_unseal().await.unwrap_err();
    assert!(matches!(err, CoreError::StorageError(_)));
    assert_eq!(h.service.seal_status().await.state, SealState::Sealed);
    assert!(h
        .audit
        .events()
        .iter()
        .any(|e| e.action == "sys.auto_unseal_failed" && e.outcome == AuditOutcome::Error));

    // Shamir recovery shares unseal even while wrapper is offline.
    assert!(h.service.unseal(init.shares[0].clone()).await.unwrap().sealed);
    assert!(!h.service.unseal(init.shares[2].clone()).await.unwrap().sealed);
    assert_eq!(h.service.seal_status().await.state, SealState::Unsealed);

    // Seal again, restore wrapper, and auto_unseal re-unseals cleanly.
    h.service.seal(&ctx(admin, "r-seal-2")).await.unwrap();
    wrapper.fail_unwrap.store(false, Ordering::SeqCst);
    let st = h.service.auto_unseal().await.unwrap();
    assert_eq!(st.state, SealState::Unsealed);
    assert!(st.auto_unseal_enabled);
}

#[tokio::test]
async fn auto_unseal_reloads_latest_metadata_from_storage_while_sealed() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "key-peer", 0x88));
    let h = make_auto_harness(Some(wrapper.clone()));
    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Seal local node so its cached metadata stays at generation 1.
    h.service.seal(&ctx(admin, "r-peer-seal")).await.unwrap();
    assert_eq!(h.seal.metadata().unwrap().generation, 1);

    // Simulate a peer node rekeying storage to generation 2 using a separate AutoSeal instance.
    let gen1_meta = h.storage.get_seal_metadata().await.unwrap().unwrap();
    let peer_seal = AutoSeal::new_sealed(gen1_meta, Some(wrapper as Arc<dyn RootKeyWrapper>));
    let peer_out = peer_seal
        .prepare_rekey(
            &init.shares[..2],
            SealInitConfig {
                threshold: 2,
                shares: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(peer_out.metadata.generation, 2);
    h.storage
        .update_seal_metadata(1, &peer_out.metadata)
        .await
        .unwrap();

    // Local node reloads generation 2 metadata from storage and auto-unseals cleanly.
    let st = h.service.auto_unseal().await.unwrap();
    assert_eq!(st.state, SealState::Unsealed);
    assert_eq!(st.generation, 2);
    assert_eq!(h.seal.metadata().unwrap().generation, 2);
}

#[tokio::test]
async fn migrate_seal_round_trip_authz_rekey_guard_cas_and_audit() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "mig-key", 0x99));
    let h = make_auto_harness(None);
    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert!(!h.service.seal_status().await.auto_unseal_enabled);

    // Sealed node rejects migrate_seal.
    let admin = Principal {
        id: "pre-check".into(),
        auth_method: AuthMethod::ScopedToken,
        namespace_scope: None,
        allowed_namespaces: vec!["default".into()],
        roles: vec![],
        direct_policy_ids: vec![init.system_admin_policy_id],
    };
    assert_eq!(
        h.service
            .migrate_seal(
                &ctx(admin, "r-mig-sealed"),
                SealMigrationTarget::Auto,
                init.shares[..2].to_vec(),
            )
            .await
            .unwrap_err(),
        CoreError::Sealed
    );

    // Now test full round-trip on a node configured with a wrapper.
    let h = make_auto_harness(Some(wrapper));
    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Create a key and encrypt payload before migration.
    h.service
        .create_key_spec(&ctx(admin.clone(), "r-mig-ck"), default_key_req("default", "mig-data"))
        .await
        .unwrap();
    let enc = h
        .service
        .encrypt(
            &ctx(admin.clone(), "r-mig-enc"),
            EncryptRequest {
                namespace: "default".into(),
                key_spec: "mig-data".into(),
                plaintext: SecretBytes::from_slice(b"persists-across-migrations"),
                aad: None,
            },
        )
        .await
        .unwrap();

    // Non-admin is rejected with PermissionDenied.
    let reader = Principal {
        id: "reader-1".into(),
        auth_method: AuthMethod::ScopedToken,
        namespace_scope: None,
        allowed_namespaces: vec!["default".into()],
        roles: vec![],
        direct_policy_ids: vec![],
    };
    assert_eq!(
        h.service
            .migrate_seal(
                &ctx(reader, "r-mig-denied"),
                SealMigrationTarget::Shamir,
                init.shares[..2].to_vec(),
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    );

    // Active rekey session blocks migrate_seal with Conflict.
    let rk = h
        .service
        .rekey_init(
            &ctx(admin.clone(), "r-mig-rk-init"),
            RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    assert!(!rk.nonce.is_empty());
    assert!(matches!(
        h.service
            .migrate_seal(
                &ctx(admin.clone(), "r-mig-during-rk"),
                SealMigrationTarget::Shamir,
                init.shares[..2].to_vec(),
            )
            .await
            .unwrap_err(),
        CoreError::Conflict(_)
    ));
    h.service
        .rekey_cancel(&ctx(admin.clone(), "r-mig-rk-cancel"))
        .await
        .unwrap();

    // Invalid share rejected cleanly without changing generation.
    let mut bad_shares = init.shares[..2].to_vec();
    bad_shares[0] = SecretBytes::from_slice(&[0u8; 33]);
    assert_eq!(
        h.service
            .migrate_seal(
                &ctx(admin.clone(), "r-mig-badshare"),
                SealMigrationTarget::Shamir,
                bad_shares,
            )
            .await
            .unwrap_err(),
        CoreError::InvalidShare
    );
    assert_eq!(h.service.seal_status().await.generation, 1);

    // Migrate auto -> shamir.
    let st_shamir = h
        .service
        .migrate_seal(
            &ctx(admin.clone(), "r-mig-to-shamir"),
            SealMigrationTarget::Shamir,
            init.shares[..2].to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(st_shamir.seal_type, "shamir");
    assert!(!st_shamir.auto_unseal_enabled);
    assert_eq!(st_shamir.generation, 2);

    // Mismatched rekey_init fails fast with Conflict while metadata is shamir and wrapper is mock_kms.
    assert!(matches!(
        h.service
            .rekey_init(
                &ctx(admin.clone(), "r-rk-mismatch"),
                RekeyInitRequest {
                    new_shares: 3,
                    new_threshold: 2,
                },
            )
            .await
            .unwrap_err(),
        CoreError::Conflict(_)
    ));

    // Existing recovery shares still unseal after migration to shamir, and ciphertext decrypts.
    h.service.seal(&ctx(admin.clone(), "r-mig-seal-1")).await.unwrap();
    assert!(matches!(
        h.service.auto_unseal().await.unwrap_err(),
        CoreError::InvalidInput(_)
    ));
    h.service.unseal(init.shares[0].clone()).await.unwrap();
    h.service.unseal(init.shares[1].clone()).await.unwrap();
    let dec1 = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r-mig-dec-1"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "mig-data".into(),
                ciphertext: enc.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec1.plaintext.as_bytes(), b"persists-across-migrations");

    // Migrate shamir -> auto.
    let st_auto = h
        .service
        .migrate_seal(
            &ctx(admin.clone(), "r-mig-to-auto"),
            SealMigrationTarget::Auto,
            init.shares[1..3].to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(st_auto.seal_type, "mock_kms");
    assert!(st_auto.auto_unseal_enabled);
    assert_eq!(st_auto.generation, 3);

    // Seal and auto-unseal cleanly, then verify decrypt continuity.
    h.service.seal(&ctx(admin.clone(), "r-mig-seal-2")).await.unwrap();
    assert_eq!(h.service.auto_unseal().await.unwrap().state, SealState::Unsealed);
    let dec2 = h
        .service
        .decrypt(
            &ctx(admin.clone(), "r-mig-dec-2"),
            DecryptRequest {
                namespace: "default".into(),
                key_spec: "mig-data".into(),
                ciphertext: enc.ciphertext,
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dec2.plaintext.as_bytes(), b"persists-across-migrations");

    // Verify sys.seal_migrate audit events have safe details.
    let mig_events: Vec<_> = h
        .audit
        .events()
        .into_iter()
        .filter(|e| e.action == "sys.seal_migrate")
        .collect();
    assert_eq!(mig_events.len(), 2);
    assert_eq!(
        mig_events[0].details,
        Some(serde_json::json!({
            "target": "shamir",
            "seal_type": "shamir",
            "generation": 2,
        }))
    );
    assert_eq!(
        mig_events[1].details,
        Some(serde_json::json!({
            "target": "auto",
            "seal_type": "mock_kms",
            "generation": 3,
            "key_id": "mig-key",
            "mechanism": "mock-sha256-ctr",
        }))
    );

    // Simulate CAS conflict in storage: in-memory metadata must remain untouched at generation 3.
    let mut bumped = h.storage.get_seal_metadata().await.unwrap().unwrap();
    bumped.generation = 4;
    h.storage.update_seal_metadata(3, &bumped).await.unwrap();
    let err = h
        .service
        .migrate_seal(
            &ctx(admin, "r-mig-cas-conflict"),
            SealMigrationTarget::Shamir,
            init.shares[..2].to_vec(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
    assert_eq!(h.seal.metadata().unwrap().generation, 3);
    assert_eq!(h.seal.metadata().unwrap().seal_type, "mock_kms");
}

#[tokio::test]
async fn rekey_update_on_mismatched_seal_type_returns_conflict() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "rk-key", 0xAA));
    let h = make_auto_harness(Some(wrapper));
    let init = h
        .service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // Start rekey while metadata matches configured seal_type.
    let rk = h
        .service
        .rekey_init(
            &ctx(admin, "r-rk-drift-init"),
            RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();

    // Simulate external metadata switch to shamir while sealed/reloaded before rekey_update finishes.
    let meta = h.storage.get_seal_metadata().await.unwrap().unwrap();
    let mut shamir_meta = meta.clone();
    shamir_meta.seal_type = "shamir".into();
    shamir_meta.generation = 2;
    shamir_meta.auto_seal_ciphertext = None;
    shamir_meta.auto_seal_key_id = None;
    shamir_meta.auto_seal_mechanism = None;
    h.storage.update_seal_metadata(1, &shamir_meta).await.unwrap();
    h.seal.commit_seal_migration(shamir_meta).await.unwrap();

    h.service
        .rekey_update(RekeyUpdateRequest {
            nonce: rk.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    let err = h
        .service
        .rekey_update(RekeyUpdateRequest {
            nonce: rk.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
}

#[tokio::test]
async fn cache_flush_during_failing_unseal_audit_still_rolls_back_to_sealed() {
    struct FlushAndFailAuditSink {
        inner: FaultableAuditSink,
        cache: std::sync::OnceLock<Arc<KeyCache>>,
        fail_action: &'static str,
    }

    #[async_trait]
    impl AuditSink for FlushAndFailAuditSink {
        async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
            if event.action == self.fail_action {
                if let Some(cache) = self.cache.get() {
                    // Simulate a background invalidation flush bumping cache.epoch()
                    // while the attach audit write is in flight.
                    cache.clear_and_zeroize();
                }
                return Err(CoreError::AuditUnavailable("audit failed after cache flush".into()));
            }
            self.inner.record(event).await
        }

        async fn last_chain_link(
            &self,
            node_id: &str,
        ) -> Result<Option<(u64, [u8; 32])>, CoreError> {
            self.inner.last_chain_link(node_id).await
        }

        async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
            self.inner.query(q).await
        }
    }

    let storage = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "flush-key", 0xAB));
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(
        wrapper as Arc<dyn RootKeyWrapper>,
    )));
    let audit = Arc::new(FlushAndFailAuditSink {
        inner: FaultableAuditSink::new(),
        cache: std::sync::OnceLock::new(),
        fail_action: "sys.auto_unseal_complete",
    });
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-flush-rb".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage,
        seal,
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        clock,
    );
    audit.cache.set(service.cache().clone()).ok();

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .expect("init must still return credentials");
    let warning = init.auto_unseal_warning.expect("auto_unseal_warning");
    assert!(warning.contains("AUDIT_UNAVAILABLE"));
    assert!(!warning.contains("audit failed after cache flush"));
    assert_eq!(service.seal_status().await.state, SealState::Sealed);
    assert!(service.cache().get_token_hash_key().is_none());
    assert!(!service.audit_chain().has_keypair().await);
}

#[tokio::test]
async fn auto_unseal_stale_storage_metadata_conflict_stays_sealed_and_audits() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "stale-key", 0xBC));
    let storage = Arc::new(InMemoryStorage::new());
    let bootstrap_seal = AutoSeal::new_uninitialized(Some(wrapper.clone() as Arc<dyn RootKeyWrapper>));
    let init_out = bootstrap_seal
        .initialize(SealInitConfig {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    // Storage holds older generation 1 metadata.
    storage.save_seal_metadata(&init_out.metadata).await.unwrap();

    // Local sealed node already observed generation 2 metadata.
    let gen2_out = bootstrap_seal
        .prepare_rekey(
            &init_out.shares[..2],
            SealInitConfig {
                threshold: 2,
                shares: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(gen2_out.metadata.generation, 2);
    let seal = Arc::new(AutoSeal::new_sealed(
        gen2_out.metadata,
        Some(wrapper as Arc<dyn RootKeyWrapper>),
    ));
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-stale-meta".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage,
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        clock,
    );

    let err = service.auto_unseal().await.unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
    assert_eq!(service.seal_status().await.state, SealState::Sealed);
    assert_eq!(seal.metadata().unwrap().generation, 2);

    let events = audit.events();
    let failed = events
        .iter()
        .find(|e| e.action == "sys.auto_unseal_failed")
        .expect("sys.auto_unseal_failed");
    assert_eq!(failed.outcome, AuditOutcome::Error);
    assert_eq!(failed.error_code.as_deref(), Some("CONFLICT"));
    assert_eq!(
        failed.details,
        Some(serde_json::json!({
            "seal_type": "mock_kms",
            "generation": 1,
            "key_id": "stale-key",
        }))
    );
}

struct BarrierRootKeyWrapper {
    inner: MockRootKeyWrapper,
    arm_wrap_barrier: AtomicBool,
    wrap_entered: tokio::sync::Notify,
    wrap_release: tokio::sync::Notify,
}

impl BarrierRootKeyWrapper {
    fn new(seal_type: &'static str, key_id: &str, key_byte: u8) -> Self {
        Self {
            inner: MockRootKeyWrapper::new(seal_type, key_id, key_byte),
            arm_wrap_barrier: AtomicBool::new(false),
            wrap_entered: tokio::sync::Notify::new(),
            wrap_release: tokio::sync::Notify::new(),
        }
    }
}

#[async_trait]
impl RootKeyWrapper for BarrierRootKeyWrapper {
    fn seal_type(&self) -> &'static str {
        self.inner.seal_type()
    }

    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        if self.arm_wrap_barrier.swap(false, Ordering::SeqCst) {
            self.wrap_entered.notify_waiters();
            self.wrap_release.notified().await;
        }
        self.inner.wrap(plaintext, aad).await
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        self.inner.unwrap(blob, aad).await
    }
}

#[tokio::test]
async fn rekey_update_releases_lifecycle_lock_and_aborts_on_emergency_seal() {
    let wrapper = Arc::new(BarrierRootKeyWrapper::new("mock_kms", "barrier-key", 0x5A));
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(
        wrapper.clone() as Arc<dyn RootKeyWrapper>,
    )));
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = Arc::new(VaultService::new(
        ServiceConfig {
            node_id: "node-rekey-barrier".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit,
        clock.clone(),
    ));
    let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock);

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    let rekey = service
        .rekey_init(
            &ctx(admin.clone(), "r-rekey-init"),
            RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    let p1 = service
        .rekey_update(RekeyUpdateRequest {
            nonce: rekey.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    assert!(!p1.complete);

    wrapper.arm_wrap_barrier.store(true, Ordering::SeqCst);
    let entered = wrapper.wrap_entered.notified();
    let svc_bg = service.clone();
    let nonce_bg = rekey.nonce.clone();
    let share_bg = init.shares[1].clone();
    let handle = tokio::spawn(async move {
        svc_bg
            .rekey_update(RekeyUpdateRequest {
                nonce: nonce_bg,
                share: share_bg,
            })
            .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), entered)
        .await
        .expect("rekey_update must enter wrapper.wrap()");

    // Concurrent rekey_init / migrate_seal are rejected while the external wrap is in flight.
    assert!(matches!(
        service
            .rekey_init(
                &ctx(admin.clone(), "r-rekey-busy"),
                RekeyInitRequest {
                    new_shares: 3,
                    new_threshold: 2,
                },
            )
            .await,
        Err(CoreError::Conflict(_))
    ));
    assert!(matches!(
        service
            .migrate_seal(
                &ctx(admin.clone(), "r-migrate-busy"),
                SealMigrationTarget::Shamir,
                init.shares[..2].to_vec(),
            )
            .await,
        Err(CoreError::Conflict(_))
    ));

    // Emergency seal must NOT stall behind the blocked KMS wrap.
    let seal_resp = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        service.seal(&ctx(admin.clone(), "r-emergency-seal")),
    )
    .await
    .expect("emergency seal must complete immediately while wrap is blocked")
    .unwrap();
    assert!(seal_resp.sealed);
    assert_eq!(service.seal_status().await.state, SealState::Sealed);

    // Release the slow wrap; the stale rekey_update must abort cleanly without overwriting metadata.
    wrapper.wrap_release.notify_waiters();
    let rekey_err = handle.await.unwrap().unwrap_err();
    assert!(
        matches!(rekey_err, CoreError::Conflict(_)),
        "expected Conflict after concurrent seal, got: {rekey_err:?}"
    );
    assert_eq!(
        storage.get_seal_metadata().await.unwrap().unwrap().generation,
        1
    );
    assert_eq!(seal.metadata().unwrap().generation, 1);
    assert_eq!(service.seal_status().await.state, SealState::Sealed);

    // Re-unsealing and running a fresh migration confirms the in-flight guard did not leak.
    service.auto_unseal().await.unwrap();
    let migrated = service
        .migrate_seal(
            &ctx(admin, "r-migrate-after"),
            SealMigrationTarget::Shamir,
            init.shares[..2].to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(migrated.generation, 2);
}

#[tokio::test]
async fn migrate_seal_releases_lifecycle_lock_and_aborts_on_emergency_seal() {
    let wrapper = Arc::new(BarrierRootKeyWrapper::new("mock_kms", "barrier-key", 0x6B));
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(
        wrapper.clone() as Arc<dyn RootKeyWrapper>,
    )));
    let audit = Arc::new(FaultableAuditSink::new());
    let clock = Arc::new(MockClock::new(start_time()));
    let service = Arc::new(VaultService::new(
        ServiceConfig {
            node_id: "node-migrate-barrier".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        audit,
        clock.clone(),
    ));
    let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock);

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = auth
        .authenticate(&AuthRequest {
            bearer_token: Some(init.bootstrap_token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    wrapper.arm_wrap_barrier.store(true, Ordering::SeqCst);
    let entered = wrapper.wrap_entered.notified();
    let svc_bg = service.clone();
    let admin_bg = admin.clone();
    let shares_bg = init.shares[..2].to_vec();
    let handle = tokio::spawn(async move {
        svc_bg
            .migrate_seal(
                &ctx(admin_bg, "r-migrate-slow"),
                SealMigrationTarget::Auto,
                shares_bg,
            )
            .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), entered)
        .await
        .expect("migrate_seal must enter wrapper.wrap()");

    // Concurrent rekey_init / migrate_seal are rejected while the external wrap is in flight.
    assert!(matches!(
        service
            .rekey_init(
                &ctx(admin.clone(), "r-rekey-during-migrate"),
                RekeyInitRequest {
                    new_shares: 3,
                    new_threshold: 2,
                },
            )
            .await,
        Err(CoreError::Conflict(_))
    ));
    assert!(matches!(
        service
            .migrate_seal(
                &ctx(admin.clone(), "r-migrate-dup"),
                SealMigrationTarget::Shamir,
                init.shares[..2].to_vec(),
            )
            .await,
        Err(CoreError::Conflict(_))
    ));

    // Emergency seal must complete immediately while wrap is blocked.
    let seal_resp = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        service.seal(&ctx(admin.clone(), "r-seal-during-migrate")),
    )
    .await
    .expect("emergency seal must complete immediately while wrap is blocked")
    .unwrap();
    assert!(seal_resp.sealed);

    // Release the slow wrap; stale migration must abort cleanly without overwriting metadata.
    wrapper.wrap_release.notify_waiters();
    let migrate_err = handle.await.unwrap().unwrap_err();
    assert!(
        matches!(migrate_err, CoreError::Conflict(_)),
        "expected Conflict after concurrent seal, got: {migrate_err:?}"
    );
    assert_eq!(
        storage.get_seal_metadata().await.unwrap().unwrap().generation,
        1
    );
    assert_eq!(seal.metadata().unwrap().generation, 1);

    // Re-unsealing and migrating confirms the in-flight guard did not leak.
    service.auto_unseal().await.unwrap();
    let migrated = service
        .migrate_seal(
            &ctx(admin, "r-migrate-ok"),
            SealMigrationTarget::Shamir,
            init.shares[..2].to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(migrated.generation, 2);
}

#[tokio::test]
async fn auto_unseal_attaches_runtime_when_already_unsealed_without_duplicate_audit() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "attach-key", 0x7C));
    let storage = Arc::new(InMemoryStorage::new());
    let bootstrap_seal = AutoSeal::new_uninitialized(Some(wrapper.clone() as Arc<dyn RootKeyWrapper>));
    let init_out = bootstrap_seal
        .initialize(SealInitConfig {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    storage.save_seal_metadata(&init_out.metadata).await.unwrap();

    // Simulate a race where `seal` transitioned to `Unsealed` before `attach_unsealed_runtime`.
    let seal = Arc::new(AutoSeal::new_sealed(
        init_out.metadata,
        Some(wrapper as Arc<dyn RootKeyWrapper>),
    ));
    seal.auto_unseal().await.unwrap();
    assert_eq!(seal.state().await, SealState::Unsealed);

    let audit = Arc::new(FaultableAuditSink::new());
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-attach-race".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage,
        seal,
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        Arc::new(MockClock::new(start_time())),
    );

    let status = service.auto_unseal().await.unwrap();
    assert_eq!(status.state, SealState::Unsealed);
    assert!(service.audit_pubkey().await.is_some());
    assert_eq!(
        audit
            .events()
            .iter()
            .filter(|e| e.action == "sys.auto_unseal_complete")
            .count(),
        1
    );
    assert!(audit
        .events()
        .iter()
        .all(|e| e.action != "sys.auto_unseal_failed"));

    // Calling again once attached emits no duplicate completion audit.
    assert_eq!(service.auto_unseal().await.unwrap().state, SealState::Unsealed);
    assert_eq!(
        audit
            .events()
            .iter()
            .filter(|e| e.action == "sys.auto_unseal_complete")
            .count(),
        1
    );
}

#[tokio::test]
async fn auto_unseal_storage_read_error_emits_failed_audit_event() {
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "storage-err-key", 0x91));
    let inner = Arc::new(InMemoryStorage::new());
    let bootstrap_seal = AutoSeal::new_uninitialized(Some(wrapper.clone() as Arc<dyn RootKeyWrapper>));
    let init_out = bootstrap_seal
        .initialize(SealInitConfig {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    inner.save_seal_metadata(&init_out.metadata).await.unwrap();

    let storage = Arc::new(ConflictRekeyStorage {
        inner,
        fail_rekey_update: AtomicBool::new(false),
        fail_get_seal_metadata: AtomicBool::new(true),
    });
    let seal = Arc::new(AutoSeal::new_sealed(
        init_out.metadata,
        Some(wrapper as Arc<dyn RootKeyWrapper>),
    ));
    let audit = Arc::new(FaultableAuditSink::new());
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-storage-err".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage,
        seal,
        Arc::new(CipherRegistry::new_default()),
        audit.clone(),
        Arc::new(MockClock::new(start_time())),
    );

    let err = service.auto_unseal().await.unwrap_err();
    assert!(matches!(err, CoreError::StorageError(_)));
    assert_eq!(service.seal_status().await.state, SealState::Sealed);

    let events = audit.events();
    let failed = events
        .iter()
        .find(|e| e.action == "sys.auto_unseal_failed")
        .expect("expected sys.auto_unseal_failed audit event");
    assert_eq!(failed.outcome, AuditOutcome::Error);
    assert_eq!(failed.error_code.as_deref(), Some("STORAGE_ERROR"));
    assert_eq!(failed.details, None);
}

// ---------------------------------------------------------------------------
// Cross-Node Seal Metadata Sync & Peer Auto-Join Tests (Task 2)
// ---------------------------------------------------------------------------

struct SyncTestStorage {
    inner: Arc<InMemoryStorage>,
    calls: Arc<RwLock<Vec<&'static str>>>,
    fail_notify: AtomicBool,
    audit_snapshot_on_notify: Option<Arc<FaultableAuditSink>>,
    sys_init_seen_on_notify: AtomicBool,
    hide_metadata: AtomicBool,
    arm_get_meta_barrier: AtomicBool,
    get_meta_entered: tokio::sync::Notify,
    get_meta_release: tokio::sync::Notify,
    invalidation_rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<InvalidationEvent>>>,
}

impl SyncTestStorage {
    fn new(
        inner: Arc<InMemoryStorage>,
    ) -> (Self, tokio::sync::mpsc::UnboundedSender<InvalidationEvent>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Self {
                inner,
                calls: Arc::new(RwLock::new(Vec::new())),
                fail_notify: AtomicBool::new(false),
                audit_snapshot_on_notify: None,
                sys_init_seen_on_notify: AtomicBool::new(false),
                hide_metadata: AtomicBool::new(false),
                arm_get_meta_barrier: AtomicBool::new(false),
                get_meta_entered: tokio::sync::Notify::new(),
                get_meta_release: tokio::sync::Notify::new(),
                invalidation_rx: tokio::sync::Mutex::new(Some(rx)),
            },
            tx,
        )
    }

    fn with_audit_check(mut self, audit: Arc<FaultableAuditSink>) -> Self {
        self.audit_snapshot_on_notify = Some(audit);
        self
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.read().unwrap().clone()
    }
}

#[async_trait]
impl StorageBackend for SyncTestStorage {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError> {
        if self.arm_get_meta_barrier.swap(false, Ordering::SeqCst) {
            self.get_meta_entered.notify_waiters();
            self.get_meta_release.notified().await;
        }
        if self.hide_metadata.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.get_seal_metadata().await
    }
    async fn save_seal_metadata(&self, metadata: &SealMetadata) -> Result<(), CoreError> {
        self.calls.write().unwrap().push("save_seal_metadata");
        self.inner.save_seal_metadata(metadata).await
    }
    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError> {
        self.inner
            .update_seal_metadata(expected_generation, metadata)
            .await
    }
    async fn notify_seal_metadata_changed(&self) -> Result<(), CoreError> {
        self.calls
            .write()
            .unwrap()
            .push("notify_seal_metadata_changed");
        if let Some(audit) = &self.audit_snapshot_on_notify {
            let saw_init = audit.events().iter().any(|e| e.action == "sys.init");
            self.sys_init_seen_on_notify
                .store(saw_init, Ordering::SeqCst);
        }
        if self.fail_notify.load(Ordering::SeqCst) {
            return Err(CoreError::StorageError("injected notify failure".into()));
        }
        Ok(())
    }
    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError> {
        self.calls.write().unwrap().push("create_namespace");
        self.inner.create_namespace(ns).await
    }
    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError> {
        self.inner.get_namespace_by_name(name).await
    }
    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError> {
        self.inner.get_namespace_by_id(id).await
    }
    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError> {
        self.inner.list_namespaces().await
    }
    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError> {
        self.inner.create_key_spec(spec, initial_version).await
    }
    async fn get_key_spec_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<KeySpec>, CoreError> {
        self.inner.get_key_spec_by_name(namespace_id, name).await
    }
    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError> {
        self.inner.get_key_spec_by_id(id).await
    }
    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError> {
        self.inner.list_key_specs(namespace_id).await
    }
    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError> {
        self.inner.update_key_spec(spec).await
    }
    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError> {
        self.inner.get_key_version(key_spec_id, version).await
    }
    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError> {
        self.inner.list_key_versions(key_spec_id).await
    }
    async fn list_due_rotations(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationCandidate>, CoreError> {
        self.inner.list_due_rotations(now).await
    }
    async fn try_rotate_key_spec(
        &self,
        key_spec_id: Uuid,
        expected_current_version: u32,
        require_due_at: Option<OffsetDateTime>,
        new_version: KeyVersion,
        next_rotation_at: Option<OffsetDateTime>,
    ) -> Result<Option<KeySpec>, CoreError> {
        self.inner
            .try_rotate_key_spec(
                key_spec_id,
                expected_current_version,
                require_due_at,
                new_version,
                next_rotation_at,
            )
            .await
    }
    async fn list_due_purges(&self, now: OffsetDateTime) -> Result<Vec<PurgeCandidate>, CoreError> {
        self.inner.list_due_purges(now).await
    }
    async fn purge_key_spec(&self, key_spec_id: Uuid, now: OffsetDateTime) -> Result<bool, CoreError> {
        self.inner.purge_key_spec(key_spec_id, now).await
    }
    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError> {
        self.inner
            .purge_old_versions(key_spec_id, below_version)
            .await
    }
    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        self.calls.write().unwrap().push("create_policy");
        self.inner.create_policy(policy).await
    }
    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        self.inner.update_policy(policy).await
    }
    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError> {
        self.inner.get_policy_by_name(namespace_id, name).await
    }
    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError> {
        self.inner.get_policy_by_id(id).await
    }
    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError> {
        self.inner.list_policies(namespace_id).await
    }
    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError> {
        self.inner.delete_policy(namespace_id, name).await
    }
    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError> {
        self.inner.create_policy_binding(binding).await
    }
    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        self.inner
            .delete_policy_binding(namespace_id, binding_id)
            .await
    }
    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        self.inner.list_bindings_for_policy(policy_id).await
    }
    async fn list_policies_for_principal(
        &self,
        namespace_id: Uuid,
        subject_ids: &[String],
    ) -> Result<Vec<Policy>, CoreError> {
        self.inner
            .list_policies_for_principal(namespace_id, subject_ids)
            .await
    }
    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError> {
        self.calls.write().unwrap().push("create_token");
        self.inner.create_token(token).await
    }
    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        self.inner.get_token_by_hash(hash).await
    }
    async fn get_token_by_id(
        &self,
        namespace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        self.inner.get_token_by_id(namespace_id, id).await
    }
    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        self.inner.revoke_token(namespace_id, id, revoked_at).await
    }
    async fn list_tokens(&self, namespace_id: Uuid) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        self.inner.list_tokens(namespace_id).await
    }
    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError> {
        let rx = self.invalidation_rx.lock().await.take();
        match rx {
            Some(rx) => Ok(Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|evt| (evt, rx))
            }))),
            None => Ok(Box::pin(futures_util::stream::pending())),
        }
    }
}

struct FlakyAutoJoinWrapper {
    inner: MockRootKeyWrapper,
    fail_unwraps_remaining: std::sync::atomic::AtomicUsize,
    unwrap_attempts: std::sync::atomic::AtomicUsize,
    unwrap_attempted: tokio::sync::Notify,
}

impl FlakyAutoJoinWrapper {
    fn new(seal_type: &'static str, key_id: &str, key_byte: u8, fail_count: usize) -> Self {
        Self {
            inner: MockRootKeyWrapper::new(seal_type, key_id, key_byte),
            fail_unwraps_remaining: std::sync::atomic::AtomicUsize::new(fail_count),
            unwrap_attempts: std::sync::atomic::AtomicUsize::new(0),
            unwrap_attempted: tokio::sync::Notify::new(),
        }
    }

    fn attempts(&self) -> usize {
        self.unwrap_attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl RootKeyWrapper for FlakyAutoJoinWrapper {
    fn seal_type(&self) -> &'static str {
        self.inner.seal_type()
    }

    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        self.inner.wrap(plaintext, aad).await
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        self.unwrap_attempts.fetch_add(1, Ordering::SeqCst);
        let mut fail = false;
        let mut cur = self.fail_unwraps_remaining.load(Ordering::SeqCst);
        while cur > 0 {
            match self.fail_unwraps_remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    fail = true;
                    break;
                }
                Err(next) => cur = next,
            }
        }
        let res = if fail {
            Err(CoreError::SealUnavailable("transient KMS outage".into()))
        } else {
            self.inner.unwrap(blob, aad).await
        };
        self.unwrap_attempted.notify_waiters();
        res
    }
}

#[tokio::test]
async fn init_notifies_seal_metadata_changed_only_after_bootstrap_rows() {
    let inner = Arc::new(InMemoryStorage::new());
    let audit = Arc::new(FaultableAuditSink::new());
    let (recording, _tx) = SyncTestStorage::new(inner);
    let storage = Arc::new(recording.with_audit_check(audit.clone()));
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "init-order-key", 0x31));
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(
        wrapper as Arc<dyn RootKeyWrapper>,
    )));
    let service = VaultService::new(
        ServiceConfig {
            node_id: "node-init-order".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage.clone(),
        seal,
        Arc::new(CipherRegistry::new_default()),
        audit,
        Arc::new(MockClock::new(start_time())),
    );

    let init = service
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert!(init.auto_unseal_warning.is_none());
    assert_eq!(
        storage.calls(),
        vec![
            "save_seal_metadata",
            "create_namespace",
            "create_policy",
            "create_token",
            "notify_seal_metadata_changed",
        ]
    );
    assert!(storage.sys_init_seen_on_notify.load(Ordering::SeqCst));

    // A notification failure must never fail init() or lose credentials.
    let inner2 = Arc::new(InMemoryStorage::new());
    let (recording2, _tx2) = SyncTestStorage::new(inner2);
    recording2.fail_notify.store(true, Ordering::SeqCst);
    let storage2 = Arc::new(recording2);
    let service2 = VaultService::new(
        ServiceConfig {
            node_id: "node-init-notify-fail".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        storage2.clone(),
        Arc::new(ShamirSeal::new_uninitialized()),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    let init2 = service2
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    assert_eq!(init2.shares.len(), 3);
    assert!(!init2.bootstrap_token.as_bytes().is_empty());
    assert_eq!(
        storage2.calls().last().copied(),
        Some("notify_seal_metadata_changed")
    );
}

#[tokio::test]
async fn sync_seal_metadata_uninitialized_auto_joins_and_retries_without_blocking_listener() {
    let shared_inner = Arc::new(InMemoryStorage::new());
    let init_wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "auto-join-key", 0x42));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        shared_inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            init_wrapper as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();

    // Hide metadata during initial subscribe so auto-join is triggered specifically by
    // InvalidationEvent::SealMetadataChanged.
    let (peer_storage, tx) = SyncTestStorage::new(shared_inner.clone());
    peer_storage.hide_metadata.store(true, Ordering::SeqCst);
    let peer_storage = Arc::new(peer_storage);
    let flaky = Arc::new(FlakyAutoJoinWrapper::new(
        "mock_kms",
        "auto-join-key",
        0x42,
        1,
    ));
    let peer = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 1,
            ..ServiceConfig::default()
        },
        peer_storage.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            flaky.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );

    // Pre-populate a cached KeySpec so we can prove KeySpecChanged invalidates while retry sleeps.
    let ns_id = Uuid::now_v7();
    let spec_id = Uuid::now_v7();
    let cached_spec = KeySpec {
        id: spec_id,
        namespace_id: ns_id,
        name: "live-cache-check".into(),
        algorithm: CipherAlgorithm::HkdfAes256Gcm,
        algorithm_params: vault_core::AlgorithmParams::None,
        current_version: 1,
        min_decryption_version: 1,
        allowed_ops: KeyUsageFlags::ALL,
        require_aad: false,
        max_payload_bytes: 65_536,
        rotation_policy: RotationPolicy::default(),
        state: KeyState::Active,
        created_at: start_time(),
        updated_at: start_time(),
    };
    peer.cache().insert_key_spec(cached_spec);
    assert!(peer.cache().get_key_spec_by_id(spec_id).is_some());

    let bg = peer.start_background_tasks();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(peer.seal_status().await.state, SealState::Uninitialized);

    let notified = flaky.unwrap_attempted.notified();
    peer_storage.hide_metadata.store(false, Ordering::SeqCst);
    tx.send(InvalidationEvent::SealMetadataChanged).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), notified)
        .await
        .expect("attempt 1 must fire on SealMetadataChanged");
    assert_eq!(flaky.attempts(), 1);
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);

    // Send KeySpecChanged during the 1s retry sleep; listener must process it immediately.
    tx.send(InvalidationEvent::KeySpecChanged {
        namespace_id: ns_id,
        key_spec_id: spec_id,
    })
    .unwrap();
    let cache_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
    while peer.cache().get_key_spec_by_id(spec_id).is_some() {
        assert!(
            tokio::time::Instant::now() < cache_deadline,
            "KeySpecChanged was blocked by auto-join retry sleep"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Retry attempt 2 completes and auto-joins the peer cleanly.
    let unseal_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while peer.seal_status().await.state != SealState::Unsealed {
        assert!(
            tokio::time::Instant::now() < unseal_deadline,
            "peer did not auto-unseal on retry"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(flaky.attempts(), 2);
    assert!(peer.audit_pubkey().await.is_some());

    peer.shutdown_background_tasks();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), bg).await;
}

#[tokio::test]
async fn sync_seal_metadata_after_manual_seal_stays_sealed() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper0 = Arc::new(MockRootKeyWrapper::new("mock_kms", "manual-seal-key", 0x53));
    let clock = Arc::new(MockClock::new(start_time()));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper0 as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock.clone(),
    );
    let init = node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = Principal {
        id: "admin-op".into(),
        auth_method: AuthMethod::Mtls,
        allowed_namespaces: vec!["default".into()],
        roles: vec!["admin".into()],
        namespace_scope: None,
        direct_policy_ids: vec![init.system_admin_policy_id],
    };
    let (peer_storage, tx) = SyncTestStorage::new(inner.clone());
    let peer_wrapper = Arc::new(FlakyAutoJoinWrapper::new(
        "mock_kms",
        "manual-seal-key",
        0x53,
        0,
    ));
    let peer_meta = inner.get_seal_metadata().await.unwrap().unwrap();
    let peer_seal = Arc::new(AutoSeal::new_sealed(
        peer_meta,
        Some(peer_wrapper.clone() as Arc<dyn RootKeyWrapper>),
    ));
    let peer = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 1,
            ..ServiceConfig::default()
        },
        Arc::new(peer_storage),
        peer_seal,
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock,
    );
    peer.auto_unseal().await.unwrap();
    assert_eq!(peer.seal_status().await.state, SealState::Unsealed);
    assert_eq!(peer_wrapper.attempts(), 1);

    peer.seal(&ctx(admin.clone(), "r-manual-seal"))
        .await
        .unwrap();
    assert_eq!(peer.manual_seal_count(), 1);
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);

    // Peer rekey advances generation in storage to 2.
    let rekey = node0
        .rekey_init(
            &ctx(admin.clone(), "r-rk-init"),
            RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    node0
        .rekey_update(RekeyUpdateRequest {
            nonce: rekey.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    node0
        .rekey_update(RekeyUpdateRequest {
            nonce: rekey.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .unwrap();

    let bg = peer.start_background_tasks();
    tx.send(InvalidationEvent::SealMetadataChanged).unwrap();
    tx.send(InvalidationEvent::FullFlush).unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while peer.seal_status().await.generation != 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Sealed peer did not refresh metadata generation"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);
    assert_eq!(peer_wrapper.attempts(), 1);

    peer.shutdown_background_tasks();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), bg).await;
}

#[tokio::test]
async fn manual_seal_cancels_in_flight_auto_join_retry_task() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper0 = Arc::new(MockRootKeyWrapper::new("mock_kms", "cancel-join-key", 0x64));
    let clock = Arc::new(MockClock::new(start_time()));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper0 as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock.clone(),
    );
    let init = node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = Principal {
        id: "admin-op".into(),
        auth_method: AuthMethod::Mtls,
        allowed_namespaces: vec!["default".into()],
        roles: vec!["admin".into()],
        namespace_scope: None,
        direct_policy_ids: vec![init.system_admin_policy_id],
    };

    let flaky = Arc::new(FlakyAutoJoinWrapper::new(
        "mock_kms",
        "cancel-join-key",
        0x64,
        1,
    ));
    let peer = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 1,
            ..ServiceConfig::default()
        },
        inner,
        Arc::new(AutoSeal::new_uninitialized(Some(
            flaky.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock,
    );

    let notified = flaky.unwrap_attempted.notified();
    peer.sync_seal_metadata_from_storage().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), notified)
        .await
        .expect("auto-join attempt 1 must run");
    assert_eq!(flaky.attempts(), 1);

    // Operator calls manual seal during the 1s retry sleep.
    peer.seal(&ctx(admin, "r-cancel-auto-join")).await.unwrap();
    assert_eq!(peer.manual_seal_count(), 1);

    // Wait past the 1s retry delay; wrapper must NOT be called again and peer stays Sealed.
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    assert_eq!(flaky.attempts(), 1);
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);
}

#[tokio::test]
async fn sync_seal_metadata_on_initial_subscribe_closes_boot_init_race() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "boot-race-key", 0x75));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();

    // InMemoryStorage::subscribe_invalidations returns stream::pending() — zero notifications.
    let peer = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 0,
            ..ServiceConfig::default()
        },
        inner,
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    assert_eq!(peer.seal_status().await.state, SealState::Uninitialized);

    let bg = peer.start_background_tasks();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while peer.seal_status().await.state != SealState::Unsealed {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer did not auto-join on initial subscribe sync"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(peer.audit_pubkey().await.is_some());

    peer.shutdown_background_tasks();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), bg).await;
}

#[tokio::test]
async fn sync_seal_metadata_updates_unsealed_peer_after_rekey_and_migrate() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "peer-rekey-key", 0x86));
    let clock = Arc::new(MockClock::new(start_time()));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock.clone(),
    );
    let init = node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = Principal {
        id: "admin-op".into(),
        auth_method: AuthMethod::Mtls,
        allowed_namespaces: vec!["default".into()],
        roles: vec!["admin".into()],
        namespace_scope: None,
        direct_policy_ids: vec![init.system_admin_policy_id],
    };

    let meta = inner.get_seal_metadata().await.unwrap().unwrap();
    let node1 = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_sealed(
            meta,
            Some(wrapper as Arc<dyn RootKeyWrapper>),
        )),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock,
    );
    node1.auto_unseal().await.unwrap();
    assert_eq!(node1.seal_status().await.generation, 1);
    assert_eq!(node1.seal_status().await.seal_type, "mock_kms");

    // Rekey on node-0 (gen 1 -> 2).
    let rk = node0
        .rekey_init(
            &ctx(admin.clone(), "r-rk-init"),
            RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
        )
        .await
        .unwrap();
    node0
        .rekey_update(RekeyUpdateRequest {
            nonce: rk.nonce.clone(),
            share: init.shares[0].clone(),
        })
        .await
        .unwrap();
    let rk_done = node0
        .rekey_update(RekeyUpdateRequest {
            nonce: rk.nonce,
            share: init.shares[1].clone(),
        })
        .await
        .unwrap();
    let shares_v2 = rk_done.shares.unwrap();

    node1.sync_seal_metadata_from_storage().await.unwrap();
    let s1 = node1.seal_status().await;
    assert_eq!(s1.state, SealState::Unsealed);
    assert_eq!(s1.generation, 2);
    assert_eq!(s1.seal_type, "mock_kms");

    // Migrate to shamir (gen 2 -> 3).
    node0
        .migrate_seal(
            &ctx(admin.clone(), "r-mig-shamir"),
            SealMigrationTarget::Shamir,
            shares_v2[..2].to_vec(),
        )
        .await
        .unwrap();
    node1.sync_seal_metadata_from_storage().await.unwrap();
    let s2 = node1.seal_status().await;
    assert_eq!(s2.state, SealState::Unsealed);
    assert_eq!(s2.generation, 3);
    assert_eq!(s2.seal_type, "shamir");

    // Migrate back to auto (gen 3 -> 4).
    node0
        .migrate_seal(
            &ctx(admin, "r-mig-auto"),
            SealMigrationTarget::Auto,
            shares_v2[..2].to_vec(),
        )
        .await
        .unwrap();
    node1.sync_seal_metadata_from_storage().await.unwrap();
    let s3 = node1.seal_status().await;
    assert_eq!(s3.state, SealState::Unsealed);
    assert_eq!(s3.generation, 4);
    assert_eq!(s3.seal_type, "mock_kms");
}

#[tokio::test]
async fn sync_seal_metadata_config_shamir_mismatch_logs_and_stays_sealed() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "mismatch-key", 0x97));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();

    // Shamir-configured node (no wrapper) receives mock_kms metadata.
    let (peer_storage, tx) = SyncTestStorage::new(inner.clone());
    let shamir_audit = Arc::new(FaultableAuditSink::new());
    let shamir_peer = VaultService::new(
        ServiceConfig {
            node_id: "node-shamir".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        Arc::new(peer_storage),
        Arc::new(AutoSeal::new_uninitialized(None)),
        Arc::new(CipherRegistry::new_default()),
        shamir_audit.clone(),
        Arc::new(MockClock::new(start_time())),
    );

    let bg = shamir_peer.start_background_tasks();
    tx.send(InvalidationEvent::SealMetadataChanged).unwrap();
    tx.send(InvalidationEvent::FullFlush).unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while shamir_peer.seal_status().await.state != SealState::Sealed {
        assert!(
            tokio::time::Instant::now() < deadline,
            "shamir peer did not transition Uninitialized -> Sealed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let status = shamir_peer.seal_status().await;
    assert_eq!(status.state, SealState::Sealed);
    assert!(status.auto_unseal_enabled);
    assert_eq!(status.seal_type, "mock_kms");
    shamir_peer.sync_seal_metadata_from_storage().await.unwrap();
    assert_eq!(shamir_peer.seal_status().await.state, SealState::Sealed);
    assert!(
        shamir_audit
            .events()
            .iter()
            .all(|e| e.action != "sys.auto_unseal_failed"),
        "config mismatch must warn without spawning or emitting sys.auto_unseal_failed"
    );

    // Reverse mismatch: pkcs11_uds-configured node receiving mock_kms metadata must also
    // stay Sealed without emitting sys.auto_unseal_failed.
    let other_wrapper = Arc::new(FlakyAutoJoinWrapper::new(
        "pkcs11_uds",
        "other-key",
        0x21,
        0,
    ));
    let other_audit = Arc::new(FaultableAuditSink::new());
    let other_peer = VaultService::new(
        ServiceConfig {
            node_id: "node-other-seal".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner,
        Arc::new(AutoSeal::new_uninitialized(Some(
            other_wrapper.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        other_audit.clone(),
        Arc::new(MockClock::new(start_time())),
    );
    other_peer.sync_seal_metadata_from_storage().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(other_peer.seal_status().await.state, SealState::Sealed);
    assert_eq!(other_wrapper.attempts(), 0);
    assert!(other_audit
        .events()
        .iter()
        .all(|e| e.action != "sys.auto_unseal_failed"));

    shamir_peer.shutdown_background_tasks();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), bg).await;
}

struct BarrierUnwrapWrapper {
    inner: MockRootKeyWrapper,
    arm_unwrap_barrier: AtomicBool,
    unwrap_entered: tokio::sync::Notify,
    unwrap_release: tokio::sync::Notify,
    unwrap_attempts: std::sync::atomic::AtomicUsize,
}

impl BarrierUnwrapWrapper {
    fn new(seal_type: &'static str, key_id: &str, key_byte: u8) -> Self {
        Self {
            inner: MockRootKeyWrapper::new(seal_type, key_id, key_byte),
            arm_unwrap_barrier: AtomicBool::new(false),
            unwrap_entered: tokio::sync::Notify::new(),
            unwrap_release: tokio::sync::Notify::new(),
            unwrap_attempts: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn attempts(&self) -> usize {
        self.unwrap_attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl RootKeyWrapper for BarrierUnwrapWrapper {
    fn seal_type(&self) -> &'static str {
        self.inner.seal_type()
    }

    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        self.inner.wrap(plaintext, aad).await
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        self.unwrap_attempts.fetch_add(1, Ordering::SeqCst);
        if self.arm_unwrap_barrier.swap(false, Ordering::SeqCst) {
            self.unwrap_entered.notify_waiters();
            self.unwrap_release.notified().await;
        }
        self.inner.unwrap(blob, aad).await
    }
}

#[tokio::test]
async fn auto_join_drained_by_system_seal_on_shutdown_while_blocked_in_unwrap() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper0 = Arc::new(MockRootKeyWrapper::new("mock_kms", "shutdown-drain-key", 0xA1));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper0 as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();

    let barrier = Arc::new(BarrierUnwrapWrapper::new(
        "mock_kms",
        "shutdown-drain-key",
        0xA1,
    ));
    barrier.arm_unwrap_barrier.store(true, Ordering::SeqCst);
    let peer_audit = Arc::new(FaultableAuditSink::new());
    let peer = Arc::new(VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 0,
            ..ServiceConfig::default()
        },
        inner,
        Arc::new(AutoSeal::new_uninitialized(Some(
            barrier.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        peer_audit.clone(),
        Arc::new(MockClock::new(start_time())),
    ));

    let entered = barrier.unwrap_entered.notified();
    peer.sync_seal_metadata_from_storage().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), entered)
        .await
        .expect("auto-join must enter wrapper.unwrap()");
    assert_eq!(barrier.attempts(), 1);

    // Shutdown cancels and drains the in-flight auto-join task before sealing, so even a
    // hung KMS unwrap cannot complete after shutdown or delay sealing.
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        peer.system_seal_on_shutdown(),
    )
    .await
    .expect("system_seal_on_shutdown must cancel and drain in-flight auto-join promptly");
    assert!(resp.sealed);

    // Release the barrier and yield; no late auto-unseal may fire afterward.
    barrier.unwrap_release.notify_waiters();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(barrier.attempts(), 1);
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);
    assert!(peer.audit_pubkey().await.is_none());
    assert!(peer_audit
        .events()
        .iter()
        .all(|e| e.action != "sys.auto_unseal_complete" && e.action != "sys.auto_unseal_failed"));
}

#[tokio::test]
async fn manual_seal_during_get_seal_metadata_aborts_guarded_auto_unseal_without_audit_error() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper0 = Arc::new(MockRootKeyWrapper::new("mock_kms", "get-meta-race-key", 0xB2));
    let clock = Arc::new(MockClock::new(start_time()));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper0 as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock.clone(),
    );
    let init = node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = Principal {
        id: "admin-op".into(),
        auth_method: AuthMethod::Mtls,
        namespace_scope: None,
        allowed_namespaces: vec!["default".into()],
        roles: vec!["admin".into()],
        direct_policy_ids: vec![init.system_admin_policy_id],
    };

    let (peer_storage, _tx) = SyncTestStorage::new(inner.clone());
    peer_storage
        .arm_get_meta_barrier
        .store(true, Ordering::SeqCst);
    let peer_storage = Arc::new(peer_storage);
    let peer_wrapper = Arc::new(BarrierUnwrapWrapper::new(
        "mock_kms",
        "get-meta-race-key",
        0xB2,
    ));
    let peer_audit = Arc::new(FaultableAuditSink::new());
    let meta = inner.get_seal_metadata().await.unwrap().unwrap();
    let peer = Arc::new(VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        peer_storage.clone(),
        Arc::new(AutoSeal::new_sealed(
            meta,
            Some(peer_wrapper.clone() as Arc<dyn RootKeyWrapper>),
        )),
        Arc::new(CipherRegistry::new_default()),
        peer_audit.clone(),
        clock,
    ));

    let entered = peer_storage.get_meta_entered.notified();
    let peer_task = peer.clone();
    let task = tokio::spawn(async move { peer_task.auto_unseal_if_not_manually_sealed(0).await });
    tokio::time::timeout(std::time::Duration::from_secs(2), entered)
        .await
        .expect("guarded auto_unseal must enter get_seal_metadata()");

    peer.seal(&ctx(admin, "r-seal-in-get-meta")).await.unwrap();
    assert_eq!(peer.manual_seal_count(), 1);
    peer_storage.get_meta_release.notify_waiters();

    let err = tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .expect("guarded auto_unseal timed out")
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, CoreError::Sealed));
    assert_eq!(peer_wrapper.attempts(), 0);
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);
    assert!(peer.audit_pubkey().await.is_none());
    assert!(peer_audit
        .events()
        .iter()
        .all(|e| e.action != "sys.auto_unseal_failed"));
}

#[tokio::test]
async fn manual_seal_during_unwrap_rolls_back_guarded_auto_unseal() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper0 = Arc::new(MockRootKeyWrapper::new("mock_kms", "unwrap-race-key", 0xC3));
    let clock = Arc::new(MockClock::new(start_time()));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper0 as Arc<dyn RootKeyWrapper>,
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock.clone(),
    );
    let init = node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();
    let admin = Principal {
        id: "admin-op".into(),
        auth_method: AuthMethod::Mtls,
        namespace_scope: None,
        allowed_namespaces: vec!["default".into()],
        roles: vec!["admin".into()],
        direct_policy_ids: vec![init.system_admin_policy_id],
    };

    let barrier = Arc::new(BarrierUnwrapWrapper::new(
        "mock_kms",
        "unwrap-race-key",
        0xC3,
    ));
    barrier.arm_unwrap_barrier.store(true, Ordering::SeqCst);
    let meta = inner.get_seal_metadata().await.unwrap().unwrap();
    let peer = Arc::new(VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner,
        Arc::new(AutoSeal::new_sealed(
            meta,
            Some(barrier.clone() as Arc<dyn RootKeyWrapper>),
        )),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        clock,
    ));

    let entered = barrier.unwrap_entered.notified();
    let peer_task = peer.clone();
    let task = tokio::spawn(async move { peer_task.auto_unseal_if_not_manually_sealed(0).await });
    tokio::time::timeout(std::time::Duration::from_secs(2), entered)
        .await
        .expect("guarded auto_unseal must enter wrapper.unwrap()");

    peer.seal(&ctx(admin, "r-seal-in-unwrap")).await.unwrap();
    barrier.unwrap_release.notify_waiters();

    let err = tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .expect("guarded auto_unseal timed out")
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, CoreError::Sealed));
    assert_eq!(peer.seal_status().await.state, SealState::Sealed);
    assert!(peer.audit_pubkey().await.is_none());
}

struct ConflictOnceSeal {
    inner: AutoSeal,
    fail_once: AtomicBool,
}

#[async_trait]
impl Seal for ConflictOnceSeal {
    fn seal_type(&self) -> &'static str {
        self.inner.seal_type()
    }
    fn auto_unseal_enabled(&self) -> bool {
        self.inner.auto_unseal_enabled()
    }
    async fn state(&self) -> SealState {
        self.inner.state().await
    }
    fn progress(&self) -> u8 {
        self.inner.progress()
    }
    fn metadata(&self) -> Option<SealMetadata> {
        self.inner.metadata()
    }
    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError> {
        self.inner.initialize(config).await
    }
    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError> {
        self.inner.submit_unseal_share(share).await
    }
    async fn auto_unseal(&self) -> Result<(), CoreError> {
        if self.fail_once.swap(false, Ordering::SeqCst) {
            return Err(CoreError::Conflict(
                "seal state or metadata changed during auto-unseal; retry".into(),
            ));
        }
        self.inner.auto_unseal().await
    }
    async fn reload_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.inner.reload_metadata(metadata).await
    }
    async fn sync_metadata(&self, metadata: SealMetadata) -> Result<SealState, CoreError> {
        self.inner.sync_metadata(metadata).await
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
    async fn prepare_rekey(
        &self,
        shares: &[SecretBytes],
        new_config: SealInitConfig,
    ) -> Result<SealInitOutput, CoreError> {
        self.inner.prepare_rekey(shares, new_config).await
    }
    async fn commit_rekey_metadata(&self, metadata: SealMetadata) -> Result<(), CoreError> {
        self.inner.commit_rekey_metadata(metadata).await
    }
    async fn prepare_seal_migration(
        &self,
        shares: &[SecretBytes],
        target: SealMigrationTarget,
    ) -> Result<SealMetadata, CoreError> {
        self.inner.prepare_seal_migration(shares, target).await
    }
}

#[tokio::test]
async fn auto_join_retries_transient_conflict_error() {
    let inner = Arc::new(InMemoryStorage::new());
    let wrapper = Arc::new(MockRootKeyWrapper::new("mock_kms", "conflict-retry-key", 0xD4));
    let node0 = VaultService::new(
        ServiceConfig {
            node_id: "node-0".into(),
            enable_scheduler: false,
            ..ServiceConfig::default()
        },
        inner.clone(),
        Arc::new(AutoSeal::new_uninitialized(Some(
            wrapper.clone() as Arc<dyn RootKeyWrapper>
        ))),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );
    node0
        .init(InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap();

    let seal = Arc::new(ConflictOnceSeal {
        inner: AutoSeal::new_uninitialized(Some(wrapper as Arc<dyn RootKeyWrapper>)),
        fail_once: AtomicBool::new(true),
    });
    let peer = VaultService::new(
        ServiceConfig {
            node_id: "node-1".into(),
            enable_scheduler: false,
            auto_unseal_startup_retries: 2,
            auto_unseal_retry_delay_secs: 0,
            ..ServiceConfig::default()
        },
        inner,
        seal.clone(),
        Arc::new(CipherRegistry::new_default()),
        Arc::new(FaultableAuditSink::new()),
        Arc::new(MockClock::new(start_time())),
    );

    peer.sync_seal_metadata_from_storage().await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while peer.seal_status().await.state != SealState::Unsealed {
        assert!(
            tokio::time::Instant::now() < deadline,
            "auto-join must retry transient CoreError::Conflict"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!seal.fail_once.load(Ordering::SeqCst));
    assert!(peer.audit_pubkey().await.is_some());
}

#[tokio::test]
async fn validate_policy_dry_run_valid_rejects_escalation_and_does_not_persist() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;

    let valid = h
        .service
        .validate_policy(
            &ctx(admin.clone(), "r-validate-policy"),
            ValidatePolicyRequest {
                namespace: "default".into(),
                name: Some("candidate".into()),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "app-*".into(),
                    actions: vec![Action::Encrypt, Action::Decrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    assert!(valid.valid);
    assert_eq!(valid.name.as_deref(), Some("candidate"));
    assert_eq!(valid.rule_count, 1);
    assert!(matches!(
        h.service
            .get_policy(&ctx(admin.clone(), "r-validate-get"), "default".into(), "candidate".into())
            .await,
        Err(CoreError::NotFound(_))
    ));

    assert!(matches!(
        h.service
            .validate_policy(
                &ctx(admin.clone(), "r-validate-invalid"),
                ValidatePolicyRequest {
                    namespace: "default".into(),
                    name: Some("candidate".into()),
                    rules: vec![PolicyRule {
                        effect: Effect::Allow,
                        key_spec_pattern: "app-*-bad".into(),
                        actions: vec![Action::Encrypt],
                        algorithms: Vec::new(),
                    }],
                },
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));

    let pol_admin_policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "r-validate-pa-policy"),
            CreatePolicyRequest {
                namespace: "default".into(),
                name: "pol-admin".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::PolicyAdmin],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let pol_admin_token = h
        .service
        .create_token(
            &ctx(admin.clone(), "r-validate-pa-token"),
            CreateTokenRequest {
                namespace: "default".into(),
                name: "pol-admin-svc".into(),
                policy_ids: vec![pol_admin_policy.id],
                ttl_secs: 3_600,
            },
        )
        .await
        .unwrap();
    let pol_admin = h
        .auth
        .authenticate(&AuthRequest {
            bearer_token: Some(pol_admin_token.token),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        h.service
            .validate_policy(
                &ctx(pol_admin, "r-validate-escalation"),
                ValidatePolicyRequest {
                    namespace: "default".into(),
                    name: None,
                    rules: vec![PolicyRule {
                        effect: Effect::Allow,
                        key_spec_pattern: "*".into(),
                        actions: vec![Action::SystemAdmin],
                        algorithms: Vec::new(),
                    }],
                },
            )
            .await
            .unwrap_err(),
        CoreError::PermissionDenied
    );
}

#[tokio::test]
async fn policy_algorithm_restriction_enforced_on_crypto_and_key_create() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    h.service
        .create_namespace(&ctx(admin.clone(), "a1"), "algo-ns".into())
        .await
        .unwrap();

    // One AES (HKDF) key and one ChaCha key, plus ciphertexts as admin.
    h.service
        .create_key_spec(&ctx(admin.clone(), "a2"), default_key_req("algo-ns", "aes-key"))
        .await
        .unwrap();
    let mut chacha_req = default_key_req("algo-ns", "chacha-key");
    chacha_req.algorithm = CipherAlgorithm::XChaCha20Poly1305;
    h.service
        .create_key_spec(&ctx(admin.clone(), "a3"), chacha_req)
        .await
        .unwrap();
    let aes_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "a4"),
            EncryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                plaintext: SecretBytes::from_slice(b"aes-data"),
                aad: None,
            },
        )
        .await
        .unwrap();
    let chacha_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "a5"),
            EncryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "chacha-key".into(),
                plaintext: SecretBytes::from_slice(b"chacha-data"),
                aad: None,
            },
        )
        .await
        .unwrap();

    // Policy: encrypt/decrypt/create only for HKDF-AES keys.
    let aes_policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "a6"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "aes-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Encrypt, Action::Decrypt, Action::KeyCreate],
                    algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                }],
            },
        )
        .await
        .unwrap();
    let restricted = Principal {
        id: "restricted-svc".into(),
        auth_method: AuthMethod::OidcJwt,
        namespace_scope: None,
        allowed_namespaces: vec!["algo-ns".into()],
        roles: vec![],
        direct_policy_ids: vec![aes_policy.id],
    };

    // Encrypt: AES key allowed, ChaCha key denied by algorithm.
    h.service
        .encrypt(
            &ctx(restricted.clone(), "a7"),
            EncryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                plaintext: SecretBytes::from_slice(b"ok"),
                aad: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .encrypt(
                &ctx(restricted.clone(), "a8"),
                EncryptRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "chacha-key".into(),
                    plaintext: SecretBytes::from_slice(b"no"),
                    aad: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // Decrypt: same split.
    h.service
        .decrypt(
            &ctx(restricted.clone(), "a9"),
            DecryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                ciphertext: aes_ct.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .decrypt(
                &ctx(restricted.clone(), "a10"),
                DecryptRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "chacha-key".into(),
                    ciphertext: chacha_ct.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // KeyCreate: requested algorithm is evaluated too.
    h.service
        .create_key_spec(
            &ctx(restricted.clone(), "a11"),
            default_key_req("algo-ns", "aes-key-2"),
        )
        .await
        .unwrap();
    let mut chacha_create = default_key_req("algo-ns", "chacha-key-2");
    chacha_create.algorithm = CipherAlgorithm::XChaCha20Poly1305;
    assert_eq!(
        h.service
            .create_key_spec(&ctx(restricted.clone(), "a12"), chacha_create)
            .await,
        Err(CoreError::PermissionDenied)
    );

    // A restricted Deny overrides an unrestricted Allow for its
    // algorithm only.
    let deny_aes_decrypt = h
        .service
        .create_policy(
            &ctx(admin.clone(), "a13"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "deny-aes-decrypt".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Deny,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Decrypt],
                    algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                }],
            },
        )
        .await
        .unwrap();
    let broad = h
        .service
        .create_policy(
            &ctx(admin.clone(), "a14"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "broad-decrypt".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Decrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let denied = Principal {
        direct_policy_ids: vec![broad.id, deny_aes_decrypt.id],
        ..restricted.clone()
    };
    assert_eq!(
        h.service
            .decrypt(
                &ctx(denied.clone(), "a15"),
                DecryptRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "aes-key".into(),
                    ciphertext: aes_ct.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );
    h.service
        .decrypt(
            &ctx(denied, "a16"),
            DecryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "chacha-key".into(),
                ciphertext: chacha_ct.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();

    // Duplicate algorithms in a rule are rejected at write time.
    assert!(matches!(
        h.service
            .create_policy(
                &ctx(admin.clone(), "a17"),
                CreatePolicyRequest {
                    namespace: "algo-ns".into(),
                    name: "dup-algos".into(),
                    rules: vec![PolicyRule {
                        effect: Effect::Allow,
                        key_spec_pattern: "*".into(),
                        actions: vec![Action::Encrypt],
                        algorithms: vec![
                            CipherAlgorithm::HkdfAes256Gcm,
                            CipherAlgorithm::HkdfAes256Gcm,
                        ],
                    }],
                },
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));

    // A restriction combined with an action it can never apply to
    // is likewise rejected instead of being stored inertly.
    assert!(matches!(
        h.service
            .create_policy(
                &ctx(admin.clone(), "a18"),
                CreatePolicyRequest {
                    namespace: "algo-ns".into(),
                    name: "inert-deny".into(),
                    rules: vec![PolicyRule {
                        effect: Effect::Deny,
                        key_spec_pattern: "*".into(),
                        actions: vec![Action::KeyDelete],
                        algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                    }],
                },
            )
            .await,
        Err(CoreError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn policy_algorithm_restriction_batch_rewrap_rewrap_datakey_and_admin() {
    let h = make_harness();
    let (_shares, admin) = init_and_unseal(&h).await;
    h.service
        .create_namespace(&ctx(admin.clone(), "b1"), "algo-ns".into())
        .await
        .unwrap();
    h.service
        .create_key_spec(&ctx(admin.clone(), "b2"), default_key_req("algo-ns", "aes-key"))
        .await
        .unwrap();
    let mut chacha_req = default_key_req("algo-ns", "chacha-key");
    chacha_req.algorithm = CipherAlgorithm::XChaCha20Poly1305;
    h.service
        .create_key_spec(&ctx(admin.clone(), "b3"), chacha_req)
        .await
        .unwrap();
    let aes_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "b4"),
            EncryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                plaintext: SecretBytes::from_slice(b"aes-data"),
                aad: None,
            },
        )
        .await
        .unwrap();
    let chacha_ct = h
        .service
        .encrypt(
            &ctx(admin.clone(), "b5"),
            EncryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "chacha-key".into(),
                plaintext: SecretBytes::from_slice(b"chacha-data"),
                aad: None,
            },
        )
        .await
        .unwrap();
    h.service
        .rotate_key_spec(&ctx(admin.clone(), "b6"), "algo-ns".into(), "aes-key".into())
        .await
        .unwrap();
    h.service
        .rotate_key_spec(&ctx(admin.clone(), "b7"), "algo-ns".into(), "chacha-key".into())
        .await
        .unwrap();

    // Operations restricted to HKDF-AES keys.
    let ops_policy = h
        .service
        .create_policy(
            &ctx(admin.clone(), "b8"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "aes-ops".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![
                        Action::Rewrap,
                        Action::RewrapDataKey,
                        Action::GenerateDataKey,
                        Action::DecryptDataKey,
                    ],
                    algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                }],
            },
        )
        .await
        .unwrap();
    let svc = Principal {
        id: "ops-svc".into(),
        auth_method: AuthMethod::OidcJwt,
        namespace_scope: None,
        allowed_namespaces: vec!["algo-ns".into()],
        roles: vec![],
        direct_policy_ids: vec![ops_policy.id],
    };

    // Batch rewrap (H1 regression): AES items succeed; the ChaCha
    // batch is denied outright by the algorithm phase.
    let rw = h
        .service
        .batch_rewrap(
            &ctx(svc.clone(), "b9"),
            "algo-ns".into(),
            "aes-key".into(),
            vec![BatchRewrapItem {
                ciphertext: aes_ct.ciphertext.clone(),
                aad: None,
                key_version: None,
            }],
        )
        .await
        .unwrap();
    assert!(rw[0].is_ok());
    assert_eq!(
        h.service
            .batch_rewrap(
                &ctx(svc.clone(), "b10"),
                "algo-ns".into(),
                "chacha-key".into(),
                vec![BatchRewrapItem {
                    ciphertext: chacha_ct.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                }],
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // Single rewrap follows the same split.
    h.service
        .rewrap(
            &ctx(svc.clone(), "b11"),
            RewrapRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                ciphertext: aes_ct.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .rewrap(
                &ctx(svc.clone(), "b12"),
                RewrapRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "chacha-key".into(),
                    ciphertext: chacha_ct.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // Data keys follow the same split, in both directions.
    let aes_dk = h
        .service
        .generate_data_key(
            &ctx(svc.clone(), "b13"),
            GenerateDataKeyRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                aad: None,
                return_plaintext: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .generate_data_key(
                &ctx(svc.clone(), "b14"),
                GenerateDataKeyRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "chacha-key".into(),
                    aad: None,
                    return_plaintext: true,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );
    let chacha_dk = h
        .service
        .generate_data_key(
            &ctx(admin.clone(), "b14a"),
            GenerateDataKeyRequest {
                namespace: "algo-ns".into(),
                key_spec: "chacha-key".into(),
                aad: None,
                return_plaintext: true,
            },
        )
        .await
        .unwrap();
    h.service
        .decrypt_data_key(
            &ctx(svc.clone(), "b14b"),
            DecryptDataKeyRequest {
                namespace: "algo-ns".into(),
                key_spec: "aes-key".into(),
                wrapped_key: aes_dk.wrapped_key.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .decrypt_data_key(
                &ctx(svc.clone(), "b14c"),
                DecryptDataKeyRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "chacha-key".into(),
                    wrapped_key: chacha_dk.wrapped_key.clone(),
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );

    // A restricted Deny bound to the cluster admin blocks the AES
    // key (deny beats the admin bypass in the exact phase) but not
    // the ChaCha key.
    h.service
        .create_policy(
            &ctx(admin.clone(), "b15"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "deny-aes-decrypt".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Deny,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Decrypt],
                    algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                }],
            },
        )
        .await
        .unwrap();
    h.service
        .bind_policy(
            &ctx(admin.clone(), "b16"),
            BindPolicyRequest {
                namespace: "algo-ns".into(),
                policy_name: "deny-aes-decrypt".into(),
                subject_type: SubjectType::Principal,
                subject_id: admin.id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        h.service
            .decrypt(
                &ctx(admin.clone(), "b17"),
                DecryptRequest {
                    namespace: "algo-ns".into(),
                    key_spec: "aes-key".into(),
                    ciphertext: aes_ct.ciphertext.clone(),
                    aad: None,
                    key_version: None,
                },
            )
            .await,
        Err(CoreError::PermissionDenied)
    );
    h.service
        .decrypt(
            &ctx(admin.clone(), "b18"),
            DecryptRequest {
                namespace: "algo-ns".into(),
                key_spec: "chacha-key".into(),
                ciphertext: chacha_ct.ciphertext.clone(),
                aad: None,
                key_version: None,
            },
        )
        .await
        .unwrap();

    // Existence probing: a caller under an unrestricted Deny gets
    // PermissionDenied for a missing key (the probe fails before
    // any load), while a plausible caller gets the NotFound.
    let allow_enc = h
        .service
        .create_policy(
            &ctx(admin.clone(), "b19"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "allow-enc".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let deny_enc = h
        .service
        .create_policy(
            &ctx(admin.clone(), "b20"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "deny-enc".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Deny,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: Vec::new(),
                }],
            },
        )
        .await
        .unwrap();
    let plausible = Principal {
        id: "plausible-svc".into(),
        auth_method: AuthMethod::OidcJwt,
        namespace_scope: None,
        allowed_namespaces: vec!["algo-ns".into()],
        roles: vec![],
        direct_policy_ids: vec![allow_enc.id],
    };
    let denied_probe = Principal {
        direct_policy_ids: vec![allow_enc.id, deny_enc.id],
        ..plausible.clone()
    };
    let ghost = EncryptRequest {
        namespace: "algo-ns".into(),
        key_spec: "ghost-key".into(),
        plaintext: SecretBytes::from_slice(b"x"),
        aad: None,
    };
    assert_eq!(
        h.service
            .encrypt(&ctx(denied_probe, "b21"), ghost.clone())
            .await,
        Err(CoreError::PermissionDenied)
    );
    assert!(matches!(
        h.service.encrypt(&ctx(plausible.clone(), "b22"), ghost.clone()).await,
        Err(CoreError::NotFound(_))
    ));

    // Accepted tradeoff, pinned deliberately: an algorithm-scoped
    // caller also gets NotFound for a missing key (their plausible
    // grant passes the probe, so they can distinguish missing from
    // denied for keys outside their algorithm scope).
    let enc_aes = h
        .service
        .create_policy(
            &ctx(admin.clone(), "b23"),
            CreatePolicyRequest {
                namespace: "algo-ns".into(),
                name: "enc-aes-only".into(),
                rules: vec![PolicyRule {
                    effect: Effect::Allow,
                    key_spec_pattern: "*".into(),
                    actions: vec![Action::Encrypt],
                    algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
                }],
            },
        )
        .await
        .unwrap();
    let scoped = Principal {
        direct_policy_ids: vec![enc_aes.id],
        ..plausible.clone()
    };
    assert!(matches!(
        h.service.encrypt(&ctx(scoped, "b24"), ghost).await,
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn service_config_validates_auto_unseal_retry_bounds() {
    let mut cfg = ServiceConfig::default();
    assert_eq!(cfg.auto_unseal_startup_retries, 3);
    assert_eq!(cfg.auto_unseal_retry_delay_secs, 2);
    assert!(cfg.validate().is_ok());

    cfg.auto_unseal_startup_retries = 20;
    cfg.auto_unseal_retry_delay_secs = 3_600;
    assert!(cfg.validate().is_ok());

    cfg.auto_unseal_startup_retries = 21;
    assert!(matches!(cfg.validate(), Err(CoreError::InvalidInput(_))));

    cfg.auto_unseal_startup_retries = 3;
    cfg.auto_unseal_retry_delay_secs = 3_601;
    assert!(matches!(cfg.validate(), Err(CoreError::InvalidInput(_))));
}
