use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Timelike, Utc};
use sha2::{Digest, Sha256};
use strongbox_audit::verify_events;
use strongbox_auth::TokenAuthenticator;
use strongbox_core::{
    Action, AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditSink, AuthMethod, AuthRequest,
    Authenticator, ChainStatus, CipherAlgorithm, Clock, CoreError, Effect, KeyState, KeyUsageFlags,
    PolicyRule, Principal, RotationPolicy, Seal, SealState, SecretBytes, StorageBackend,
    SubjectType, VersionState,
};
use strongbox_crypto::{
    derive_namespace_kek, encode_hex_32, wrap_dek, CipherRegistry, ShamirSeal,
};
use strongbox_service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, DecryptDataKeyRequest, DecryptRequest, EncryptRequest,
    GenerateDataKeyRequest, InitRequest, KeyCache, RequestContext, RewrapRequest, ServiceConfig,
    UpdateKeySpecPolicyRequest, VaultService,
};
use strongbox_storage::InMemoryStorage;
use uuid::Uuid;

struct MockClock {
    now: RwLock<DateTime<Utc>>,
}

impl MockClock {
    fn new(now: DateTime<Utc>) -> Self {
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
    fn now(&self) -> DateTime<Utc> {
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
        let hash = strongbox_crypto::decode_hex_32(&event.event_hash)?;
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

fn start_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-20T00:00:00.123456789Z")
        .unwrap()
        .with_timezone(&Utc)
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
                    ciphertext: ct1,
                    aad: None,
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
            strongbox_core::KeyVersion {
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
        .encrypt(&strongbox_core::CipherInput {
            namespace_id: spec.namespace_id,
            key_spec_id: spec.id,
            version: 2,
            dek: &dek_v2,
            payload: b"from-peer-node",
            aad_or_tweak: None,
            usage: strongbox_core::CipherUsage::Direct,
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
        engine: &Arc<dyn strongbox_core::CipherEngine>,
        rk: &SecretBytes,
        name: &str,
    ) -> (strongbox_core::KeySpec, Vec<u8>, Vec<u8>) {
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
                strongbox_core::KeyVersion {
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
            .encrypt(&strongbox_core::CipherInput {
                namespace_id: spec.namespace_id,
                key_spec_id: spec.id,
                version: 2,
                dek: &dek_v2,
                payload: b"v2",
                aad_or_tweak: None,
                usage: strongbox_core::CipherUsage::Direct,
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
        DateTime::parse_from_rfc3339("2026-12-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc),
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
