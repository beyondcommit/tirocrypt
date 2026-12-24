use std::path::PathBuf;
use std::sync::Arc;

use futures_util::StreamExt;
use time::{Duration, OffsetDateTime};
use vault_core::{
    Action, AlgorithmParams, CipherAlgorithm, CoreError, Effect, InvalidationEvent, KeySpec,
    KeyState, KeyUsageFlags, KeyVersion, Namespace, Policy, PolicyBinding, PolicyRule,
    RotationPolicy, SealMetadata, ServiceTokenMetadata, ServiceTokenRecord, StorageBackend,
    SubjectType, VersionState,
};
use vault_storage::{InMemoryStorage, PostgresStorage, SqliteStorage};
use uuid::Uuid;

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("vault-storage-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn db_url(&self) -> String {
        let file = self.path.join("vault.sqlite");
        format!("sqlite://{}", file.display())
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn ts(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).expect("valid timestamp")
}

fn make_ns(name: &str, created_at: OffsetDateTime) -> Namespace {
    Namespace {
        id: Uuid::now_v7(),
        name: name.to_string(),
        created_at,
        deleted_at: None,
    }
}

fn make_key_spec(
    namespace_id: Uuid,
    name: &str,
    now: OffsetDateTime,
    rotation_policy: RotationPolicy,
    state: KeyState,
) -> (KeySpec, KeyVersion) {
    let spec = KeySpec {
        id: Uuid::now_v7(),
        namespace_id,
        name: name.to_string(),
        algorithm: CipherAlgorithm::HkdfAes256Gcm,
        algorithm_params: AlgorithmParams::None,
        allowed_ops: KeyUsageFlags::ALL,
        current_version: 1,
        min_decryption_version: 1,
        require_aad: false,
        max_payload_bytes: 65_536,
        rotation_policy,
        state,
        created_at: now,
        updated_at: now,
    };
    let ver = KeyVersion {
        key_spec_id: spec.id,
        version: 1,
        wrapped_dek: vec![1, 2, 3, 4, 5, 6, 7, 8],
        wrap_nonce: vec![9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
        state: VersionState::Active,
        created_at: now,
    };
    (spec, ver)
}

async fn run_contract_suite(store: Arc<dyn StorageBackend>) {
    let t0 = ts(1_766_200_000);
    let t1 = t0 + Duration::seconds(60);
    let t2 = t0 + Duration::seconds(3_600);
    let t_grace = t0 + Duration::days(7);

    // 1. Seal metadata set-once + CAS update_seal_metadata + wrapped_rk round-trip
    assert_eq!(store.get_seal_metadata().await.unwrap(), None);
    let seal = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 3,
        shares: 5,
        canary_ciphertext: vec![0xAA; 32],
        canary_nonce: vec![0xBB; 12],
        generation: 1,
        wrapped_rk: None,
        wrapped_rk_nonce: None,
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t0,
    };
    assert_eq!(
        store.update_seal_metadata(1, &seal).await.unwrap_err(),
        CoreError::Uninitialized
    );
    store.save_seal_metadata(&seal).await.unwrap();
    assert_eq!(store.get_seal_metadata().await.unwrap(), Some(seal.clone()));
    let err = store.save_seal_metadata(&seal).await.unwrap_err();
    assert_eq!(err, CoreError::AlreadyInitialized);

    let seal_v2 = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0xCC; 32],
        canary_nonce: vec![0xDD; 12],
        generation: 2,
        wrapped_rk: Some(vec![0xEE; 48]),
        wrapped_rk_nonce: Some(vec![0xFF; 12]),
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t1,
    };
    assert!(matches!(
        store.update_seal_metadata(2, &seal_v2).await.unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(store.get_seal_metadata().await.unwrap(), Some(seal.clone()));

    store.update_seal_metadata(1, &seal_v2).await.unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(seal_v2.clone())
    );
    assert!(matches!(
        store.update_seal_metadata(1, &seal).await.unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(seal_v2.clone())
    );

    // Concurrent CAS race on generation 2 -> 3: exactly one winner.
    let mut cas_handles = Vec::new();
    for i in 0u8..4 {
        let s = Arc::clone(&store);
        let candidate = SealMetadata {
            seal_type: "shamir".to_string(),
            threshold: 2,
            shares: 3,
            canary_ciphertext: vec![i.wrapping_add(1); 32],
            canary_nonce: vec![i.wrapping_add(20); 12],
            generation: 3,
            wrapped_rk: Some(vec![i.wrapping_add(40); 48]),
            wrapped_rk_nonce: Some(vec![i.wrapping_add(60); 12]),
            auto_seal_ciphertext: None,
            auto_seal_key_id: None,
            auto_seal_mechanism: None,
            created_at: t2,
        };
        cas_handles.push(tokio::spawn(async move {
            s.update_seal_metadata(2, &candidate)
                .await
                .map(|()| candidate)
        }));
    }
    let mut cas_winners = Vec::new();
    let mut cas_conflicts = 0usize;
    for handle in cas_handles {
        match handle.await.expect("cas task join") {
            Ok(winner) => cas_winners.push(winner),
            Err(CoreError::Conflict(_)) => cas_conflicts += 1,
            Err(other) => panic!("unexpected CAS error: {other:?}"),
        }
    }
    assert_eq!(cas_winners.len(), 1, "exactly one CAS racer must win");
    assert_eq!(cas_conflicts, 3, "all other CAS racers must get Conflict");
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(cas_winners[0].clone())
    );

    // CAS update migrating seal_type to auto-seal and back to shamir (covers Postgres too).
    let cas_auto = SealMetadata {
        seal_type: "pkcs11_uds".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0xD1; 32],
        canary_nonce: vec![0xD2; 12],
        generation: 4,
        wrapped_rk: Some(vec![0xD3; 48]),
        wrapped_rk_nonce: Some(vec![0xD4; 12]),
        auto_seal_ciphertext: Some(vec![0xD5; 61]),
        auto_seal_key_id: Some("wrap-key-1".to_string()),
        auto_seal_mechanism: Some("aes-gcm".to_string()),
        created_at: t2,
    };
    assert!(matches!(
        store.update_seal_metadata(2, &cas_auto).await.unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(cas_winners[0].clone())
    );
    store.update_seal_metadata(3, &cas_auto).await.unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(cas_auto.clone())
    );
    let cas_back_to_shamir = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0xE1; 32],
        canary_nonce: vec![0xE2; 12],
        generation: 5,
        wrapped_rk: Some(vec![0xE3; 48]),
        wrapped_rk_nonce: Some(vec![0xE4; 12]),
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t2,
    };
    store
        .update_seal_metadata(4, &cas_back_to_shamir)
        .await
        .unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(cas_back_to_shamir)
    );

    // 2. Namespace CRUD + unique slug constraint
    let ns_a = make_ns("payments", t0);
    let ns_b = make_ns("analytics", t1);
    store.create_namespace(&ns_a).await.unwrap();
    store.create_namespace(&ns_b).await.unwrap();

    assert_eq!(
        store.get_namespace_by_name("payments").await.unwrap(),
        Some(ns_a.clone())
    );
    assert_eq!(
        store.get_namespace_by_id(ns_a.id).await.unwrap(),
        Some(ns_a.clone())
    );
    assert_eq!(store.get_namespace_by_name("missing").await.unwrap(), None);
    assert_eq!(store.get_namespace_by_id(Uuid::now_v7()).await.unwrap(), None);

    let all_ns = store.list_namespaces().await.unwrap();
    assert_eq!(all_ns.len(), 2);
    assert!(all_ns.contains(&ns_a));
    assert!(all_ns.contains(&ns_b));

    let dup_ns = make_ns("payments", t2);
    assert!(matches!(
        store.create_namespace(&dup_ns).await.unwrap_err(),
        CoreError::AlreadyExists(_)
    ));

    // 3. KeySpec CRUD + unique (namespace_id, name) + KeyVersion fetch/list
    let (mut spec_a, ver_a1) = make_key_spec(
        ns_a.id,
        "card-vault",
        t0,
        RotationPolicy {
            auto_rotate: true,
            interval_secs: Some(3_600),
            next_rotation_at: Some(t1),
        },
        KeyState::Active,
    );
    // Same key name in another namespace must succeed.
    let (spec_b, ver_b1) = make_key_spec(
        ns_b.id,
        "card-vault",
        t0,
        RotationPolicy::default(),
        KeyState::Active,
    );
    store.create_key_spec(&spec_a, &ver_a1).await.unwrap();
    store.create_key_spec(&spec_b, &ver_b1).await.unwrap();

    let (dup_spec, dup_ver) = make_key_spec(
        ns_a.id,
        "card-vault",
        t1,
        RotationPolicy::default(),
        KeyState::Active,
    );
    assert!(matches!(
        store.create_key_spec(&dup_spec, &dup_ver).await.unwrap_err(),
        CoreError::AlreadyExists(_)
    ));

    assert_eq!(
        store
            .get_key_spec_by_name(ns_a.id, "card-vault")
            .await
            .unwrap(),
        Some(spec_a.clone())
    );
    assert_eq!(
        store.get_key_spec_by_id(spec_a.id).await.unwrap(),
        Some(spec_a.clone())
    );
    assert_eq!(store.list_key_specs(ns_a.id).await.unwrap(), vec![spec_a.clone()]);
    assert_eq!(
        store.get_key_version(spec_a.id, 1).await.unwrap(),
        Some(ver_a1.clone())
    );
    assert_eq!(store.get_key_version(spec_a.id, 2).await.unwrap(), None);
    assert_eq!(
        store.list_key_versions(spec_a.id).await.unwrap(),
        vec![ver_a1.clone()]
    );

    spec_a.require_aad = true;
    spec_a.allowed_ops = KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT;
    spec_a.updated_at = t1;
    store.update_key_spec(&spec_a).await.unwrap();
    assert_eq!(
        store.get_key_spec_by_id(spec_a.id).await.unwrap(),
        Some(spec_a.clone())
    );

    let (missing_spec, _) = make_key_spec(
        ns_a.id,
        "nonexistent",
        t0,
        RotationPolicy::default(),
        KeyState::Active,
    );
    assert!(matches!(
        store.update_key_spec(&missing_spec).await.unwrap_err(),
        CoreError::NotFound(_)
    ));

    // 4. Policy & binding CRUD + subject lookup + delete cascade
    let pol_enc = Policy {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        name: "encrypt-cards".to_string(),
        rules: vec![PolicyRule {
            effect: Effect::Allow,
            key_spec_pattern: "card-*".to_string(),
            actions: vec![Action::Encrypt],
            // POL-001: algorithm restrictions must round-trip
            // through storage unchanged.
            algorithms: vec![CipherAlgorithm::HkdfAes256Gcm, CipherAlgorithm::Aes256GcmSiv],
        }],
        created_at: t0,
        updated_at: t0,
    };
    let pol_dec = Policy {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        name: "decrypt-cards".to_string(),
        rules: vec![PolicyRule {
            effect: Effect::Allow,
            key_spec_pattern: "card-vault".to_string(),
            actions: vec![Action::Decrypt],
            algorithms: Vec::new(),
        }],
        created_at: t0,
        updated_at: t0,
    };
    let pol_other_ns = Policy {
        id: Uuid::now_v7(),
        namespace_id: ns_b.id,
        name: "encrypt-cards".to_string(),
        rules: vec![PolicyRule {
            effect: Effect::Allow,
            key_spec_pattern: "*".to_string(),
            actions: vec![Action::Encrypt],
            algorithms: Vec::new(),
        }],
        created_at: t0,
        updated_at: t0,
    };
    store.create_policy(&pol_enc).await.unwrap();
    store.create_policy(&pol_dec).await.unwrap();
    store.create_policy(&pol_other_ns).await.unwrap();

    let mut dup_pol = pol_enc.clone();
    dup_pol.id = Uuid::now_v7();
    assert!(matches!(
        store.create_policy(&dup_pol).await.unwrap_err(),
        CoreError::AlreadyExists(_)
    ));

    assert_eq!(
        store
            .get_policy_by_name(ns_a.id, "encrypt-cards")
            .await
            .unwrap(),
        Some(pol_enc.clone())
    );
    assert_eq!(
        store.get_policy_by_id(pol_dec.id).await.unwrap(),
        Some(pol_dec.clone())
    );
    assert_eq!(store.list_policies(ns_a.id).await.unwrap().len(), 2);

    let bind_principal = PolicyBinding {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        policy_id: pol_enc.id,
        subject_type: SubjectType::Principal,
        subject_id: "mtls:spiffe://example.org/svc/checkout".to_string(),
        created_at: t0,
    };
    let bind_role = PolicyBinding {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        policy_id: pol_dec.id,
        subject_type: SubjectType::Role,
        subject_id: "role:fraud".to_string(),
        created_at: t0,
    };
    let bind_other_ns = PolicyBinding {
        id: Uuid::now_v7(),
        namespace_id: ns_b.id,
        policy_id: pol_other_ns.id,
        subject_type: SubjectType::Role,
        subject_id: "role:fraud".to_string(),
        created_at: t0,
    };
    store.create_policy_binding(&bind_principal).await.unwrap();
    store.create_policy_binding(&bind_role).await.unwrap();
    store.create_policy_binding(&bind_other_ns).await.unwrap();

    // Cross-namespace policy binding must fail.
    let bad_bind = PolicyBinding {
        id: Uuid::now_v7(),
        namespace_id: ns_b.id,
        policy_id: pol_enc.id,
        subject_type: SubjectType::Role,
        subject_id: "role:bad".to_string(),
        created_at: t0,
    };
    assert!(store.create_policy_binding(&bad_bind).await.is_err());

    assert_eq!(
        store.list_bindings_for_policy(pol_enc.id).await.unwrap(),
        vec![bind_principal.clone()]
    );
    assert!(store
        .list_policies_for_principal(ns_a.id, &[])
        .await
        .unwrap()
        .is_empty());

    let matched = store
        .list_policies_for_principal(
            ns_a.id,
            &[
                "mtls:spiffe://example.org/svc/checkout".to_string(),
                "role:fraud".to_string(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(matched.len(), 2);
    assert!(matched.contains(&pol_enc));
    assert!(matched.contains(&pol_dec));

    // In-place update_policy updates rules & updated_at, preserves id/name/created_at & bindings.
    let updated_rules = vec![PolicyRule {
        effect: Effect::Allow,
        key_spec_pattern: "card-*".to_string(),
        actions: vec![Action::Encrypt, Action::Decrypt],
        algorithms: Vec::new(),
    }];
    let pol_enc_patch = Policy {
        id: pol_enc.id,
        namespace_id: ns_a.id,
        name: "must-not-change-name".to_string(),
        rules: updated_rules.clone(),
        created_at: t2,
        updated_at: t1,
    };
    store.update_policy(&pol_enc_patch).await.unwrap();

    let mut expected_pol_enc = pol_enc.clone();
    expected_pol_enc.rules = updated_rules;
    expected_pol_enc.updated_at = t1;
    assert_eq!(
        store.get_policy_by_id(pol_enc.id).await.unwrap(),
        Some(expected_pol_enc.clone())
    );
    assert_eq!(
        store
            .get_policy_by_name(ns_a.id, "encrypt-cards")
            .await
            .unwrap(),
        Some(expected_pol_enc.clone())
    );
    assert_eq!(
        store.list_bindings_for_policy(pol_enc.id).await.unwrap(),
        vec![bind_principal.clone()]
    );
    assert_eq!(
        store
            .list_policies_for_principal(
                ns_a.id,
                &["mtls:spiffe://example.org/svc/checkout".to_string()],
            )
            .await
            .unwrap(),
        vec![expected_pol_enc]
    );

    let missing_pol = Policy {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        name: "missing".to_string(),
        rules: vec![],
        created_at: t0,
        updated_at: t1,
    };
    assert!(matches!(
        store.update_policy(&missing_pol).await.unwrap_err(),
        CoreError::NotFound(_)
    ));

    let wrong_ns_pol = Policy {
        id: pol_enc.id,
        namespace_id: ns_b.id,
        name: "encrypt-cards".to_string(),
        rules: vec![],
        created_at: t0,
        updated_at: t2,
    };
    assert!(matches!(
        store.update_policy(&wrong_ns_pol).await.unwrap_err(),
        CoreError::NotFound(_)
    ));

    // Deleting policy cascades to its bindings.
    store
        .delete_policy(ns_a.id, "encrypt-cards")
        .await
        .unwrap();
    assert_eq!(
        store
            .get_policy_by_name(ns_a.id, "encrypt-cards")
            .await
            .unwrap(),
        None
    );
    assert!(store
        .list_bindings_for_policy(pol_enc.id)
        .await
        .unwrap()
        .is_empty());

    store
        .delete_policy_binding(ns_a.id, bind_role.id)
        .await
        .unwrap();
    assert!(store
        .list_bindings_for_policy(pol_dec.id)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        store
            .delete_policy_binding(ns_a.id, bind_role.id)
            .await
            .unwrap_err(),
        CoreError::NotFound(_)
    ));

    // 5. Token create / lookup by hash / revoke / list (metadata never contains raw token or hash)
    let token_hash = [0x42u8; 32];
    let token = ServiceTokenRecord {
        id: Uuid::now_v7(),
        namespace_id: ns_a.id,
        name: "checkout-tok".to_string(),
        token_hash,
        policy_ids: vec![pol_dec.id],
        created_by: "bootstrap".to_string(),
        created_at: t0,
        expires_at: t2,
        revoked_at: None,
    };
    store.create_token(&token).await.unwrap();

    let mut dup_tok = token.clone();
    dup_tok.id = Uuid::now_v7();
    assert!(matches!(
        store.create_token(&dup_tok).await.unwrap_err(),
        CoreError::AlreadyExists(_)
    ));

    assert_eq!(
        store.get_token_by_hash(&token_hash).await.unwrap(),
        Some(token.clone())
    );
    assert_eq!(
        store.get_token_by_id(ns_a.id, token.id).await.unwrap(),
        Some(token.clone())
    );
    assert_eq!(store.get_token_by_id(ns_b.id, token.id).await.unwrap(), None);

    let listed = store.list_tokens(ns_a.id).await.unwrap();
    assert_eq!(listed, vec![ServiceTokenMetadata::from(&token)]);
    let serialized = serde_json::to_string(&listed).unwrap();
    assert!(!serialized.contains("token_hash"));
    assert!(!serialized.contains(vault_core::brand::TOKEN_PREFIX));

    assert!(store.revoke_token(ns_a.id, token.id, t1).await.unwrap());
    assert!(!store.revoke_token(ns_a.id, token.id, t2).await.unwrap());
    let revoked = store.get_token_by_id(ns_a.id, token.id).await.unwrap().unwrap();
    assert_eq!(revoked.revoked_at, Some(t1));

    // 6. Rotation due query + require_due_at guard + concurrent_rotation_race_increments_exactly_once
    assert!(store.list_due_rotations(t0).await.unwrap().is_empty());
    let due = store.list_due_rotations(t1).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].key_spec_id, spec_a.id);
    assert_eq!(due[0].expected_version, 1);

    let early_v2 = KeyVersion {
        key_spec_id: spec_a.id,
        version: 2,
        wrapped_dek: vec![0x22; 48],
        wrap_nonce: vec![0x33; 12],
        state: VersionState::Active,
        created_at: t0,
    };
    assert_eq!(
        store
            .try_rotate_key_spec(spec_a.id, 1, Some(t0), early_v2, Some(t2))
            .await
            .unwrap(),
        None
    );

    let mut handles = Vec::new();
    for i in 0u8..8 {
        let s = Arc::clone(&store);
        let key_id = spec_a.id;
        handles.push(tokio::spawn(async move {
            let new_ver = KeyVersion {
                key_spec_id: key_id,
                version: 2,
                wrapped_dek: vec![i.wrapping_add(1); 48],
                wrap_nonce: vec![i.wrapping_add(10); 12],
                state: VersionState::Active,
                created_at: t1,
            };
            s.try_rotate_key_spec(key_id, 1, Some(t1), new_ver, Some(t2))
                .await
        }));
    }

    let mut winners = Vec::new();
    let mut losers = 0usize;
    for handle in handles {
        match handle.await.expect("task join").expect("rotate result") {
            Some(updated) => winners.push(updated),
            None => losers += 1,
        }
    }
    assert_eq!(winners.len(), 1, "exactly one racer must win rotation");
    assert_eq!(losers, 7, "all other racers must return None");
    assert_eq!(winners[0].current_version, 2);
    assert_eq!(winners[0].rotation_policy.next_rotation_at, Some(t2));
    assert_eq!(winners[0].updated_at, t1);

    let versions = store.list_key_versions(spec_a.id).await.unwrap();
    assert_eq!(
        versions.iter().map(|v| v.version).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(versions[0].state, VersionState::DecryptOnly);
    assert_eq!(versions[1].state, VersionState::Active);

    // 7. Purge old versions below version 2
    let purged_old = store.purge_old_versions(spec_a.id, 2).await.unwrap();
    assert_eq!(purged_old, 1);
    let v1_after = store.get_key_version(spec_a.id, 1).await.unwrap().unwrap();
    assert_eq!(v1_after.state, VersionState::Destroyed);
    assert!(v1_after.wrapped_dek.is_empty());
    assert!(v1_after.wrap_nonce.is_empty());
    assert_eq!(store.purge_old_versions(spec_a.id, 2).await.unwrap(), 0);
    let v2_after = store.get_key_version(spec_a.id, 2).await.unwrap().unwrap();
    assert_eq!(v2_after.state, VersionState::Active);
    assert!(!v2_after.wrapped_dek.is_empty());

    // 8. Soft-delete grace-period query (list_due_purges) & permanent purge_key_spec
    let (mut spec_del, ver_del) = make_key_spec(
        ns_a.id,
        "retiring-key",
        t0,
        RotationPolicy::default(),
        KeyState::PendingDeletion {
            delete_after: t_grace,
        },
    );
    spec_del.updated_at = t0;
    store.create_key_spec(&spec_del, &ver_del).await.unwrap();

    assert!(store
        .list_due_purges(t_grace - Duration::seconds(1))
        .await
        .unwrap()
        .is_empty());
    assert!(!store
        .purge_key_spec(spec_del.id, t_grace - Duration::seconds(1))
        .await
        .unwrap());

    let due_purges = store.list_due_purges(t_grace).await.unwrap();
    assert_eq!(due_purges.len(), 1);
    assert_eq!(due_purges[0].key_spec_id, spec_del.id);
    assert_eq!(due_purges[0].name, "retiring-key");
    assert_eq!(due_purges[0].delete_after, t_grace);

    assert!(store.purge_key_spec(spec_del.id, t_grace).await.unwrap());
    let destroyed = store.get_key_version(spec_del.id, 1).await.unwrap().unwrap();
    assert_eq!(destroyed.state, VersionState::Destroyed);
    assert!(destroyed.wrapped_dek.is_empty());
    assert!(destroyed.wrap_nonce.is_empty());

    assert!(store.list_due_purges(t_grace).await.unwrap().is_empty());
    assert!(!store.purge_key_spec(spec_del.id, t_grace).await.unwrap());

    // 9. Regression tests: update_key_spec preserves rotated current_version, and
    //    try_rotate_key_spec(require_due_at = Some(..)) enforces Active + auto_rotate.
    let (mut spec_guard, _) = make_key_spec(
        ns_a.id,
        "rotation-guard-key",
        t0,
        RotationPolicy {
            auto_rotate: true,
            interval_secs: Some(3_600),
            next_rotation_at: Some(t1),
        },
        KeyState::Active,
    );
    let spec_guard_v1 = KeyVersion {
        key_spec_id: spec_guard.id,
        version: 1,
        wrapped_dek: vec![0x41; 48],
        wrap_nonce: vec![0x42; 12],
        state: VersionState::Active,
        created_at: t0,
    };
    store
        .create_key_spec(&spec_guard, &spec_guard_v1)
        .await
        .unwrap();

    // (b) Disabled key spec is rejected by require_due_at guard.
    spec_guard.state = KeyState::Disabled;
    spec_guard.updated_at = t1;
    store.update_key_spec(&spec_guard).await.unwrap();
    let blocked_disabled = KeyVersion {
        key_spec_id: spec_guard.id,
        version: 2,
        wrapped_dek: vec![0x43; 48],
        wrap_nonce: vec![0x44; 12],
        state: VersionState::Active,
        created_at: t1,
    };
    assert_eq!(
        store
            .try_rotate_key_spec(spec_guard.id, 1, Some(t1), blocked_disabled, Some(t2))
            .await
            .unwrap(),
        None
    );

    // (b) Active key spec with auto_rotate = false is rejected by require_due_at guard.
    spec_guard.state = KeyState::Active;
    spec_guard.rotation_policy.auto_rotate = false;
    spec_guard.rotation_policy.next_rotation_at = Some(t1);
    store.update_key_spec(&spec_guard).await.unwrap();
    let blocked_manual = KeyVersion {
        key_spec_id: spec_guard.id,
        version: 2,
        wrapped_dek: vec![0x45; 48],
        wrap_nonce: vec![0x46; 12],
        state: VersionState::Active,
        created_at: t1,
    };
    assert_eq!(
        store
            .try_rotate_key_spec(spec_guard.id, 1, Some(t1), blocked_manual, Some(t2))
            .await
            .unwrap(),
        None
    );

    // Re-enable auto_rotate and rotate from v1 -> v2.
    spec_guard.rotation_policy.auto_rotate = true;
    spec_guard.rotation_policy.next_rotation_at = Some(t1);
    store.update_key_spec(&spec_guard).await.unwrap();
    let mut stale_snapshot = spec_guard.clone();
    assert_eq!(stale_snapshot.current_version, 1);

    let guard_v2 = KeyVersion {
        key_spec_id: spec_guard.id,
        version: 2,
        wrapped_dek: vec![0x47; 48],
        wrap_nonce: vec![0x48; 12],
        state: VersionState::Active,
        created_at: t1,
    };
    let rotated = store
        .try_rotate_key_spec(spec_guard.id, 1, Some(t1), guard_v2, Some(t2))
        .await
        .unwrap()
        .expect("eligible key spec must rotate");
    assert_eq!(rotated.current_version, 2);

    // (a) Updating policy with a stale current_version = 1 must NOT roll back version 2.
    stale_snapshot.require_aad = true;
    stale_snapshot.updated_at = t2;
    store.update_key_spec(&stale_snapshot).await.unwrap();
    let after_stale_update = store.get_key_spec_by_id(spec_guard.id).await.unwrap().unwrap();
    assert_eq!(after_stale_update.current_version, 2);
    assert!(after_stale_update.require_aad);

    // 10. subscribe_invalidations returns an object-safe stream cleanly
    let _stream = store.subscribe_invalidations().await.unwrap();
}

#[tokio::test]
async fn contract_in_memory() {
    let store: Arc<dyn StorageBackend> = Arc::new(InMemoryStorage::new());
    run_contract_suite(store).await;
}

#[tokio::test]
async fn contract_sqlite_in_memory() {
    let store: Arc<dyn StorageBackend> = Arc::new(
        SqliteStorage::connect(":memory:")
            .await
            .expect("connect sqlite :memory:"),
    );
    run_contract_suite(store).await;
}

#[tokio::test]
async fn contract_sqlite_file_wal() {
    let dir = TempDbDir::new();
    let store: Arc<dyn StorageBackend> = Arc::new(
        SqliteStorage::connect(&dir.db_url())
            .await
            .expect("connect sqlite file"),
    );
    run_contract_suite(store).await;
}

#[tokio::test]
async fn contract_postgres_if_configured() {
    let env_key = vault_core::brand::env_var("TEST_POSTGRES_URL");
    let Ok(url) = std::env::var(&env_key) else {
        eprintln!("{env_key} unset; skipping Postgres contract test");
        return;
    };
    let store = PostgresStorage::connect(&url, 8)
        .await
        .expect("connect postgres");
    sqlx::query("DELETE FROM seal_metadata")
        .execute(store.pool())
        .await
        .expect("clear seal_metadata");
    let mut stream = store
        .subscribe_invalidations()
        .await
        .expect("subscribe invalidations");
    let t0 = ts(1_766_200_000);
    let seal_v1 = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0x11; 32],
        canary_nonce: vec![0x22; 12],
        generation: 1,
        wrapped_rk: Some(vec![0x33; 48]),
        wrapped_rk_nonce: Some(vec![0x44; 12]),
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t0,
    };
    store.save_seal_metadata(&seal_v1).await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), stream.next())
            .await
            .is_err(),
        "save_seal_metadata must not emit SealMetadataChanged before bootstrap rows complete"
    );

    store.notify_seal_metadata_changed().await.unwrap();
    let notified = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("receive notify_seal_metadata_changed event")
        .expect("invalidation stream open");
    assert_eq!(notified, InvalidationEvent::SealMetadataChanged);

    let seal_v2 = SealMetadata {
        generation: 2,
        canary_ciphertext: vec![0x55; 32],
        ..seal_v1
    };
    assert!(matches!(
        store.update_seal_metadata(99, &seal_v2).await.unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), stream.next())
            .await
            .is_err(),
        "conflicting update_seal_metadata must not emit SealMetadataChanged"
    );

    store.update_seal_metadata(1, &seal_v2).await.unwrap();
    let updated = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("receive update_seal_metadata event")
        .expect("invalidation stream open");
    assert_eq!(updated, InvalidationEvent::SealMetadataChanged);

    drop(stream);
    sqlx::query("DELETE FROM seal_metadata")
        .execute(store.pool())
        .await
        .expect("reset seal_metadata for contract suite");
    run_contract_suite(Arc::new(store)).await;
}

async fn run_save_wrapped_rk_suite(store: Arc<dyn StorageBackend>) {
    let t0 = ts(1_766_200_000);
    let seal = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0x11; 32],
        canary_nonce: vec![0x22; 12],
        generation: 4,
        wrapped_rk: Some(vec![0x33; 48]),
        wrapped_rk_nonce: Some(vec![0x44; 12]),
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t0,
    };
    store.save_seal_metadata(&seal).await.unwrap();
    assert_eq!(store.get_seal_metadata().await.unwrap(), Some(seal));
}

async fn run_auto_seal_metadata_suite(store: Arc<dyn StorageBackend>) {
    let t0 = ts(1_766_200_000);
    let t1 = t0 + Duration::seconds(60);
    let t2 = t1 + Duration::seconds(60);

    let auto_v1 = SealMetadata {
        seal_type: "pkcs11_uds".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0x11; 32],
        canary_nonce: vec![0x22; 12],
        generation: 1,
        wrapped_rk: Some(vec![0x33; 48]),
        wrapped_rk_nonce: Some(vec![0x44; 12]),
        auto_seal_ciphertext: Some(vec![0x55; 61]),
        auto_seal_key_id: Some("tirocrypt-root-wrap".to_string()),
        auto_seal_mechanism: Some("aes-gcm".to_string()),
        created_at: t0,
    };
    store.save_seal_metadata(&auto_v1).await.unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(auto_v1.clone())
    );

    // CAS mismatch leaves existing row and auto_seal_* columns untouched.
    let migrated_shamir = SealMetadata {
        seal_type: "shamir".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0x66; 32],
        canary_nonce: vec![0x77; 12],
        generation: 2,
        wrapped_rk: Some(vec![0x88; 48]),
        wrapped_rk_nonce: Some(vec![0x99; 12]),
        auto_seal_ciphertext: None,
        auto_seal_key_id: None,
        auto_seal_mechanism: None,
        created_at: t1,
    };
    assert!(matches!(
        store
            .update_seal_metadata(99, &migrated_shamir)
            .await
            .unwrap_err(),
        CoreError::Conflict(_)
    ));
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(auto_v1.clone())
    );

    // Matching CAS updates seal_type and clears auto_seal_* columns.
    store
        .update_seal_metadata(1, &migrated_shamir)
        .await
        .unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(migrated_shamir.clone())
    );

    // Migrating back to auto-seal updates seal_type and populates auto_seal_* columns.
    let migrated_auto = SealMetadata {
        seal_type: "http_kms".to_string(),
        threshold: 2,
        shares: 3,
        canary_ciphertext: vec![0xAA; 32],
        canary_nonce: vec![0xBB; 12],
        generation: 3,
        wrapped_rk: Some(vec![0xCC; 48]),
        wrapped_rk_nonce: Some(vec![0xDD; 12]),
        auto_seal_ciphertext: Some(vec![0xEE; 72]),
        auto_seal_key_id: Some("transit-key-1".to_string()),
        auto_seal_mechanism: Some("vault-transit".to_string()),
        created_at: t2,
    };
    store
        .update_seal_metadata(2, &migrated_auto)
        .await
        .unwrap();
    assert_eq!(
        store.get_seal_metadata().await.unwrap(),
        Some(migrated_auto)
    );
}

#[tokio::test]
async fn auto_seal_metadata_roundtrip_and_cas_migration() {
    run_auto_seal_metadata_suite(Arc::new(InMemoryStorage::new())).await;
    run_auto_seal_metadata_suite(Arc::new(
        SqliteStorage::connect(":memory:")
            .await
            .expect("connect sqlite :memory:"),
    ))
    .await;
}

#[tokio::test]
async fn save_seal_metadata_persists_wrapped_rk_and_generation() {
    run_save_wrapped_rk_suite(Arc::new(InMemoryStorage::new())).await;
    run_save_wrapped_rk_suite(Arc::new(
        SqliteStorage::connect(":memory:")
            .await
            .expect("connect sqlite :memory:"),
    ))
    .await;
}

#[tokio::test]
async fn sqlite_migrates_v01_rows_with_defaults() {
    use sqlx::migrate::Migrator;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::Row;
    use std::str::FromStr;

    let dir = TempDbDir::new();
    let v1_dir = dir.path.join("v1_migrations");
    std::fs::create_dir_all(&v1_dir).expect("create v1 migrations dir");
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/sqlite/0001_init.sql"
        ),
        v1_dir.join("0001_init.sql"),
    )
    .expect("copy 0001_init.sql");

    let db_url = dir.db_url();
    let opts = SqliteConnectOptions::from_str(&db_url)
        .expect("parse sqlite url")
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect sqlite v1");

    let v1_migrator = Migrator::new(v1_dir.as_path())
        .await
        .expect("build v1 migrator");
    v1_migrator.run(&pool).await.expect("run v1 migration");

    let t0 = ts(1_766_200_000);
    let t0_str = "2025-12-20T03:06:40.000000000Z".to_string();
    sqlx::query(
        "INSERT INTO seal_metadata \
         (id, seal_type, threshold, shares, canary_ciphertext, canary_nonce, created_at) \
         VALUES (1, 'shamir', 3, 5, ?, ?, ?)",
    )
    .bind(vec![0xAAu8; 32])
    .bind(vec![0xBBu8; 12])
    .bind(&t0_str)
    .execute(&pool)
    .await
    .expect("insert v0.1 seal_metadata");

    let event_id = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO audit_events \
         (event_id, node_id, boot_id, seq, timestamp, request_id, action, outcome, \
          chain_status, prev_hash, event_hash) \
         VALUES (?, 'node-1', 'boot-1', 1, ?, 'req-1', 'sys.unseal', 'Success', \
                 'Signed', '00', '11')",
    )
    .bind(&event_id)
    .bind(&t0_str)
    .execute(&pool)
    .await
    .expect("insert v0.1 audit_events");
    pool.close().await;

    // Opening via SqliteStorage applies 0002_pre_pilot_hardening.sql cleanly.
    let store = SqliteStorage::connect(&db_url)
        .await
        .expect("upgrade sqlite to 0002");
    let loaded = store
        .get_seal_metadata()
        .await
        .expect("read migrated seal_metadata")
        .expect("row present");
    assert_eq!(loaded.generation, 1);
    assert_eq!(loaded.wrapped_rk, None);
    assert_eq!(loaded.wrapped_rk_nonce, None);
    assert_eq!(loaded.auto_seal_ciphertext, None);
    assert_eq!(loaded.auto_seal_key_id, None);
    assert_eq!(loaded.auto_seal_mechanism, None);
    assert_eq!(loaded.threshold, 3);
    assert_eq!(loaded.shares, 5);
    assert_eq!(loaded.created_at, t0);

    let check_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::from_str(&db_url).unwrap())
        .await
        .expect("reconnect sqlite");
    let row = sqlx::query("SELECT details_json FROM audit_events WHERE event_id = ?")
        .bind(&event_id)
        .fetch_one(&check_pool)
        .await
        .expect("fetch migrated audit row");
    let details_json: Option<String> = row.try_get("details_json").expect("read details_json");
    assert_eq!(details_json, None);
}
