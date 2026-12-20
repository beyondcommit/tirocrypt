use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, SubsecRound};
use sqlx::postgres::PgPoolOptions;
use vault_audit::{
    verify_events, verify_jsonl_file, CompositeAuditSink, CompositeMode, JsonFileAuditSink,
    PostgresAuditSink, StdoutAuditSink, VerificationReport,
};
use vault_core::{
    AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditSink, AuthMethod, ChainStatus, CoreError,
    SecretBytes,
};
use vault_crypto::audit_signer::{
    decode_hex_32, encode_hex_32, AuditKeypair, GENESIS_HASH, GENESIS_HASH_HEX,
};
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("vault-audit-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_keypair(seed_byte: u8) -> AuditKeypair {
    AuditKeypair::from_root_key(&SecretBytes::from_slice(&[seed_byte; 32])).expect("audit keypair")
}

fn make_signed_event(
    kp: &AuditKeypair,
    node_id: &str,
    boot_id: &str,
    seq: u64,
    prev_hash: [u8; 32],
    action: &str,
) -> (AuditEvent, [u8; 32]) {
    make_signed_event_scoped(kp, node_id, boot_id, seq, prev_hash, action, None)
}

fn make_signed_event_scoped(
    kp: &AuditKeypair,
    node_id: &str,
    boot_id: &str,
    seq: u64,
    prev_hash: [u8; 32],
    action: &str,
    scope: Option<(Uuid, Option<&str>)>,
) -> (AuditEvent, [u8; 32]) {
    let namespace_id = scope.map(|(ns, _)| ns);
    let resource_key_spec = scope.and_then(|(_, spec)| spec);
    let mut event = AuditEvent {
        event_id: Uuid::now_v7(),
        node_id: node_id.to_string(),
        boot_id: boot_id.to_string(),
        seq,
        timestamp: DateTime::from_timestamp(1_766_200_000 + seq as i64, 123_456_000)
            .expect("timestamp")
            .trunc_subsecs(6),
        request_id: format!("req-{node_id}-{boot_id}-{seq}"),
        namespace_id,
        principal_id: Some("tok:ci".to_string()),
        auth_method: Some(AuthMethod::ScopedToken),
        action: action.to_string(),
        resource_key_spec: resource_key_spec.map(str::to_string),
        resource_key_version: resource_key_spec.map(|_| 1),
        outcome: AuditOutcome::Success,
        error_code: None,
        aad_sha256: None,
        client_addr: Some("127.0.0.1".to_string()),
        details: None,
        chain_status: ChainStatus::Signed,
        prev_hash: encode_hex_32(&prev_hash),
        event_hash: String::new(),
        signature: None,
    };
    let hash = AuditKeypair::compute_event_hash(&prev_hash, &event).expect("compute event hash");
    event.event_hash = encode_hex_32(&hash);
    event.signature = Some(kp.sign_hash(&hash));
    (event, hash)
}

fn make_unsealed_pending_event(node_id: &str, boot_id: &str, seq: u64, action: &str) -> AuditEvent {
    let ts = DateTime::from_timestamp(1_766_200_000 + seq as i64, 0)
        .expect("timestamp")
        .trunc_subsecs(6);
    AuditEvent {
        event_id: Uuid::now_v7(),
        node_id: node_id.to_string(),
        boot_id: boot_id.to_string(),
        seq,
        timestamp: ts,
        request_id: format!("req-pending-{node_id}-{boot_id}-{seq}"),
        namespace_id: None,
        principal_id: None,
        auth_method: None,
        action: action.to_string(),
        resource_key_spec: None,
        resource_key_version: None,
        outcome: AuditOutcome::Denied,
        error_code: Some("SEALED".to_string()),
        aad_sha256: None,
        client_addr: Some("127.0.0.1".to_string()),
        details: None,
        chain_status: ChainStatus::UnsealedPending,
        prev_hash: GENESIS_HASH_HEX.to_string(),
        event_hash: GENESIS_HASH_HEX.to_string(),
        signature: None,
    }
}

#[derive(Default)]
struct MemoryAuditSink {
    events: Mutex<Vec<AuditEvent>>,
    fail_record: bool,
    fail_reopen: bool,
    reopen_calls: AtomicUsize,
    queryable: bool,
}

impl MemoryAuditSink {
    fn new(fail_record: bool, queryable: bool) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail_record,
            fail_reopen: false,
            reopen_calls: AtomicUsize::new(0),
            queryable,
        }
    }

    fn with_fail_reopen(fail_reopen: bool) -> Self {
        Self {
            fail_reopen,
            ..Self::new(false, false)
        }
    }

    fn recorded(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("lock").clone()
    }

    fn reopen_count(&self) -> usize {
        self.reopen_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl AuditSink for MemoryAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        if self.fail_record {
            return Err(CoreError::AuditUnavailable("mock sink failure".into()));
        }
        self.events.lock().expect("lock").push(event.clone());
        Ok(())
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let guard = self.events.lock().expect("lock");
        let last = guard
            .iter()
            .rev()
            .find(|e| e.node_id == node_id && e.chain_status == ChainStatus::Signed);
        match last {
            Some(ev) => {
                let hash = decode_hex_32(&ev.event_hash)?;
                Ok(Some((ev.seq, hash)))
            }
            None => Ok(None),
        }
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        if !self.queryable {
            return Err(CoreError::InvalidInput("non-queryable sink".into()));
        }
        let guard = self.events.lock().expect("lock");
        let total = guard.len() as u64;
        let offset = usize::try_from(q.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(q.limit).unwrap_or(usize::MAX);
        let events = guard.iter().skip(offset).take(limit).cloned().collect();
        Ok(AuditPage {
            events,
            total,
            offset: q.offset,
            limit: q.limit,
        })
    }

    async fn reopen(&self) -> Result<(), CoreError> {
        self.reopen_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_reopen {
            return Err(CoreError::AuditUnavailable("mock reopen failure".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn json_file_sink_persists_resumes_and_verifies() {
    let dir = TempDirGuard::new();
    let path = dir.file("audit.jsonl");
    let kp = make_keypair(0x11);

    let (ev1, h1) = make_signed_event(&kp, "node-a", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    let (ev2, h2) = make_signed_event(&kp, "node-a", "boot-1", 2, h1, "data.encrypt");
    let (ev3, h3) = make_signed_event(&kp, "node-a", "boot-1", 3, h2, "data.decrypt");

    {
        let sink = JsonFileAuditSink::open(&path, true).expect("open jsonl sink");
        assert_eq!(sink.last_chain_link("node-a").await.unwrap(), None);
        sink.record(&ev1).await.unwrap();
        sink.record(&ev2).await.unwrap();
        sink.record(&ev3).await.unwrap();
        assert_eq!(sink.last_chain_link("node-a").await.unwrap(), Some((3, h3)));
    }

    // Reopen and confirm chain resumes from (seq=3, h3).
    let reopened = JsonFileAuditSink::open(&path, false).expect("reopen jsonl sink");
    assert_eq!(
        reopened.last_chain_link("node-a").await.unwrap(),
        Some((3, h3))
    );
    assert_eq!(reopened.last_chain_link("node-other").await.unwrap(), None);

    let (ev4, _h4) = make_signed_event(&kp, "node-a", "boot-2", 4, h3, "key.rotate");
    reopened.record(&ev4).await.unwrap();

    // Also record an independent node chain in the same JSONL file.
    let (ev_b1, hb1) = make_signed_event(&kp, "node-b", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    reopened.record(&ev_b1).await.unwrap();

    let reopened_again = JsonFileAuditSink::open(&path, false).expect("reopen jsonl sink again");
    assert_eq!(
        reopened_again.last_chain_link("node-b").await.unwrap(),
        Some((1, hb1))
    );

    let report = verify_jsonl_file(&path, &kp.public_key_bytes()).expect("verify jsonl");
    assert_eq!(
        report,
        VerificationReport {
            total_events: 5,
            signed_events: 5,
            unsealed_pending_events: 0,
            nodes_verified: 2,
        }
    );
}

#[tokio::test]
async fn verify_detects_tampered_field_deleted_event_and_wrong_pubkey() {
    let kp = make_keypair(0x22);
    let wrong_kp = make_keypair(0x33);

    let (ev1, h1) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    let (ev2, h2) = make_signed_event(&kp, "node-1", "boot-1", 2, h1, "data.encrypt");
    let (ev3, _h3) = make_signed_event(&kp, "node-1", "boot-1", 3, h2, "data.decrypt");

    let valid = vec![ev1.clone(), ev2.clone(), ev3.clone()];
    assert!(verify_events(&valid, &kp.public_key_bytes()).is_ok());

    // Tampered field on event 2.
    let mut tampered = valid.clone();
    tampered[1].action = "key.delete".to_string();
    assert!(verify_events(&tampered, &kp.public_key_bytes()).is_err());

    // Deleted middle event.
    let deleted_middle = vec![ev1.clone(), ev3.clone()];
    assert!(verify_events(&deleted_middle, &kp.public_key_bytes()).is_err());

    // Deleted first event.
    let deleted_first = vec![ev2, ev3];
    assert!(verify_events(&deleted_first, &kp.public_key_bytes()).is_err());

    // Wrong public key.
    assert!(verify_events(&valid, &wrong_kp.public_key_bytes()).is_err());
}

#[tokio::test]
async fn verify_allows_unsealed_pending_before_signed_chain() {
    let kp = make_keypair(0x44);

    let pending1 = make_unsealed_pending_event("node-1", "boot-1", 1, "data.encrypt");
    let pending2 = make_unsealed_pending_event("node-1", "boot-1", 2, "sys.unseal.share");
    let (signed1, h1) = make_signed_event(&kp, "node-1", "boot-1", 3, GENESIS_HASH, "sys.unseal");
    let (signed2, _h2) = make_signed_event(&kp, "node-1", "boot-1", 4, h1, "data.encrypt");

    let events = vec![pending1, pending2, signed1, signed2];
    let report =
        verify_events(&events, &kp.public_key_bytes()).expect("verify with unsealed pending");
    assert_eq!(report.total_events, 4);
    assert_eq!(report.signed_events, 2);
    assert_eq!(report.unsealed_pending_events, 2);
    assert_eq!(report.nodes_verified, 1);
}

#[tokio::test]
async fn composite_all_must_succeed_fails_when_one_sink_fails() {
    let kp = make_keypair(0x55);
    let (ev1, _) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "sys.unseal");

    let ok_sink = Arc::new(MemoryAuditSink::new(false, false));
    let bad_sink = Arc::new(MemoryAuditSink::new(true, false));

    let composite = CompositeAuditSink::new(
        vec![ok_sink.clone(), bad_sink],
        CompositeMode::AllMustSucceed,
    );

    let res = composite.record(&ev1).await;
    assert!(matches!(res, Err(CoreError::AuditUnavailable(_))));
    // Healthy sink still receives the event.
    assert_eq!(ok_sink.recorded(), vec![ev1.clone()]);

    let both_ok = CompositeAuditSink::new(vec![ok_sink.clone()], CompositeMode::AllMustSucceed);
    both_ok.record(&ev1).await.unwrap();

    let empty = CompositeAuditSink::new(vec![], CompositeMode::AllMustSucceed);
    assert!(matches!(
        empty.record(&ev1).await,
        Err(CoreError::AuditUnavailable(_))
    ));
}

#[tokio::test]
async fn composite_at_least_one_succeeds_when_secondary_sink_fails() {
    let kp = make_keypair(0x66);
    let (ev1, _) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "sys.unseal");

    let primary = Arc::new(MemoryAuditSink::new(false, false));
    let secondary = Arc::new(MemoryAuditSink::new(true, false));

    let composite = CompositeAuditSink::new(
        vec![primary.clone(), secondary.clone()],
        CompositeMode::AtLeastOneRequired,
    );

    composite.record(&ev1).await.expect("at least one succeeds");
    assert_eq!(primary.recorded(), vec![ev1.clone()]);

    let all_bad = CompositeAuditSink::new(vec![secondary], CompositeMode::AtLeastOneRequired);
    assert!(matches!(
        all_bad.record(&ev1).await,
        Err(CoreError::AuditUnavailable(_))
    ));
}

#[tokio::test]
async fn composite_writes_identical_event_hash_and_signature_to_all_sinks() {
    let kp = make_keypair(0x77);
    let (ev1, _) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "data.encrypt");

    let sink_a = Arc::new(MemoryAuditSink::new(false, false));
    let sink_b = Arc::new(MemoryAuditSink::new(false, true));

    let composite = CompositeAuditSink::new(
        vec![sink_a.clone(), sink_b.clone()],
        CompositeMode::AllMustSucceed,
    );

    composite.record(&ev1).await.unwrap();

    let rec_a = sink_a.recorded();
    let rec_b = sink_b.recorded();
    assert_eq!(rec_a.len(), 1);
    assert_eq!(rec_b.len(), 1);
    assert_eq!(rec_a[0], ev1);
    assert_eq!(rec_b[0], ev1);
    assert_eq!(rec_a[0].event_hash, rec_b[0].event_hash);
    assert_eq!(rec_a[0].signature, rec_b[0].signature);
}

#[tokio::test]
async fn verify_cross_boot_and_multi_node_chains() {
    let kp = make_keypair(0x88);
    // Node A boot 1 -> boot 2 (resumed) -> boot 3 (fresh genesis, e.g. stdout sink)
    let (a1, ha1) = make_signed_event(&kp, "node-a", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    let (a2, ha2) = make_signed_event(&kp, "node-a", "boot-1", 2, ha1, "data.encrypt");
    let (a3, _ha3) = make_signed_event(&kp, "node-a", "boot-2", 3, ha2, "data.decrypt");
    let (a4, _ha4) = make_signed_event(&kp, "node-a", "boot-3", 1, GENESIS_HASH, "sys.unseal");

    // Node B independent chain
    let (b1, _hb1) = make_signed_event(&kp, "node-b", "boot-1", 1, GENESIS_HASH, "sys.unseal");

    let events = vec![a1.clone(), b1, a2.clone(), a3, a4];
    let report =
        verify_events(&events, &kp.public_key_bytes()).expect("verify multi-node multi-boot");
    assert_eq!(report.total_events, 5);
    assert_eq!(report.signed_events, 5);
    assert_eq!(report.unsealed_pending_events, 0);
    assert_eq!(report.nodes_verified, 2);

    // Cross-boot seq gap fails
    let (a3_gap, _) = make_signed_event(&kp, "node-a", "boot-2", 4, ha2, "data.decrypt");
    assert!(verify_events(&[a1, a2, a3_gap], &kp.public_key_bytes()).is_err());

    // Empty slice produces zeroed report
    let empty_report = verify_events(&[], &kp.public_key_bytes()).unwrap();
    assert_eq!(
        empty_report,
        VerificationReport {
            total_events: 0,
            signed_events: 0,
            unsealed_pending_events: 0,
            nodes_verified: 0,
        }
    );
}

#[tokio::test]
async fn verify_rejects_signed_unsealed_pending_and_bad_jsonl() {
    let kp = make_keypair(0x99);
    let mut bad_pending = make_unsealed_pending_event("node-1", "boot-1", 1, "data.encrypt");
    bad_pending.signature = Some("ZmFrZQ==".to_string());
    assert!(verify_events(&[bad_pending], &kp.public_key_bytes()).is_err());

    let dir = TempDirGuard::new();
    let path = dir.file("corrupt.jsonl");
    std::fs::write(&path, "{not valid json\n").unwrap();
    assert!(verify_jsonl_file(&path, &kp.public_key_bytes()).is_err());

    let (ev1, h1) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    let (mut ev2, _h2) = make_signed_event(&kp, "node-1", "boot-1", 2, h1, "data.encrypt");
    ev2.action = "tampered.action".to_string();
    let tampered_path = dir.file("tampered.jsonl");
    std::fs::write(
        &tampered_path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&ev1).unwrap(),
            serde_json::to_string(&ev2).unwrap()
        ),
    )
    .unwrap();
    let err = verify_jsonl_file(&tampered_path, &kp.public_key_bytes())
        .expect_err("tampered event must fail verification");
    let msg = err.to_string();
    assert!(msg.contains("line 2"), "expected line number in error: {msg}");
    assert!(
        msg.contains(&ev2.event_id.to_string()),
        "expected event_id in error: {msg}"
    );
}

#[tokio::test]
async fn json_file_stdout_and_composite_delegation_behaviors() {
    let dir = TempDirGuard::new();
    let path = dir.file("audit.jsonl");
    let kp = make_keypair(0xaa);

    let (ev1, h1) = make_signed_event(&kp, "node-1", "boot-1", 1, GENESIS_HASH, "sys.unseal");
    let pending = make_unsealed_pending_event("node-1", "boot-2", 1, "data.encrypt");

    let json_sink = Arc::new(JsonFileAuditSink::open(&path, false).unwrap());
    json_sink.record(&ev1).await.unwrap();
    json_sink.record(&pending).await.unwrap();

    // Non-queryable error
    assert!(matches!(
        json_sink.query(&AuditQuery::default()).await,
        Err(CoreError::InvalidInput(_))
    ));

    // Reopening skips UnsealedPending when finding last Signed link
    let json_reopened = Arc::new(JsonFileAuditSink::open(&path, false).unwrap());
    assert_eq!(
        json_reopened.last_chain_link("node-1").await.unwrap(),
        Some((1, h1))
    );

    let stdout_sink = Arc::new(StdoutAuditSink::new());
    stdout_sink.record(&ev1).await.unwrap();
    assert_eq!(stdout_sink.last_chain_link("node-1").await.unwrap(), None);
    assert!(matches!(
        stdout_sink.query(&AuditQuery::default()).await,
        Err(CoreError::InvalidInput(_))
    ));

    let queryable = Arc::new(MemoryAuditSink::new(false, true));
    queryable.record(&ev1).await.unwrap();

    let composite = CompositeAuditSink::new(
        vec![stdout_sink, json_reopened, queryable],
        CompositeMode::AllMustSucceed,
    );
    assert_eq!(
        composite.last_chain_link("node-1").await.unwrap(),
        Some((1, h1))
    );
    let page = composite
        .query(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.events, vec![ev1]);
}

#[tokio::test]
async fn postgres_audit_sink_record_resume_and_query_if_configured() {
    let env_key = vault_core::brand::env_var("TEST_POSTGRES_URL");
    let Ok(url) = std::env::var(&env_key) else {
        eprintln!("{env_key} unset; skipping Postgres audit sink test");
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect postgres");
    // This suite can run before the storage contract tests on a fresh database.
    sqlx::migrate!("../vault-storage/migrations/postgres")
        .run(&pool)
        .await
        .expect("apply PostgreSQL migrations");
    let sink = PostgresAuditSink::new(pool);

    let kp = make_keypair(0xbb);
    let node_id = format!("pg-node-{}", Uuid::new_v4());
    let ns_id = Uuid::now_v7();

    let (ev1, h1) = make_signed_event_scoped(
        &kp,
        &node_id,
        "boot-1",
        1,
        GENESIS_HASH,
        "sys.unseal",
        Some((ns_id, None)),
    );
    let (ev2, h2) = make_signed_event_scoped(
        &kp,
        &node_id,
        "boot-1",
        2,
        h1,
        "data.encrypt",
        Some((ns_id, Some("card-vault"))),
    );

    assert_eq!(sink.last_chain_link(&node_id).await.unwrap(), None);
    sink.record(&ev1).await.unwrap();
    sink.record(&ev2).await.unwrap();
    assert_eq!(sink.last_chain_link(&node_id).await.unwrap(), Some((2, h2)));

    let page = sink
        .query(&AuditQuery {
            namespace_id: Some(ns_id),
            action: Some("data.encrypt".into()),
            key_spec: Some("card-vault".into()),
            from: Some(ev1.timestamp),
            to: Some(ev2.timestamp),
            offset: 0,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.events, vec![ev2]);

    // Verify details_json round-trip and Some(Value::Null) -> None normalization.
    let (mut ev3, _) = make_signed_event_scoped(
        &kp,
        &node_id,
        "boot-1",
        3,
        h2,
        "sys.rekey",
        Some((ns_id, None)),
    );
    ev3.details = Some(serde_json::json!({"old_threshold": 3, "new_threshold": 2}));
    let h3 = AuditKeypair::compute_event_hash(&h2, &ev3).expect("hash ev3");
    ev3.event_hash = encode_hex_32(&h3);
    ev3.signature = Some(kp.sign_hash(&h3));
    sink.record(&ev3).await.unwrap();

    let (mut ev4, _) = make_signed_event_scoped(
        &kp,
        &node_id,
        "boot-1",
        4,
        h3,
        "sys.rekey.status",
        Some((ns_id, None)),
    );
    ev4.details = Some(serde_json::Value::Null);
    sink.record(&ev4).await.unwrap();

    let page_rekey = sink
        .query(&AuditQuery {
            namespace_id: Some(ns_id),
            action: Some("sys.rekey".into()),
            offset: 0,
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page_rekey.events, vec![ev3]);

    let page_null = sink
        .query(&AuditQuery {
            namespace_id: Some(ns_id),
            action: Some("sys.rekey.status".into()),
            offset: 0,
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page_null.events.len(), 1);
    assert_eq!(page_null.events[0].details, None);
}

fn make_signed_event_with_details(
    kp: &AuditKeypair,
    node_id: &str,
    boot_id: &str,
    seq: u64,
    prev_hash: [u8; 32],
    action: &str,
    details: Option<serde_json::Value>,
) -> (AuditEvent, [u8; 32]) {
    let (mut ev, _) = make_signed_event_scoped(kp, node_id, boot_id, seq, prev_hash, action, None);
    ev.details = details;
    let hash = AuditKeypair::compute_event_hash(&prev_hash, &ev).expect("compute event hash");
    ev.event_hash = encode_hex_32(&hash);
    ev.signature = Some(kp.sign_hash(&hash));
    (ev, hash)
}

#[tokio::test]
async fn json_file_sink_reopen_across_rename_preserves_chain_and_details() {
    let dir = TempDirGuard::new();
    let active_path = dir.file("audit.jsonl");
    let rotated_path = dir.file("audit.jsonl.1");
    let combined_path = dir.file("combined.jsonl");
    let kp = make_keypair(0xcc);

    let details_1 = serde_json::json!({"old_threshold": 3, "new_threshold": 2});
    let details_3 = serde_json::json!({"reason": "post-rotate", "generation": 2});

    let (ev1, h1) = make_signed_event_with_details(
        &kp,
        "node-a",
        "boot-1",
        1,
        GENESIS_HASH,
        "sys.rekey",
        Some(details_1.clone()),
    );
    let (ev2, h2) =
        make_signed_event_with_details(&kp, "node-a", "boot-1", 2, h1, "data.encrypt", None);
    let (ev3, h3) = make_signed_event_with_details(
        &kp,
        "node-a",
        "boot-1",
        3,
        h2,
        "sys.rekey",
        Some(details_3.clone()),
    );
    let (ev4, h4) =
        make_signed_event_with_details(&kp, "node-a", "boot-1", 4, h3, "data.decrypt", None);

    let sink = JsonFileAuditSink::open(&active_path, true).expect("open jsonl sink");
    sink.record(&ev1).await.unwrap();
    sink.record(&ev2).await.unwrap();

    // Simulate logrotate rename + SIGHUP reopen.
    std::fs::rename(&active_path, &rotated_path).expect("rename audit log");
    sink.reopen().await.expect("reopen after rename");

    // In-memory chain link must survive reopen against a fresh file.
    assert_eq!(sink.last_chain_link("node-a").await.unwrap(), Some((2, h2)));

    sink.record(&ev3).await.unwrap();
    sink.record(&ev4).await.unwrap();
    assert_eq!(sink.last_chain_link("node-a").await.unwrap(), Some((4, h4)));

    let rotated_content = std::fs::read_to_string(&rotated_path).expect("read rotated");
    let active_content = std::fs::read_to_string(&active_path).expect("read active");
    let rotated_lines: Vec<&str> = rotated_content.lines().collect();
    let active_lines: Vec<&str> = active_content.lines().collect();
    assert_eq!(rotated_lines.len(), 2);
    assert_eq!(active_lines.len(), 2);
    assert!(!rotated_lines[1].contains("\"details\""));
    assert!(!active_lines[1].contains("\"details\""));

    let decoded_1: AuditEvent = serde_json::from_str(rotated_lines[0]).unwrap();
    let decoded_2: AuditEvent = serde_json::from_str(rotated_lines[1]).unwrap();
    let decoded_3: AuditEvent = serde_json::from_str(active_lines[0]).unwrap();
    let decoded_4: AuditEvent = serde_json::from_str(active_lines[1]).unwrap();
    assert_eq!(decoded_1.details, Some(details_1));
    assert_eq!(decoded_2.details, None);
    assert_eq!(decoded_3.details, Some(details_3));
    assert_eq!(decoded_4.details, None);

    std::fs::write(&combined_path, format!("{rotated_content}{active_content}"))
        .expect("write combined");
    let report = verify_jsonl_file(&combined_path, &kp.public_key_bytes()).expect("verify chain");
    assert_eq!(
        report,
        VerificationReport {
            total_events: 4,
            signed_events: 4,
            unsealed_pending_events: 0,
            nodes_verified: 1,
        }
    );
}

#[tokio::test]
async fn composite_reopen_invokes_all_children_and_honors_mode() {
    let ok_a = Arc::new(MemoryAuditSink::with_fail_reopen(false));
    let ok_b = Arc::new(MemoryAuditSink::with_fail_reopen(false));
    let fail = Arc::new(MemoryAuditSink::with_fail_reopen(true));

    let all_ok = CompositeAuditSink::new(
        vec![ok_a.clone(), ok_b.clone()],
        CompositeMode::AllMustSucceed,
    );
    all_ok.reopen().await.expect("all healthy reopen");
    assert_eq!(ok_a.reopen_count(), 1);
    assert_eq!(ok_b.reopen_count(), 1);

    let all_strict = CompositeAuditSink::new(
        vec![fail.clone(), ok_a.clone()],
        CompositeMode::AllMustSucceed,
    );
    assert!(matches!(
        all_strict.reopen().await,
        Err(CoreError::AuditUnavailable(_))
    ));
    assert_eq!(fail.reopen_count(), 1);
    assert_eq!(ok_a.reopen_count(), 2);

    let lenient = CompositeAuditSink::new(
        vec![fail.clone(), ok_b.clone()],
        CompositeMode::AtLeastOneRequired,
    );
    lenient.reopen().await.expect("one child reopened");
    assert_eq!(fail.reopen_count(), 2);
    assert_eq!(ok_b.reopen_count(), 2);

    let all_fail = CompositeAuditSink::new(
        vec![fail.clone()],
        CompositeMode::AtLeastOneRequired,
    );
    assert!(matches!(
        all_fail.reopen().await,
        Err(CoreError::AuditUnavailable(_))
    ));
    assert_eq!(fail.reopen_count(), 3);
}
