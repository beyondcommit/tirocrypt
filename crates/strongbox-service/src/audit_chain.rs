//! Per-node Ed25519 hash-chain audit coordinator.

use std::sync::Arc;

use chrono::{DateTime, Timelike, Utc};
use sha2::{Digest, Sha256};
use strongbox_core::{
    AuditEvent, AuditOutcome, AuditSink, AuthMethod, ChainStatus, Clock, CoreError,
};
use strongbox_crypto::audit_signer::GENESIS_HASH;
use strongbox_crypto::{encode_hex_32, AuditKeypair};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Unsigned input fields for recording an [`AuditEvent`].
#[derive(Debug, Clone)]
pub struct AuditEventDraft {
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
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    encode_hex_32(&digest)
}

/// Truncates a UTC timestamp to microsecond precision so PostgreSQL `TIMESTAMPTZ`
/// values round-trip identically across platforms without altering audit hashes.
pub fn truncate_to_micros(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_nanosecond((ts.nanosecond() / 1_000) * 1_000)
        .unwrap_or(ts)
}

struct ChainState {
    keypair: Option<AuditKeypair>,
    public_key: Option<[u8; 32]>,
    signed_seq: u64,
    signed_prev_hash: [u8; 32],
    pending_seq: u64,
    pending_prev_hash: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn build_event_base(
    node_id: &str,
    boot_id: &str,
    seq: u64,
    timestamp: DateTime<Utc>,
    draft: AuditEventDraft,
    details: Option<serde_json::Value>,
    chain_status: ChainStatus,
    prev_hash: [u8; 32],
) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::now_v7(),
        node_id: node_id.to_string(),
        boot_id: boot_id.to_string(),
        seq,
        timestamp,
        request_id: draft.request_id,
        namespace_id: draft.namespace_id,
        principal_id: draft.principal_id,
        auth_method: draft.auth_method,
        action: draft.action,
        resource_key_spec: draft.resource_key_spec,
        resource_key_version: draft.resource_key_version,
        outcome: draft.outcome,
        error_code: draft.error_code,
        aad_sha256: draft.aad_sha256,
        client_addr: draft.client_addr,
        details,
        chain_status,
        prev_hash: encode_hex_32(&prev_hash),
        event_hash: String::new(),
        signature: None,
    }
}

/// Serializes audit sequencing, hashing, optional Ed25519 signing, and persistence.
pub struct AuditChainCoordinator {
    node_id: String,
    boot_id: String,
    sink: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    state: Mutex<ChainState>,
}

impl AuditChainCoordinator {
    /// Creates a coordinator starting without a signing keypair (`UnsealedPending` mode).
    pub fn new(
        node_id: String,
        boot_id: String,
        sink: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            node_id,
            boot_id,
            sink,
            clock,
            state: Mutex::new(ChainState {
                keypair: None,
                public_key: None,
                signed_seq: 0,
                signed_prev_hash: GENESIS_HASH,
                pending_seq: 0,
                pending_prev_hash: GENESIS_HASH,
            }),
        }
    }

    /// Returns the configured node identifier.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the current boot identifier.
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Returns the last persisted signed `(seq, event_hash)` tail for this node.
    pub async fn last_chain_link(&self) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        self.sink.last_chain_link(&self.node_id).await
    }

    /// Attaches the derived Ed25519 keypair and anchors the signed chain at `last_link`.
    pub async fn attach_keypair(&self, keypair: AuditKeypair, last_link: Option<(u64, [u8; 32])>) {
        let mut state = self.state.lock().await;
        state.public_key = Some(keypair.public_key_bytes());
        state.keypair = Some(keypair);
        let (seq, hash) = last_link.unwrap_or((0, GENESIS_HASH));
        state.signed_seq = seq;
        state.signed_prev_hash = hash;
    }

    /// Detaches and returns the active Ed25519 signing keypair so the caller can drop/zeroize it.
    pub async fn detach_keypair(&self) -> Option<AuditKeypair> {
        let mut state = self.state.lock().await;
        state.keypair.take()
    }

    /// Returns `true` if a signing keypair is currently attached.
    pub async fn has_keypair(&self) -> bool {
        self.state.lock().await.keypair.is_some()
    }

    /// Returns the Ed25519 verifying public key once derived at unseal.
    pub async fn public_key(&self) -> Option<[u8; 32]> {
        self.state.lock().await.public_key
    }

    /// Hashes, signs (when unsealed), and persists an audit event.
    ///
    /// Sequence and `prev_hash` state advance only after [`AuditSink::record`] succeeds,
    /// keeping the hash chain contiguous across transient sink failures.
    pub async fn record(&self, draft: AuditEventDraft) -> Result<AuditEvent, CoreError> {
        self.record_inner(None, draft, None).await
    }

    /// Hashes, signs (when unsealed), and persists an audit event with optional non-null JSON details.
    ///
    /// `Some(serde_json::Value::Null)` is normalized to `None` so canonical v0.1 omission
    /// rules remain uniform across sinks.
    pub async fn record_with_details(
        &self,
        draft: AuditEventDraft,
        details: Option<serde_json::Value>,
    ) -> Result<AuditEvent, CoreError> {
        let normalized_details = match details {
            Some(serde_json::Value::Null) | None => None,
            Some(val) => Some(val),
        };
        self.record_inner(None, draft, normalized_details).await
    }

    /// Reopens underlying audit sink handles/transports while serialized with chain writes.
    pub async fn reopen_sinks(&self) -> Result<(), CoreError> {
        let _state = self.state.lock().await;
        self.sink.reopen().await
    }

    /// Records an audit event using a keypair already detached during fail-safe seal.
    pub async fn record_with_detached_keypair(
        &self,
        detached_keypair: Option<&AuditKeypair>,
        draft: AuditEventDraft,
    ) -> Result<AuditEvent, CoreError> {
        self.record_inner(detached_keypair, draft, None).await
    }

    async fn record_inner(
        &self,
        detached_keypair: Option<&AuditKeypair>,
        draft: AuditEventDraft,
        details: Option<serde_json::Value>,
    ) -> Result<AuditEvent, CoreError> {
        let mut state = self.state.lock().await;
        let timestamp = truncate_to_micros(self.clock.now());

        let (event, next_seq, next_hash, is_signed) = match detached_keypair
            .or(state.keypair.as_ref())
        {
            Some(kp) => {
                let seq = state
                    .signed_seq
                    .checked_add(1)
                    .ok_or_else(|| CoreError::Internal("audit sequence overflow".into()))?;
                let prev_hash = state.signed_prev_hash;
                let mut event = build_event_base(
                    &self.node_id,
                    &self.boot_id,
                    seq,
                    timestamp,
                    draft,
                    details,
                    ChainStatus::Signed,
                    prev_hash,
                );
                let hash = AuditKeypair::compute_event_hash(&prev_hash, &event)?;
                event.event_hash = encode_hex_32(&hash);
                event.signature = Some(kp.sign_hash(&hash));
                (event, seq, hash, true)
            }
            None => {
                let seq = state.pending_seq.checked_add(1).ok_or_else(|| {
                    CoreError::Internal("pending audit sequence overflow".into())
                })?;
                let prev_hash = state.pending_prev_hash;
                // Separate boot_id suffix keeps UnsealedPending rows out of the signed
                // UNIQUE (node_id, boot_id, seq) sequence space across seal/unseal cycles.
                let pending_boot_id = format!("{}:pending", self.boot_id);
                let mut event = build_event_base(
                    &self.node_id,
                    &pending_boot_id,
                    seq,
                    timestamp,
                    draft,
                    details,
                    ChainStatus::UnsealedPending,
                    prev_hash,
                );
                let hash = AuditKeypair::compute_event_hash(&prev_hash, &event)?;
                event.event_hash = encode_hex_32(&hash);
                event.signature = None;
                (event, seq, hash, false)
            }
        };

        if let Err(err) = self.sink.record(&event).await {
            return Err(match err {
                CoreError::AuditUnavailable(msg) => CoreError::AuditUnavailable(msg),
                other => CoreError::AuditUnavailable(other.to_string()),
            });
        }

        if is_signed {
            state.signed_seq = next_seq;
            state.signed_prev_hash = next_hash;
        } else {
            state.pending_seq = next_seq;
            state.pending_prev_hash = next_hash;
        }

        Ok(event)
    }
}
