use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use vault_core::{AuditEvent, ChainStatus, CoreError};
use vault_crypto::audit_signer::{decode_hex_32, AuditKeypair, GENESIS_HASH};
use subtle::ConstantTimeEq;

/// Summary of offline Ed25519 audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub total_events: usize,
    pub signed_events: usize,
    pub unsealed_pending_events: usize,
    pub nodes_verified: usize,
}

struct ChainVerifier<'a> {
    pubkey: &'a [u8; 32],
    boot_chains: HashMap<(String, String), (u64, [u8; 32])>,
    node_last_signed: HashMap<String, (u64, [u8; 32])>,
    nodes_seen: HashSet<String>,
    total_events: usize,
    signed_events: usize,
    unsealed_pending_events: usize,
}

impl<'a> ChainVerifier<'a> {
    fn new(pubkey: &'a [u8; 32]) -> Self {
        Self {
            pubkey,
            boot_chains: HashMap::new(),
            node_last_signed: HashMap::new(),
            nodes_seen: HashSet::new(),
            total_events: 0,
            signed_events: 0,
            unsealed_pending_events: 0,
        }
    }

    fn feed(&mut self, event: &AuditEvent) -> Result<(), CoreError> {
        self.total_events += 1;
        self.nodes_seen.insert(event.node_id.clone());

        match event.chain_status {
            ChainStatus::UnsealedPending => {
                if event.signature.is_some() {
                    return Err(CoreError::CryptoError(
                        "unsealed pending audit event must not carry a signature".into(),
                    ));
                }
                self.unsealed_pending_events += 1;
                Ok(())
            }
            ChainStatus::Signed => {
                let boot_key = (event.node_id.clone(), event.boot_id.clone());
                let expected_prev_hash = if let Some(&(prev_seq, prev_hash)) =
                    self.boot_chains.get(&boot_key)
                {
                    if Some(event.seq) != prev_seq.checked_add(1) {
                        return Err(CoreError::CryptoError(format!(
                            "non-contiguous audit sequence: expected {}, got {}",
                            prev_seq.saturating_add(1),
                            event.seq
                        )));
                    }
                    prev_hash
                } else {
                    let event_prev_hash = decode_hex_32(&event.prev_hash)?;
                    if bool::from(event_prev_hash.ct_eq(&GENESIS_HASH)) {
                        GENESIS_HASH
                    } else if let Some(&(last_seq, last_hash)) =
                        self.node_last_signed.get(&event.node_id)
                    {
                        if !bool::from(event_prev_hash.ct_eq(&last_hash)) {
                            return Err(CoreError::CryptoError(
                                "audit event prev_hash does not match genesis or prior boot tail"
                                    .into(),
                            ));
                        }
                        if Some(event.seq) != last_seq.checked_add(1) {
                            return Err(CoreError::CryptoError(format!(
                                "non-contiguous cross-boot audit sequence: expected {}, got {}",
                                last_seq.saturating_add(1),
                                event.seq
                            )));
                        }
                        last_hash
                    } else {
                        return Err(CoreError::CryptoError(
                            "first signed audit event must anchor at genesis hash".into(),
                        ));
                    }
                };

                AuditKeypair::verify_event(self.pubkey, &expected_prev_hash, event)?;
                let event_hash = decode_hex_32(&event.event_hash)?;

                self.boot_chains.insert(boot_key, (event.seq, event_hash));
                self.node_last_signed
                    .insert(event.node_id.clone(), (event.seq, event_hash));
                self.signed_events += 1;
                Ok(())
            }
        }
    }

    fn finish(self) -> VerificationReport {
        VerificationReport {
            total_events: self.total_events,
            signed_events: self.signed_events,
            unsealed_pending_events: self.unsealed_pending_events,
            nodes_verified: self.nodes_seen.len(),
        }
    }
}

/// Streams and verifies an append-only JSONL audit log file against `pubkey`.
pub fn verify_jsonl_file(
    path: impl AsRef<Path>,
    pubkey: &[u8; 32],
) -> Result<VerificationReport, CoreError> {
    let file = File::open(path.as_ref())
        .map_err(|e| CoreError::AuditUnavailable(format!("failed to open audit log: {e}")))?;
    let reader = BufReader::new(file);
    let mut verifier = ChainVerifier::new(pubkey);

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| {
            CoreError::AuditUnavailable(format!("failed to read audit log line {}: {e}", idx + 1))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: AuditEvent = serde_json::from_str(trimmed).map_err(|e| {
            CoreError::CryptoError(format!(
                "invalid audit JSONL entry at line {}: {e}",
                idx + 1
            ))
        })?;
        verifier.feed(&event).map_err(|e| {
            CoreError::CryptoError(format!(
                "line {} (event {}): {e}",
                idx + 1,
                event.event_id
            ))
        })?;
    }

    Ok(verifier.finish())
}

/// Verifies an ordered slice of [`AuditEvent`] records against `pubkey`.
pub fn verify_events(
    events: &[AuditEvent],
    pubkey: &[u8; 32],
) -> Result<VerificationReport, CoreError> {
    let mut verifier = ChainVerifier::new(pubkey);
    for event in events {
        verifier.feed(event)?;
    }
    Ok(verifier.finish())
}
