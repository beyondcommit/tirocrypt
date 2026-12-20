//! Ed25519 audit hash-chain signing and offline verification.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use time::OffsetDateTime;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vault_core::{AuditEvent, AuditOutcome, AuthMethod, ChainStatus, CoreError, SecretBytes};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::kdf;

/// 32 zero bytes representing the genesis previous hash.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// 64 lowercase hex zeroes representing the genesis previous hash string.
pub const GENESIS_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn nibble_to_lower_hex(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + (n - 10)
    }
}

fn lower_hex_to_nibble(b: u8) -> Result<u8, CoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(CoreError::CryptoError(
            "expected lowercase hexadecimal digest".into(),
        )),
    }
}

/// Encodes a 32-byte digest as 64 lowercase hexadecimal characters.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = Vec::with_capacity(64);
    for &b in bytes {
        out.push(nibble_to_lower_hex(b >> 4));
        out.push(nibble_to_lower_hex(b & 0x0f));
    }
    String::from_utf8(out).expect("hex digits are valid ASCII")
}

/// Strictly decodes 64 lowercase hexadecimal characters into 32 bytes.
pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(CoreError::CryptoError(
            "expected 64-character lowercase hexadecimal digest".into(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = lower_hex_to_nibble(raw[i * 2])?;
        let lo = lower_hex_to_nibble(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Explicit ordered canonical projection of [`AuditEvent`] excluding `event_hash` and `signature`.
#[derive(Serialize)]
struct CanonicalAuditEvent<'a> {
    event_id: Uuid,
    node_id: &'a str,
    boot_id: &'a str,
    seq: u64,
    #[serde(with = "vault_core::timestamp")]
    timestamp: OffsetDateTime,
    request_id: &'a str,
    namespace_id: Option<Uuid>,
    principal_id: Option<&'a str>,
    auth_method: Option<AuthMethod>,
    action: &'a str,
    resource_key_spec: Option<&'a str>,
    resource_key_version: Option<u32>,
    outcome: AuditOutcome,
    error_code: Option<&'a str>,
    aad_sha256: Option<&'a str>,
    client_addr: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a serde_json::Value>,
    chain_status: ChainStatus,
    prev_hash: &'a str,
}

/// Ed25519 audit chain signing keypair derived from the node root key.
///
/// The underlying `SigningKey` is zeroized on drop via `ed25519-dalek`'s `zeroize` feature.
pub struct AuditKeypair {
    signing_key: SigningKey,
}

impl fmt::Debug for AuditKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditKeypair")
            .field("public_key", &self.public_key_base64())
            .finish()
    }
}

impl AuditKeypair {
    /// Derives the Ed25519 signing keypair from `root_key`.
    pub fn from_root_key(root_key: &SecretBytes) -> Result<Self, CoreError> {
        let seed = Zeroizing::new(kdf::derive_audit_sign_seed(root_key)?);
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(Self { signing_key })
    }

    /// Returns the raw 32-byte Ed25519 verifying public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the standard base64 encoding of the 32-byte Ed25519 verifying public key.
    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(self.public_key_bytes())
    }

    /// Serializes `event` into canonical ordered JSON bytes, excluding `event_hash` and `signature`.
    pub fn canonical_event_bytes(event: &AuditEvent) -> Result<Vec<u8>, CoreError> {
        let canonical = CanonicalAuditEvent {
            event_id: event.event_id,
            node_id: &event.node_id,
            boot_id: &event.boot_id,
            seq: event.seq,
            timestamp: event.timestamp,
            request_id: &event.request_id,
            namespace_id: event.namespace_id,
            principal_id: event.principal_id.as_deref(),
            auth_method: event.auth_method,
            action: &event.action,
            resource_key_spec: event.resource_key_spec.as_deref(),
            resource_key_version: event.resource_key_version,
            outcome: event.outcome,
            error_code: event.error_code.as_deref(),
            aad_sha256: event.aad_sha256.as_deref(),
            client_addr: event.client_addr.as_deref(),
            details: event.details.as_ref(),
            chain_status: event.chain_status,
            prev_hash: &event.prev_hash,
        };
        serde_json::to_vec(&canonical)
            .map_err(|_| CoreError::CryptoError("failed to serialize canonical audit event".into()))
    }

    /// Computes `SHA-256(prev_hash || canonical_event_bytes(event))`.
    pub fn compute_event_hash(
        prev_hash: &[u8; 32],
        event: &AuditEvent,
    ) -> Result<[u8; 32], CoreError> {
        let canonical = Self::canonical_event_bytes(event)?;
        let mut hasher = Sha256::new();
        hasher.update(prev_hash);
        hasher.update(&canonical);
        Ok(hasher.finalize().into())
    }

    /// Signs a 32-byte event hash and returns the standard base64 Ed25519 signature.
    pub fn sign_hash(&self, event_hash: &[u8; 32]) -> String {
        let signature: Signature = self.signing_key.sign(event_hash);
        STANDARD.encode(signature.to_bytes())
    }

    /// Verifies `event`'s `prev_hash`, `event_hash`, `chain_status`, and Ed25519 signature.
    pub fn verify_event(
        pubkey: &[u8; 32],
        prev_hash: &[u8; 32],
        event: &AuditEvent,
    ) -> Result<(), CoreError> {
        if event.chain_status != ChainStatus::Signed {
            return Err(CoreError::CryptoError(
                "audit event is not marked as Signed".into(),
            ));
        }

        let event_prev_hash = decode_hex_32(&event.prev_hash)?;
        if !bool::from(event_prev_hash.ct_eq(prev_hash)) {
            return Err(CoreError::CryptoError(
                "audit event prev_hash mismatch".into(),
            ));
        }

        let expected_hash = Self::compute_event_hash(prev_hash, event)?;
        let actual_hash = decode_hex_32(&event.event_hash)?;
        if !bool::from(expected_hash.ct_eq(&actual_hash)) {
            return Err(CoreError::CryptoError(
                "audit event hash mismatch".into(),
            ));
        }

        let sig_b64 = event
            .signature
            .as_deref()
            .ok_or_else(|| CoreError::CryptoError("missing audit event signature".into()))?;
        let sig_bytes = STANDARD
            .decode(sig_b64)
            .map_err(|_| CoreError::CryptoError("invalid audit signature encoding".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CoreError::CryptoError("invalid audit signature length".into()))?;

        let signature = Signature::from_bytes(&sig_arr);
        let verifying_key = VerifyingKey::from_bytes(pubkey)
            .map_err(|_| CoreError::CryptoError("invalid audit verifying key".into()))?;
        verifying_key
            .verify_strict(&expected_hash, &signature)
            .map_err(|_| CoreError::CryptoError("audit event signature verification failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    fn make_signed_event(
        kp: &AuditKeypair,
        seq: u64,
        prev_hash: [u8; 32],
        action: &str,
    ) -> (AuditEvent, [u8; 32]) {
        let mut event = AuditEvent {
            event_id: Uuid::from_u128(seq as u128 + 100),
            node_id: "node-1".into(),
            boot_id: "boot-1".into(),
            seq,
            timestamp: time::macros::datetime!(2026-12-19 12:00 UTC) + time::Duration::seconds(seq as i64),
            request_id: format!("req-{seq}"),
            namespace_id: Some(Uuid::from_u128(1)),
            principal_id: Some("tok:ci".into()),
            auth_method: Some(AuthMethod::ScopedToken),
            action: action.into(),
            resource_key_spec: Some("card-vault".into()),
            resource_key_version: Some(1),
            outcome: AuditOutcome::Success,
            error_code: None,
            aad_sha256: None,
            client_addr: Some("127.0.0.1".into()),
            details: None,
            chain_status: ChainStatus::Signed,
            prev_hash: encode_hex_32(&prev_hash),
            event_hash: String::new(),
            signature: None,
        };
        let hash = AuditKeypair::compute_event_hash(&prev_hash, &event).unwrap();
        event.event_hash = encode_hex_32(&hash);
        event.signature = Some(kp.sign_hash(&hash));
        (event, hash)
    }

    #[test]
    fn hex_roundtrip_and_strict_lowercase_validation() {
        let bytes = [
            0x00, 0x0f, 0x10, 0xab, 0xcd, 0xef, 0x55, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0x9a,
            0xbc, 0xde, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ];
        let hex = encode_hex_32(&bytes);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_hex_32(&hex).unwrap(), bytes);
        assert!(decode_hex_32(&hex.to_uppercase()).is_err());
        assert!(decode_hex_32("00").is_err());
        assert!(decode_hex_32(&"g".repeat(64)).is_err());
        assert_eq!(encode_hex_32(&GENESIS_HASH), GENESIS_HASH_HEX);
    }

    #[test]
    fn sign_and_verify_chain_two_events() {
        let kp = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x77; 32])).unwrap();
        let pubkey = kp.public_key_bytes();
        assert_eq!(kp.public_key_base64().len(), 44);
        let debug = format!("{kp:?}");
        assert!(debug.contains(&kp.public_key_base64()));

        let (ev1, h1) = make_signed_event(&kp, 1, GENESIS_HASH, "sys.unseal");
        let (ev2, _h2) = make_signed_event(&kp, 2, h1, "data.encrypt");

        AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &ev1).unwrap();
        AuditKeypair::verify_event(&pubkey, &h1, &ev2).unwrap();

        // Canonical bytes must exclude event_hash and signature.
        let mut ev1_clone = ev1.clone();
        ev1_clone.event_hash = "f".repeat(64);
        ev1_clone.signature = Some("ignored".into());
        assert_eq!(
            AuditKeypair::canonical_event_bytes(&ev1).unwrap(),
            AuditKeypair::canonical_event_bytes(&ev1_clone).unwrap()
        );
    }

    #[test]
    fn verify_fails_on_mutated_action_or_seq() {
        let kp = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x77; 32])).unwrap();
        let pubkey = kp.public_key_bytes();
        let (ev1, _h1) = make_signed_event(&kp, 1, GENESIS_HASH, "data.encrypt");

        let mut bad_action = ev1.clone();
        bad_action.action = "data.decrypt".into();
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &bad_action).is_err());

        let mut bad_seq = ev1.clone();
        bad_seq.seq = 2;
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &bad_seq).is_err());

        let mut bad_status = ev1;
        bad_status.chain_status = ChainStatus::UnsealedPending;
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &bad_status).is_err());
    }

    #[test]
    fn verify_fails_on_wrong_pubkey() {
        let kp1 = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x77; 32])).unwrap();
        let kp2 = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x88; 32])).unwrap();
        let (ev1, _h1) = make_signed_event(&kp1, 1, GENESIS_HASH, "data.encrypt");

        assert!(AuditKeypair::verify_event(&kp2.public_key_bytes(), &GENESIS_HASH, &ev1).is_err());
    }

    #[test]
    fn verify_fails_on_broken_prev_hash() {
        let kp = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x77; 32])).unwrap();
        let pubkey = kp.public_key_bytes();
        let (ev1, h1) = make_signed_event(&kp, 1, GENESIS_HASH, "sys.unseal");
        let (mut ev2, _h2) = make_signed_event(&kp, 2, h1, "data.encrypt");

        // Wrong expected prev_hash.
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &ev2).is_err());

        // Mutated event.prev_hash field.
        ev2.prev_hash = ev1.prev_hash;
        assert!(AuditKeypair::verify_event(&pubkey, &h1, &ev2).is_err());
    }

    #[test]
    fn canonical_event_omits_none_details_for_v01_compatibility_and_detects_tampering() {
        let kp = AuditKeypair::from_root_key(&SecretBytes::from_slice(&[0x77; 32])).unwrap();
        let pubkey = kp.public_key_bytes();
        let (ev1, _h1) = make_signed_event(&kp, 1, GENESIS_HASH, "data.encrypt");

        // Legacy v0.1 JSON omits "details" entirely.
        let canonical = AuditKeypair::canonical_event_bytes(&ev1).unwrap();
        let canonical_str = std::str::from_utf8(&canonical).unwrap();
        assert!(
            !canonical_str.contains("\"details\""),
            "None details must be omitted from canonical JSON: {canonical_str}"
        );

        // Deserializing a legacy v0.1 AuditEvent JSON (without "details") yields details: None
        // and still passes full Ed25519 hash-chain verification.
        let mut legacy_val = serde_json::to_value(&ev1).unwrap();
        legacy_val.as_object_mut().unwrap().remove("details");
        let legacy_json = serde_json::to_string(&legacy_val).unwrap();
        assert!(!legacy_json.contains("\"details\""));
        let decoded: AuditEvent = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(decoded.details, None);
        AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &decoded).unwrap();

        // Injecting details into an event signed without details must fail verification.
        let mut injected = decoded;
        injected.details = Some(serde_json::json!({"reason": "forged"}));
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &injected).is_err());

        // Event signed with details includes it and fails verification if tampered or stripped.
        let mut ev_with_details = ev1;
        ev_with_details.details = Some(serde_json::json!({"old_threshold": 3, "new_threshold": 2}));
        let hash = AuditKeypair::compute_event_hash(&GENESIS_HASH, &ev_with_details).unwrap();
        ev_with_details.event_hash = encode_hex_32(&hash);
        ev_with_details.signature = Some(kp.sign_hash(&hash));
        let canonical_with = AuditKeypair::canonical_event_bytes(&ev_with_details).unwrap();
        assert!(std::str::from_utf8(&canonical_with)
            .unwrap()
            .contains("\"details\""));
        AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &ev_with_details).unwrap();

        let mut tampered_details = ev_with_details.clone();
        tampered_details.details = Some(serde_json::json!({"old_threshold": 3, "new_threshold": 1}));
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &tampered_details).is_err());

        let mut stripped_details = ev_with_details;
        stripped_details.details = None;
        assert!(AuditKeypair::verify_event(&pubkey, &GENESIS_HASH, &stripped_details).is_err());
    }
}
