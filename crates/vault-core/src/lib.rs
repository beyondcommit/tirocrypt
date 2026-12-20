#![forbid(unsafe_code)]

pub mod brand;
pub mod error;
pub mod ports;
pub mod secret;
pub mod timestamp;
pub mod types;

pub use error::CoreError;
pub use ports::{
    AuditSink, Authenticator, BoxStream, CipherEngine, Clock, RootKeyWrapper, Seal, StorageBackend,
    SystemClock,
};
pub use secret::SecretBytes;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    #[test]
    fn secret_bytes_redacts_debug_and_compares_bytes() {
        let secret = SecretBytes::from_slice(b"super-secret-value");
        let debug = format!("{secret:?}");
        assert!(debug.contains("REDACTED"), "expected REDACTED in {debug}");
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains("73757065"));

        assert_eq!(SecretBytes::from_slice(b"abc"), SecretBytes::from_slice(b"abc"));
        assert_ne!(SecretBytes::from_slice(b"abc"), SecretBytes::from_slice(b"abd"));
        assert_ne!(SecretBytes::from_slice(b"abc"), SecretBytes::from_slice(b"ab"));
        assert_eq!(secret.len(), 18);
        assert!(!secret.is_empty());
        assert_eq!(secret.as_bytes(), b"super-secret-value");
    }

    #[test]
    fn secret_bytes_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretBytes>();

        let mut secret = SecretBytes::new(vec![0xAA, 0xBB, 0xCC, 0xDD]);
        secret.zeroize();
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);
        assert!(secret.as_bytes().is_empty());
    }

    #[test]
    fn namespace_slug_validation() {
        assert!(validate_namespace_name("default").is_ok());
        assert!(validate_namespace_name("payments-prod-1").is_ok());
        assert!(validate_namespace_name("a").is_ok());
        assert!(validate_namespace_name(&"a".repeat(63)).is_ok());

        assert!(validate_namespace_name("").is_err());
        assert!(validate_namespace_name("Payments").is_err());
        assert!(validate_namespace_name("-bad").is_err());
        assert!(validate_namespace_name(&"a".repeat(64)).is_err());
        assert!(validate_namespace_name("a_b").is_err());
    }

    #[test]
    fn key_spec_slug_validation() {
        assert!(validate_key_spec_name("pii-ssn").is_ok());
        assert!(validate_key_spec_name("card_vault_1").is_ok());
        assert!(validate_key_spec_name("a").is_ok());
        assert!(validate_key_spec_name(&"a".repeat(128)).is_ok());

        assert!(validate_key_spec_name("").is_err());
        assert!(validate_key_spec_name("PII").is_err());
        assert!(validate_key_spec_name("-bad").is_err());
        assert!(validate_key_spec_name("_bad").is_err());
        assert!(validate_key_spec_name(&"a".repeat(129)).is_err());
        assert!(validate_key_spec_name("foo/bar").is_err());
    }

    #[test]
    fn key_usage_flags_bitops() {
        assert!(KeyUsageFlags::ALL.contains(KeyUsageFlags::ENCRYPT));
        assert!(KeyUsageFlags::ALL.contains(KeyUsageFlags::DECRYPT));
        assert!(KeyUsageFlags::ALL.contains(KeyUsageFlags::REWRAP));
        assert!(KeyUsageFlags::ALL.contains(KeyUsageFlags::ENVELOPE));
        assert!(!KeyUsageFlags::ENVELOPE.contains(KeyUsageFlags::ENCRYPT));
        let enc_dec = KeyUsageFlags::ENCRYPT.union(KeyUsageFlags::DECRYPT);
        assert!(enc_dec.contains(KeyUsageFlags::ENCRYPT));
        assert!(enc_dec.contains(KeyUsageFlags::DECRYPT));
        assert!(!enc_dec.contains(KeyUsageFlags::REWRAP));
    }

    #[test]
    fn traits_are_object_safe() {
        fn _assert_root_key_wrapper(_: &dyn RootKeyWrapper) {}
        fn _assert_seal(_: &dyn Seal) {}
        fn _assert_cipher(_: &dyn CipherEngine) {}
        fn _assert_storage(_: &dyn StorageBackend) {}
        fn _assert_auth(_: &dyn Authenticator) {}
        fn _assert_audit(_: &dyn AuditSink) {}
        fn _assert_clock(_: &dyn Clock) {}
    }

    #[test]
    fn cipher_enums_and_token_metadata_roundtrip() {
        assert_eq!(
            CipherAlgorithm::from_u8(CipherAlgorithm::HkdfAes256Gcm.as_u8()).unwrap(),
            CipherAlgorithm::HkdfAes256Gcm
        );
        assert_eq!(
            CipherAlgorithm::from_u8(CipherAlgorithm::Aes256GcmSiv.as_u8()).unwrap(),
            CipherAlgorithm::Aes256GcmSiv
        );
        assert_eq!(
            CipherAlgorithm::from_u8(CipherAlgorithm::XChaCha20Poly1305.as_u8()).unwrap(),
            CipherAlgorithm::XChaCha20Poly1305
        );
        assert!(CipherAlgorithm::from_u8(99).is_err());

        assert_eq!(
            CipherUsage::from_u8(CipherUsage::Direct.as_u8()).unwrap(),
            CipherUsage::Direct
        );
        assert_eq!(
            CipherUsage::from_u8(CipherUsage::DataKey.as_u8()).unwrap(),
            CipherUsage::DataKey
        );
        assert!(CipherUsage::from_u8(0).is_err());

        let now = SystemClock.now();
        let rec = ServiceTokenRecord {
            id: uuid::Uuid::now_v7(),
            namespace_id: uuid::Uuid::now_v7(),
            name: "ci-token".into(),
            token_hash: [0xAB; 32],
            policy_ids: vec![uuid::Uuid::now_v7()],
            created_by: "admin".into(),
            created_at: now,
            expires_at: now,
            revoked_at: None,
        };
        let meta = ServiceTokenMetadata::from(&rec);
        let json = serde_json::to_string(&meta).unwrap();
        assert!(!json.contains("token_hash"));
        assert!(json.contains("ci-token"));

        let event = AuditEvent {
            event_id: uuid::Uuid::now_v7(),
            node_id: "node-1".into(),
            boot_id: "boot-1".into(),
            seq: 1,
            timestamp: now,
            request_id: "req-1".into(),
            namespace_id: Some(rec.namespace_id),
            principal_id: Some("tok:1".into()),
            auth_method: Some(AuthMethod::ScopedToken),
            action: "data.encrypt".into(),
            resource_key_spec: Some("pii-ssn".into()),
            resource_key_version: Some(1),
            outcome: AuditOutcome::Success,
            error_code: None,
            aad_sha256: None,
            client_addr: None,
            details: None,
            chain_status: ChainStatus::Signed,
            prev_hash: "0".repeat(64),
            event_hash: "a".repeat(64),
            signature: Some("c2ln".into()),
        };
        let event_json = serde_json::to_string(&event).unwrap();
        assert!(!event_json.contains("\"details\""));
        let decoded: AuditEvent = serde_json::from_str(&event_json).unwrap();
        assert_eq!(decoded, event);

        assert_eq!(
            Pagination {
                offset: 10,
                limit: 0
            }
            .normalized(),
            Pagination {
                offset: 10,
                limit: DEFAULT_PAGE_LIMIT
            }
        );
        assert_eq!(
            Pagination {
                offset: 0,
                limit: 999
            }
            .normalized(),
            Pagination {
                offset: 0,
                limit: MAX_PAGE_LIMIT
            }
        );
        assert_eq!(
            Pagination {
                offset: 5,
                limit: 42
            }
            .normalized(),
            Pagination {
                offset: 5,
                limit: 42
            }
        );
    }
}
