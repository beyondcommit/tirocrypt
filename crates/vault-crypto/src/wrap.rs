//! AES-256-GCM DEK wrapping with context-bound AAD.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{OsRng, RngCore};
use vault_core::{CipherAlgorithm, CoreError, SecretBytes};
use uuid::Uuid;

/// Required length of a data encryption key (DEK) in bytes.
pub const DEK_LEN: usize = 32;

/// Length of the AES-256-GCM wrap nonce in bytes.
pub const WRAP_NONCE_LEN: usize = 12;

const WRAP_AAD_DOMAIN: &[u8] = b"vault:v1:wrap-dek";
const WRAP_AAD_LEN: usize = 17 + 16 + 16 + 4 + 1;
const WRAP_RK_AAD_DOMAIN: &[u8] = b"vault:v1:wrap-rk";
const WRAP_RK_AAD_LEN: usize = 16 + 4;
const AUTO_SEAL_AAD_DOMAIN: &[u8] = b"vault:v1:auto-seal-rk";

/// Builds deterministic, generation- and seal-type-bound AAD for external root-key wrapping:
/// `"vault:v1:auto-seal-rk" || generation.to_be_bytes() || seal_type.as_bytes()`.
pub fn auto_seal_aad(seal_type: &str, generation: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AUTO_SEAL_AAD_DOMAIN.len() + 4 + seal_type.len());
    aad.extend_from_slice(AUTO_SEAL_AAD_DOMAIN);
    aad.extend_from_slice(&generation.to_be_bytes());
    aad.extend_from_slice(seal_type.as_bytes());
    aad
}

fn build_wrap_rk_aad(generation: u32) -> [u8; WRAP_RK_AAD_LEN] {
    let mut aad = [0u8; WRAP_RK_AAD_LEN];
    aad[..16].copy_from_slice(WRAP_RK_AAD_DOMAIN);
    aad[16..20].copy_from_slice(&generation.to_be_bytes());
    aad
}

fn build_wrap_aad(
    namespace_id: Uuid,
    key_spec_id: Uuid,
    version: u32,
    algorithm: CipherAlgorithm,
) -> [u8; WRAP_AAD_LEN] {
    let mut aad = [0u8; WRAP_AAD_LEN];
    aad[..17].copy_from_slice(WRAP_AAD_DOMAIN);
    aad[17..33].copy_from_slice(namespace_id.as_bytes());
    aad[33..49].copy_from_slice(key_spec_id.as_bytes());
    aad[49..53].copy_from_slice(&version.to_be_bytes());
    aad[53] = algorithm.as_u8();
    aad
}

/// Wraps a 256-bit DEK under a namespace KEK using AES-256-GCM with domain-bound AAD.
///
/// Returns `(wrapped_dek, wrap_nonce)`.
pub fn wrap_dek(
    ns_kek: &SecretBytes,
    namespace_id: Uuid,
    key_spec_id: Uuid,
    version: u32,
    algorithm: CipherAlgorithm,
    dek: &SecretBytes,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    if ns_kek.len() != DEK_LEN {
        return Err(CoreError::InvalidInput(
            "namespace KEK must be 32 bytes".into(),
        ));
    }
    if dek.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("DEK must be 32 bytes".into()));
    }

    let cipher = Aes256Gcm::new_from_slice(ns_kek.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid wrap key length".into()))?;
    let mut nonce_bytes = [0u8; WRAP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_wrap_aad(namespace_id, key_spec_id, version, algorithm);

    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: dek.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::CryptoError("failed to wrap DEK".into()))?;

    Ok((wrapped, nonce_bytes.to_vec()))
}

/// Unwraps a 256-bit DEK under a namespace KEK, verifying the context-bound AAD.
pub fn unwrap_dek(
    ns_kek: &SecretBytes,
    namespace_id: Uuid,
    key_spec_id: Uuid,
    version: u32,
    algorithm: CipherAlgorithm,
    wrapped_dek: &[u8],
    wrap_nonce: &[u8],
) -> Result<SecretBytes, CoreError> {
    if ns_kek.len() != DEK_LEN {
        return Err(CoreError::InvalidInput(
            "namespace KEK must be 32 bytes".into(),
        ));
    }
    if wrap_nonce.len() != WRAP_NONCE_LEN {
        return Err(CoreError::InvalidInput(
            "wrap nonce must be 12 bytes".into(),
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(ns_kek.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid wrap key length".into()))?;
    let aad = build_wrap_aad(namespace_id, key_spec_id, version, algorithm);

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(wrap_nonce),
            Payload {
                msg: wrapped_dek,
                aad: &aad,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CoreError::CryptoError("failed to unwrap DEK".into()))?;

    if plaintext.len() != DEK_LEN {
        return Err(CoreError::CryptoError(
            "unwrapped DEK has invalid length".into(),
        ));
    }
    Ok(plaintext)
}

const IMPORT_AAD_DOMAIN: &[u8] = b"vault:v1:import-dek";

/// Fixed nonce for BYOK import wrapping. Safe only because the
/// import wrap key is ephemeral and single-use: the server issues
/// one key per import token, accepts exactly one import attempt
/// against it, and then destroys it, so the (key, nonce) pair can
/// never repeat. Do not reuse this nonce pattern anywhere else.
pub const IMPORT_WRAP_NONCE: [u8; WRAP_NONCE_LEN] = [0u8; WRAP_NONCE_LEN];

fn build_import_aad(namespace_id: Uuid, token_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(IMPORT_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(IMPORT_AAD_DOMAIN);
    aad.extend_from_slice(namespace_id.as_bytes());
    aad.extend_from_slice(token_id.as_bytes());
    aad
}

/// Wrap a caller-supplied 32-byte DEK under an ephemeral import wrap
/// key (KEY-009 BYOK transport). Returns the ciphertext; the nonce
/// is always [`IMPORT_WRAP_NONCE`] under the single-use-key
/// invariant documented there.
pub fn wrap_imported_dek(
    wrap_key: &[u8],
    namespace_id: Uuid,
    token_id: Uuid,
    dek: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if wrap_key.len() != DEK_LEN {
        return Err(CoreError::InvalidInput(
            "import wrap key must be 32 bytes".into(),
        ));
    }
    if dek.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("DEK must be 32 bytes".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(wrap_key)
        .map_err(|_| CoreError::CryptoError("invalid wrap key length".into()))?;
    let aad = build_import_aad(namespace_id, token_id);
    cipher
        .encrypt(
            Nonce::from_slice(&IMPORT_WRAP_NONCE),
            Payload { msg: dek, aad: &aad },
        )
        .map_err(|_| CoreError::CryptoError("failed to wrap imported DEK".into()))
}

/// Unwrap a BYOK-imported DEK; the inverse of [`wrap_imported_dek`].
pub fn unwrap_imported_dek(
    wrap_key: &[u8],
    namespace_id: Uuid,
    token_id: Uuid,
    wrapped: &[u8],
) -> Result<SecretBytes, CoreError> {
    if wrap_key.len() != DEK_LEN {
        return Err(CoreError::InvalidInput(
            "import wrap key must be 32 bytes".into(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(wrap_key)
        .map_err(|_| CoreError::CryptoError("invalid wrap key length".into()))?;
    let aad = build_import_aad(namespace_id, token_id);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&IMPORT_WRAP_NONCE),
            Payload {
                msg: wrapped,
                aad: &aad,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CoreError::CryptoError("failed to unwrap imported DEK".into()))?;
    if plaintext.len() != DEK_LEN {
        return Err(CoreError::CryptoError(
            "unwrapped DEK has invalid length".into(),
        ));
    }
    Ok(plaintext)
}

/// Wraps the 256-bit root key (`RK`) under a seal key generation (`SK_gen`) using
/// AES-256-GCM with domain-bound AAD `"vault:v1:wrap-rk" || generation_be`.
///
/// Returns `(wrapped_rk, wrapped_rk_nonce)`.
pub fn wrap_root_key(
    seal_key: &SecretBytes,
    generation: u32,
    root_key: &SecretBytes,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    if seal_key.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("seal key must be 32 bytes".into()));
    }
    if root_key.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("root key must be 32 bytes".into()));
    }

    let cipher = Aes256Gcm::new_from_slice(seal_key.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid seal key length".into()))?;
    let mut nonce_bytes = [0u8; WRAP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_wrap_rk_aad(generation);

    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: root_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::CryptoError("failed to wrap root key".into()))?;

    Ok((wrapped, nonce_bytes.to_vec()))
}

/// Unwraps the 256-bit root key (`RK`) under a seal key generation (`SK_gen`),
/// verifying the generation-bound AAD.
pub fn unwrap_root_key(
    seal_key: &SecretBytes,
    generation: u32,
    wrapped_rk: &[u8],
    nonce: &[u8],
) -> Result<SecretBytes, CoreError> {
    if seal_key.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("seal key must be 32 bytes".into()));
    }
    if nonce.len() != WRAP_NONCE_LEN {
        return Err(CoreError::InvalidInput(
            "wrap nonce must be 12 bytes".into(),
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(seal_key.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid seal key length".into()))?;
    let aad = build_wrap_rk_aad(generation);

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: wrapped_rk,
                aad: &aad,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CoreError::CryptoError("failed to unwrap root key".into()))?;

    if plaintext.len() != DEK_LEN {
        return Err(CoreError::CryptoError(
            "unwrapped root key has invalid length".into(),
        ));
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (SecretBytes, Uuid, Uuid, u32, CipherAlgorithm, SecretBytes) {
        (
            SecretBytes::from_slice(&[0x11; 32]),
            Uuid::from_u128(0x01),
            Uuid::from_u128(0x02),
            7,
            CipherAlgorithm::HkdfAes256Gcm,
            SecretBytes::from_slice(&[0x22; 32]),
        )
    }

    #[test]
    fn import_wrap_roundtrip_and_context_binding() {
        let wrap_key = [0x33u8; 32];
        let ns = Uuid::from_u128(0x01);
        let token = Uuid::from_u128(0x02);
        let dek = [0x44u8; 32];
        let wrapped = wrap_imported_dek(&wrap_key, ns, token, &dek).unwrap();
        assert_eq!(wrapped.len(), DEK_LEN + 16);
        assert_ne!(wrapped.as_slice(), dek.as_slice());
        let unwrapped = unwrap_imported_dek(&wrap_key, ns, token, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), dek.as_slice());
        // Context is bound: another namespace or token cannot unwrap.
        assert!(unwrap_imported_dek(&wrap_key, Uuid::from_u128(0x99), token, &wrapped).is_err());
        assert!(unwrap_imported_dek(&wrap_key, ns, Uuid::from_u128(0x99), &wrapped).is_err());
        // Wrong key and bad lengths fail.
        assert!(unwrap_imported_dek(&[0x55u8; 32], ns, token, &wrapped).is_err());
        assert!(wrap_imported_dek(&wrap_key, ns, token, &[0u8; 16]).is_err());
        assert!(wrap_imported_dek(&[0u8; 16], ns, token, &dek).is_err());
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        assert_eq!(nonce.len(), WRAP_NONCE_LEN);
        assert_eq!(wrapped.len(), DEK_LEN + 16);
        assert_ne!(wrapped.as_slice(), dek.as_bytes());

        let unwrapped = unwrap_dek(&kek, ns_id, spec_id, version, alg, &wrapped, &nonce).unwrap();
        assert_eq!(unwrapped, dek);

        // Fresh wrap produces a different nonce and ciphertext.
        let (wrapped2, nonce2) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        assert_ne!(nonce, nonce2);
        assert_ne!(wrapped, wrapped2);
    }

    #[test]
    fn unwrap_fails_on_transplanted_namespace_id() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        let other_ns = Uuid::from_u128(0x99);
        assert!(unwrap_dek(&kek, other_ns, spec_id, version, alg, &wrapped, &nonce).is_err());
    }

    #[test]
    fn unwrap_fails_on_transplanted_key_spec_id() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        let other_spec = Uuid::from_u128(0x99);
        assert!(unwrap_dek(&kek, ns_id, other_spec, version, alg, &wrapped, &nonce).is_err());
    }

    #[test]
    fn unwrap_fails_on_transplanted_version() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        assert!(unwrap_dek(&kek, ns_id, spec_id, version + 1, alg, &wrapped, &nonce).is_err());
    }

    #[test]
    fn unwrap_fails_on_transplanted_algorithm() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        assert!(unwrap_dek(
            &kek,
            ns_id,
            spec_id,
            version,
            CipherAlgorithm::Aes256GcmSiv,
            &wrapped,
            &nonce,
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_kek_and_invalid_lengths() {
        let (kek, ns_id, spec_id, version, alg, dek) = fixture();
        let (wrapped, nonce) = wrap_dek(&kek, ns_id, spec_id, version, alg, &dek).unwrap();
        let wrong_kek = SecretBytes::from_slice(&[0xFF; 32]);
        assert!(unwrap_dek(&wrong_kek, ns_id, spec_id, version, alg, &wrapped, &nonce).is_err());

        let short_key = SecretBytes::from_slice(&[0x11; 16]);
        assert!(wrap_dek(&short_key, ns_id, spec_id, version, alg, &dek).is_err());
        assert!(wrap_dek(&kek, ns_id, spec_id, version, alg, &short_key).is_err());
        assert!(unwrap_dek(&kek, ns_id, spec_id, version, alg, &wrapped, &[0u8; 11]).is_err());
    }

    #[test]
    fn wrap_root_key_roundtrip_and_generation_aad_binding() {
        let seal_key = SecretBytes::from_slice(&[0x33; 32]);
        let root_key = SecretBytes::from_slice(&[0x44; 32]);
        let (wrapped, nonce) = wrap_root_key(&seal_key, 1, &root_key).unwrap();
        assert_eq!(nonce.len(), WRAP_NONCE_LEN);
        assert_eq!(wrapped.len(), DEK_LEN + 16);
        assert_ne!(wrapped.as_slice(), root_key.as_bytes());

        let recovered = unwrap_root_key(&seal_key, 1, &wrapped, &nonce).unwrap();
        assert_eq!(recovered, root_key);

        // Fresh wrap produces a different nonce and ciphertext.
        let (wrapped2, nonce2) = wrap_root_key(&seal_key, 1, &root_key).unwrap();
        assert_ne!(nonce, nonce2);
        assert_ne!(wrapped, wrapped2);

        // Generation transplant must fail AAD verification.
        assert!(unwrap_root_key(&seal_key, 2, &wrapped, &nonce).is_err());

        // Wrong seal key must fail.
        let wrong_sk = SecretBytes::from_slice(&[0xEE; 32]);
        assert!(unwrap_root_key(&wrong_sk, 1, &wrapped, &nonce).is_err());

        // Invalid key and nonce lengths rejected.
        let short_key = SecretBytes::from_slice(&[0x33; 16]);
        assert!(wrap_root_key(&short_key, 1, &root_key).is_err());
        assert!(wrap_root_key(&seal_key, 1, &short_key).is_err());
        assert!(unwrap_root_key(&short_key, 1, &wrapped, &nonce).is_err());
        assert!(unwrap_root_key(&seal_key, 1, &wrapped, &[0u8; 11]).is_err());
    }

    #[test]
    fn auto_seal_aad_encodes_domain_generation_and_seal_type() {
        let mut expected = b"vault:v1:auto-seal-rk".to_vec();
        expected.extend_from_slice(&7u32.to_be_bytes());
        expected.extend_from_slice(b"pkcs11_uds");
        assert_eq!(auto_seal_aad("pkcs11_uds", 7), expected);
        assert_ne!(auto_seal_aad("pkcs11_uds", 7), auto_seal_aad("pkcs11_uds", 8));
        assert_ne!(auto_seal_aad("pkcs11_uds", 7), auto_seal_aad("http_kms", 7));
    }
}
