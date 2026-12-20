//! HKDF-SHA-512 key hierarchy and HMAC-SHA-256 token hashing.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use strongbox_core::{CoreError, SecretBytes};
use uuid::Uuid;
use zeroize::Zeroizing;

const SEAL_CANARY_INFO: &[u8] = b"strongbox:v1:seal-canary";
const NS_KEK_INFO: &[u8] = b"strongbox:v1:ns-kek";
const AUDIT_SIGN_SALT: &[u8] = b"strongbox-audit-ed25519";
const AUDIT_SIGN_INFO: &[u8] = b"strongbox:v1:audit-sign-key";
const TOKEN_HASH_SALT: &[u8] = b"strongbox-token";
const TOKEN_HASH_INFO: &[u8] = b"strongbox:v1:token-hmac";

fn hkdf_sha512_32(
    ikm: &SecretBytes,
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if ikm.is_empty() {
        return Err(CoreError::InvalidInput(
            "input key material must not be empty".into(),
        ));
    }
    let hk = Hkdf::<Sha512>::new(salt, ikm.as_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| CoreError::CryptoError("HKDF expansion failed".into()))?;
    Ok(okm)
}

/// Derives the 256-bit seal canary encryption key from the root key.
pub fn derive_seal_canary_key(root_key: &SecretBytes) -> Result<SecretBytes, CoreError> {
    let okm = hkdf_sha512_32(root_key, None, SEAL_CANARY_INFO)?;
    Ok(SecretBytes::from_slice(&*okm))
}

/// Derives the 256-bit namespace KEK from the root key and namespace UUID.
pub fn derive_namespace_kek(
    root_key: &SecretBytes,
    namespace_id: Uuid,
) -> Result<SecretBytes, CoreError> {
    let okm = hkdf_sha512_32(root_key, Some(namespace_id.as_bytes()), NS_KEK_INFO)?;
    Ok(SecretBytes::from_slice(&*okm))
}

/// Derives the 32-byte Ed25519 audit signing seed from the root key.
pub fn derive_audit_sign_seed(root_key: &SecretBytes) -> Result<[u8; 32], CoreError> {
    let okm = hkdf_sha512_32(root_key, Some(AUDIT_SIGN_SALT), AUDIT_SIGN_INFO)?;
    Ok(*okm)
}

/// Derives the 256-bit HMAC key used to hash service tokens.
pub fn derive_token_hash_key(root_key: &SecretBytes) -> Result<SecretBytes, CoreError> {
    let okm = hkdf_sha512_32(root_key, Some(TOKEN_HASH_SALT), TOKEN_HASH_INFO)?;
    Ok(SecretBytes::from_slice(&*okm))
}

/// Computes `HMAC-SHA-256(token_hash_key, raw_token)`.
pub fn hash_token(token_hash_key: &SecretBytes, raw_token: &str) -> Result<[u8; 32], CoreError> {
    if token_hash_key.is_empty() {
        return Err(CoreError::InvalidInput(
            "token hash key must not be empty".into(),
        ));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(token_hash_key.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid HMAC key length".into()))?;
    mac.update(raw_token.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

/// Derives per-message `(k_enc, k_commit)` 256-bit keys using HKDF-SHA-512.
pub fn derive_message_keys(
    dek: &SecretBytes,
    salt: &[u8],
    context: &[u8],
) -> Result<(SecretBytes, SecretBytes), CoreError> {
    if dek.is_empty() {
        return Err(CoreError::InvalidInput("DEK must not be empty".into()));
    }
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha512>::new(salt_opt, dek.as_bytes());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(context, okm.as_mut())
        .map_err(|_| CoreError::CryptoError("HKDF expansion failed".into()))?;
    Ok((
        SecretBytes::from_slice(&okm[..32]),
        SecretBytes::from_slice(&okm[32..64]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_sha512_matches_rfc5869_tc1_inputs_kat() {
        // RFC 5869 Appendix A defines SHA-256/SHA-1 vectors; this cross-checks HKDF-SHA-512
        // on the RFC 5869 Test Case 1 inputs against an independent Python hmac/hashlib.sha512
        // Extract-and-Expand computation (L = 64 bytes -> k_enc[32] || k_commit[32]).
        let ikm = SecretBytes::from_slice(&[0x0b; 22]);
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let expected = decode_hex(
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793\
             38da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137",
        );

        let (k_enc, k_commit) = derive_message_keys(&ikm, &salt, &info).unwrap();
        assert_eq!(k_enc.len(), 32);
        assert_eq!(k_commit.len(), 32);
        assert_eq!(k_enc.as_bytes(), &expected[..32]);
        assert_eq!(k_commit.as_bytes(), &expected[32..64]);
        assert_ne!(k_enc, k_commit);
    }

    #[test]
    fn hash_token_matches_rfc4231_tc2_hmac_sha256_kat() {
        let key = SecretBytes::from_slice(&[0x0b; 20]);
        let expected =
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        let mac = hash_token(&key, "Hi There").unwrap();
        assert_eq!(mac.as_slice(), expected.as_slice());
    }

    #[test]
    fn namespace_keks_differ_per_namespace() {
        let rk = SecretBytes::from_slice(&[0x33; 32]);
        let ns_a = Uuid::from_u128(1);
        let ns_b = Uuid::from_u128(2);

        let kek_a1 = derive_namespace_kek(&rk, ns_a).unwrap();
        let kek_a2 = derive_namespace_kek(&rk, ns_a).unwrap();
        let kek_b = derive_namespace_kek(&rk, ns_b).unwrap();

        assert_eq!(kek_a1.len(), 32);
        assert_eq!(kek_a1, kek_a2);
        assert_ne!(kek_a1, kek_b);
    }

    #[test]
    fn subkeys_are_domain_separated() {
        let rk = SecretBytes::from_slice(&[0x5A; 32]);
        let ns = Uuid::from_u128(0xdead_beef);

        let canary = derive_seal_canary_key(&rk).unwrap();
        let ns_kek = derive_namespace_kek(&rk, ns).unwrap();
        let token_key = derive_token_hash_key(&rk).unwrap();
        let audit_seed = SecretBytes::from_slice(&derive_audit_sign_seed(&rk).unwrap());

        assert_eq!(canary.len(), 32);
        assert_eq!(ns_kek.len(), 32);
        assert_eq!(token_key.len(), 32);
        assert_eq!(audit_seed.len(), 32);

        let keys = [&canary, &ns_kek, &token_key, &audit_seed];
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "subkeys {i} and {j} must differ");
            }
        }
    }

    #[test]
    fn rejects_empty_key_material() {
        let empty = SecretBytes::new(vec![]);
        let ns = Uuid::from_u128(1);
        assert!(derive_seal_canary_key(&empty).is_err());
        assert!(derive_namespace_kek(&empty, ns).is_err());
        assert!(derive_audit_sign_seed(&empty).is_err());
        assert!(derive_token_hash_key(&empty).is_err());
        assert!(hash_token(&empty, "tok").is_err());
        assert!(derive_message_keys(&empty, b"salt", b"ctx").is_err());
    }
}
