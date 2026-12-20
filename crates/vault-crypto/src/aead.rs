//! Multi-algorithm key-committing AEAD cipher engines and registry.

use std::collections::HashMap;
use std::sync::Arc;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload as AesGcmPayload};
use aes_gcm::{Aes256Gcm, Nonce as AesGcmNonce};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as AesGcmSivNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use vault_core::{
    AlgorithmParams, CipherAlgorithm, CipherEngine, CipherInput, CipherOutput, CipherUsage,
    CiphertextMetadata, CoreError, SecretBytes,
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::envelope::{self, COMMIT_TAG_LEN};
use crate::kdf;
use crate::wrap::DEK_LEN;

const SALT_LEN: usize = 32;
const AEAD_TAG_LEN: usize = 16;
const STANDARD_NONCE_LEN: usize = 12;
const XCHACHA_NONCE_LEN: usize = 24;
const CIPHER_CONTEXT_DOMAIN: &[u8] = b"vault:v1:cipher";
const CIPHER_CONTEXT_LEN: usize = 15 + 1 + 1 + 16 + 16 + 4;

fn nonce_len_for(algorithm: CipherAlgorithm) -> usize {
    match algorithm {
        CipherAlgorithm::HkdfAes256Gcm | CipherAlgorithm::Aes256GcmSiv => STANDARD_NONCE_LEN,
        CipherAlgorithm::XChaCha20Poly1305 => XCHACHA_NONCE_LEN,
        CipherAlgorithm::FpeFf1 => 0,
    }
}

fn build_cipher_context(
    algorithm: CipherAlgorithm,
    usage: CipherUsage,
    namespace_id: Uuid,
    key_spec_id: Uuid,
    version: u32,
) -> [u8; CIPHER_CONTEXT_LEN] {
    let mut ctx = [0u8; CIPHER_CONTEXT_LEN];
    ctx[..15].copy_from_slice(CIPHER_CONTEXT_DOMAIN);
    ctx[15] = algorithm.as_u8();
    ctx[16] = usage.as_u8();
    ctx[17..33].copy_from_slice(namespace_id.as_bytes());
    ctx[33..49].copy_from_slice(key_spec_id.as_bytes());
    ctx[49..53].copy_from_slice(&version.to_be_bytes());
    ctx
}

fn build_effective_aad(
    context: &[u8; CIPHER_CONTEXT_LEN],
    nonce: &[u8],
    caller_aad: Option<&[u8]>,
) -> Vec<u8> {
    let aad_digest = Sha256::digest(caller_aad.unwrap_or(&[]));
    let mut effective_aad = Vec::with_capacity(CIPHER_CONTEXT_LEN + nonce.len() + aad_digest.len());
    effective_aad.extend_from_slice(context);
    effective_aad.extend_from_slice(nonce);
    effective_aad.extend_from_slice(&aad_digest);
    effective_aad
}

fn compute_commit_tag(
    k_commit: &SecretBytes,
    effective_aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<[u8; COMMIT_TAG_LEN], CoreError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k_commit.as_bytes())
        .map_err(|_| CoreError::CryptoError("invalid commitment key length".into()))?;
    mac.update(effective_aad);
    mac.update(ciphertext_and_tag);
    Ok(mac.finalize().into_bytes().into())
}

fn validate_common_input(input: &CipherInput<'_>) -> Result<(), CoreError> {
    if !matches!(input.params, AlgorithmParams::None) {
        return Err(CoreError::InvalidInput(
            "unsupported algorithm parameters for AEAD engine".into(),
        ));
    }
    if input.dek.len() != DEK_LEN {
        return Err(CoreError::InvalidInput("DEK must be 32 bytes".into()));
    }
    Ok(())
}

fn aead_encrypt(
    algorithm: CipherAlgorithm,
    k_enc: &SecretBytes,
    nonce: &[u8],
    plaintext: &[u8],
    effective_aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let payload = AesGcmPayload {
        msg: plaintext,
        aad: effective_aad,
    };
    match algorithm {
        CipherAlgorithm::HkdfAes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(k_enc.as_bytes())
                .map_err(|_| CoreError::CryptoError("invalid AES-256-GCM key length".into()))?;
            cipher
                .encrypt(AesGcmNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("AES-256-GCM encryption failed".into()))
        }
        CipherAlgorithm::Aes256GcmSiv => {
            let cipher = Aes256GcmSiv::new_from_slice(k_enc.as_bytes())
                .map_err(|_| CoreError::CryptoError("invalid AES-256-GCM-SIV key length".into()))?;
            cipher
                .encrypt(AesGcmSivNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("AES-256-GCM-SIV encryption failed".into()))
        }
        CipherAlgorithm::FpeFf1 => Err(CoreError::InvalidInput("FF1 does not use AEAD envelopes".into())),
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(k_enc.as_bytes()).map_err(|_| {
                CoreError::CryptoError("invalid XChaCha20-Poly1305 key length".into())
            })?;
            cipher
                .encrypt(XNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("XChaCha20-Poly1305 encryption failed".into()))
        }
    }
}

fn aead_decrypt(
    algorithm: CipherAlgorithm,
    k_enc: &SecretBytes,
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    effective_aad: &[u8],
) -> Result<SecretBytes, CoreError> {
    let payload = AesGcmPayload {
        msg: ciphertext_and_tag,
        aad: effective_aad,
    };
    let result = match algorithm {
        CipherAlgorithm::HkdfAes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(k_enc.as_bytes())
                .map_err(|_| CoreError::CryptoError("invalid AES-256-GCM key length".into()))?;
            cipher
                .decrypt(AesGcmNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("AES-256-GCM decryption failed".into()))
        }
        CipherAlgorithm::Aes256GcmSiv => {
            let cipher = Aes256GcmSiv::new_from_slice(k_enc.as_bytes())
                .map_err(|_| CoreError::CryptoError("invalid AES-256-GCM-SIV key length".into()))?;
            cipher
                .decrypt(AesGcmSivNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("AES-256-GCM-SIV decryption failed".into()))
        }
        CipherAlgorithm::FpeFf1 => Err(CoreError::InvalidInput("FF1 does not use AEAD envelopes".into())),
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(k_enc.as_bytes()).map_err(|_| {
                CoreError::CryptoError("invalid XChaCha20-Poly1305 key length".into())
            })?;
            cipher
                .decrypt(XNonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::CryptoError("XChaCha20-Poly1305 decryption failed".into()))
        }
    };
    result.map(SecretBytes::new)
}

fn inspect_for_algorithm(
    expected_alg: CipherAlgorithm,
    ciphertext: &[u8],
) -> Result<Option<CiphertextMetadata>, CoreError> {
    let env = envelope::decode_binary(ciphertext)?;
    if env.algorithm != expected_alg {
        return Err(CoreError::InvalidInput(format!(
            "ciphertext algorithm {:?} does not match engine {:?}",
            env.algorithm, expected_alg
        )));
    }
    if env.salt.len() != SALT_LEN {
        return Err(CoreError::InvalidInput("envelope salt must be 32 bytes".into()));
    }
    let expected_nonce_len = nonce_len_for(expected_alg);
    if env.nonce.len() != expected_nonce_len {
        return Err(CoreError::InvalidInput(format!(
            "envelope nonce must be {expected_nonce_len} bytes"
        )));
    }
    Ok(Some(CiphertextMetadata {
        version: env.key_version,
        usage: env.usage,
    }))
}

fn encrypt_for_algorithm(
    algorithm: CipherAlgorithm,
    input: &CipherInput<'_>,
) -> Result<CipherOutput, CoreError> {
    validate_common_input(input)?;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let mut nonce = vec![0u8; nonce_len_for(algorithm)];
    OsRng.fill_bytes(&mut nonce);

    let context = build_cipher_context(
        algorithm,
        input.usage,
        input.namespace_id,
        input.key_spec_id,
        input.version,
    );
    let (k_enc, k_commit) = kdf::derive_message_keys(input.dek, &salt, &context)?;
    let effective_aad = build_effective_aad(&context, &nonce, input.aad_or_tweak);
    let ciphertext_and_tag =
        aead_encrypt(algorithm, &k_enc, &nonce, input.payload, &effective_aad)?;
    let commit_tag = compute_commit_tag(&k_commit, &effective_aad, &ciphertext_and_tag)?;

    let bytes = envelope::encode_binary(
        algorithm,
        input.usage,
        input.version,
        &salt,
        &nonce,
        &commit_tag,
        &ciphertext_and_tag,
    );
    Ok(CipherOutput {
        bytes,
        key_version: input.version,
    })
}

fn decrypt_for_algorithm(
    algorithm: CipherAlgorithm,
    input: &CipherInput<'_>,
) -> Result<SecretBytes, CoreError> {
    validate_common_input(input)?;

    let env = envelope::decode_binary(input.payload)?;
    if env.algorithm != algorithm {
        return Err(CoreError::CryptoError(format!(
            "ciphertext algorithm {:?} does not match engine {:?}",
            env.algorithm, algorithm
        )));
    }
    if env.usage != input.usage {
        return Err(CoreError::CryptoError("ciphertext usage mismatch".into()));
    }
    if let Some(expected_version) = input.explicit_version {
        if env.key_version != expected_version {
            return Err(CoreError::CryptoError(format!(
                "ciphertext key version {} does not match explicit version {expected_version}",
                env.key_version
            )));
        }
    }
    if env.key_version != input.version {
        return Err(CoreError::CryptoError(format!(
            "ciphertext key version {} does not match supplied key version {}",
            env.key_version, input.version
        )));
    }
    if env.salt.len() != SALT_LEN {
        return Err(CoreError::InvalidInput("envelope salt must be 32 bytes".into()));
    }
    let expected_nonce_len = nonce_len_for(algorithm);
    if env.nonce.len() != expected_nonce_len {
        return Err(CoreError::InvalidInput(format!(
            "envelope nonce must be {expected_nonce_len} bytes"
        )));
    }
    if env.ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::InvalidInput(
            "envelope ciphertext truncated in AEAD tag".into(),
        ));
    }

    let context = build_cipher_context(
        algorithm,
        env.usage,
        input.namespace_id,
        input.key_spec_id,
        env.key_version,
    );
    let (k_enc, k_commit) = kdf::derive_message_keys(input.dek, env.salt, &context)?;
    let effective_aad = build_effective_aad(&context, env.nonce, input.aad_or_tweak);

    // Verify key commitment tag in constant time before invoking AEAD decryption.
    let expected_commit = compute_commit_tag(&k_commit, &effective_aad, env.ciphertext_and_tag)?;
    if !bool::from(expected_commit.ct_eq(&env.commit_tag)) {
        return Err(CoreError::CryptoError(
            "ciphertext commitment verification failed".into(),
        ));
    }

    aead_decrypt(
        algorithm,
        &k_enc,
        env.nonce,
        env.ciphertext_and_tag,
        &effective_aad,
    )
}

/// Key-committing HKDF-SHA-512 + AES-256-GCM cipher engine (default algorithm).
#[derive(Debug, Clone, Copy, Default)]
pub struct HkdfAes256GcmEngine;

impl CipherEngine for HkdfAes256GcmEngine {
    fn algorithm(&self) -> CipherAlgorithm {
        CipherAlgorithm::HkdfAes256Gcm
    }

    fn inspect_ciphertext(
        &self,
        ciphertext: &[u8],
    ) -> Result<Option<CiphertextMetadata>, CoreError> {
        inspect_for_algorithm(self.algorithm(), ciphertext)
    }

    fn encrypt(&self, input: &CipherInput<'_>) -> Result<CipherOutput, CoreError> {
        encrypt_for_algorithm(self.algorithm(), input)
    }

    fn decrypt(&self, input: &CipherInput<'_>) -> Result<SecretBytes, CoreError> {
        decrypt_for_algorithm(self.algorithm(), input)
    }
}

/// Key-committing HKDF-SHA-512 + AES-256-GCM-SIV nonce-misuse-resistant cipher engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct Aes256GcmSivEngine;

impl CipherEngine for Aes256GcmSivEngine {
    fn algorithm(&self) -> CipherAlgorithm {
        CipherAlgorithm::Aes256GcmSiv
    }

    fn inspect_ciphertext(
        &self,
        ciphertext: &[u8],
    ) -> Result<Option<CiphertextMetadata>, CoreError> {
        inspect_for_algorithm(self.algorithm(), ciphertext)
    }

    fn encrypt(&self, input: &CipherInput<'_>) -> Result<CipherOutput, CoreError> {
        encrypt_for_algorithm(self.algorithm(), input)
    }

    fn decrypt(&self, input: &CipherInput<'_>) -> Result<SecretBytes, CoreError> {
        decrypt_for_algorithm(self.algorithm(), input)
    }
}

/// Key-committing HKDF-SHA-512 + XChaCha20-Poly1305 cipher engine with 192-bit nonces.
#[derive(Debug, Clone, Copy, Default)]
pub struct XChaCha20Poly1305Engine;

impl CipherEngine for XChaCha20Poly1305Engine {
    fn algorithm(&self) -> CipherAlgorithm {
        CipherAlgorithm::XChaCha20Poly1305
    }

    fn inspect_ciphertext(
        &self,
        ciphertext: &[u8],
    ) -> Result<Option<CiphertextMetadata>, CoreError> {
        inspect_for_algorithm(self.algorithm(), ciphertext)
    }

    fn encrypt(&self, input: &CipherInput<'_>) -> Result<CipherOutput, CoreError> {
        encrypt_for_algorithm(self.algorithm(), input)
    }

    fn decrypt(&self, input: &CipherInput<'_>) -> Result<SecretBytes, CoreError> {
        decrypt_for_algorithm(self.algorithm(), input)
    }
}

/// Dispatch registry mapping [`CipherAlgorithm`] values to [`CipherEngine`] implementations.
#[derive(Clone)]
pub struct CipherRegistry {
    engines: HashMap<CipherAlgorithm, Arc<dyn CipherEngine>>,
}

impl Default for CipherRegistry {
    fn default() -> Self {
        Self::new_default()
    }
}

impl CipherRegistry {
    /// Creates a registry pre-populated with all three built-in AEAD engines.
    pub fn new_default() -> Self {
        let mut registry = Self {
            engines: HashMap::new(),
        };
        registry.register(Arc::new(crate::ff1::Ff1Engine));
        registry.register(Arc::new(HkdfAes256GcmEngine));
        registry.register(Arc::new(Aes256GcmSivEngine));
        registry.register(Arc::new(XChaCha20Poly1305Engine));
        registry
    }

    /// Registers or replaces the engine for `engine.algorithm()`.
    pub fn register(&mut self, engine: Arc<dyn CipherEngine>) {
        self.engines.insert(engine.algorithm(), engine);
    }

    /// Looks up the registered engine for `alg`.
    pub fn get(&self, alg: CipherAlgorithm) -> Result<Arc<dyn CipherEngine>, CoreError> {
        self.engines
            .get(&alg)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("cipher engine not registered: {alg:?}")))
    }
}
