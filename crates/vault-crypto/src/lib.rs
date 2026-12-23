#![forbid(unsafe_code)]

pub mod aead;
pub mod audit_signer;
pub mod auto_seal;
pub mod envelope;
pub mod ff1;
pub mod gf256;
pub mod kdf;
pub mod seal;
pub mod shamir;
pub mod wrap;

pub use aead::{
    Aes256GcmSivEngine, CipherRegistry, HkdfAes256GcmEngine, XChaCha20Poly1305Engine,
};
pub use audit_signer::{decode_hex_32, encode_hex_32, AuditKeypair};
pub use auto_seal::AutoSeal;
pub use envelope::{
    decode_binary, decode_rest, encode_binary, encode_rest, ParsedEnvelope, COMMIT_TAG_LEN,
    ENVELOPE_FORMAT_VERSION, REST_PREFIX,
};
pub use kdf::{
    derive_audit_sign_seed, derive_message_keys, derive_namespace_kek, derive_seal_canary_key,
    derive_token_hash_key, hash_token,
};
pub use seal::{ShamirSeal, SEAL_TYPE};
pub use shamir::{reconstruct_secret, split_secret};
pub use wrap::{
    auto_seal_aad, unwrap_dek, unwrap_imported_dek, unwrap_root_key, wrap_dek, wrap_imported_dek,
    wrap_root_key, DEK_LEN, IMPORT_WRAP_NONCE, WRAP_NONCE_LEN,
};
