#![forbid(unsafe_code)]

pub mod audit_signer;
pub mod gf256;
pub mod kdf;
pub mod shamir;
pub mod wrap;

pub use audit_signer::{decode_hex_32, encode_hex_32, AuditKeypair};
pub use kdf::{
    derive_audit_sign_seed, derive_message_keys, derive_namespace_kek, derive_seal_canary_key,
    derive_token_hash_key, hash_token,
};
pub use shamir::{reconstruct_secret, split_secret};
pub use wrap::{unwrap_dek, wrap_dek, DEK_LEN, WRAP_NONCE_LEN};
