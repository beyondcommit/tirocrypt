//! Self-describing binary and REST ciphertext envelope framing.
//!
//! Binary wire layout:
//! `[format_version: u8 (0x01)][alg_id: u8][usage: u8][key_version: u32 BE]`
//! `[salt_len: u8][salt][nonce_len: u8][nonce][commit_tag: 32B][ciphertext_and_tag]`

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use vault_core::{CipherAlgorithm, CipherUsage, CoreError};

/// Wire format version for vault envelopes.
pub const ENVELOPE_FORMAT_VERSION: u8 = 0x01;

/// String prefix used for REST-encoded ciphertexts.
pub const REST_PREFIX: &str = vault_core::brand::CIPHERTEXT_PREFIX;

/// Length of the HMAC-SHA-256 key-commitment tag in bytes.
pub const COMMIT_TAG_LEN: usize = 32;

const FIXED_PREFIX_LEN: usize = 1 + 1 + 1 + 4 + 1;

/// Zero-copy view over a decoded ciphertext envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEnvelope<'a> {
    pub algorithm: CipherAlgorithm,
    pub usage: CipherUsage,
    pub key_version: u32,
    pub salt: &'a [u8],
    pub nonce: &'a [u8],
    pub commit_tag: [u8; COMMIT_TAG_LEN],
    pub ciphertext_and_tag: &'a [u8],
}

/// Encodes envelope components into the binary vault wire format.
pub fn encode_binary(
    algorithm: CipherAlgorithm,
    usage: CipherUsage,
    key_version: u32,
    salt: &[u8],
    nonce: &[u8],
    commit_tag: &[u8; COMMIT_TAG_LEN],
    ciphertext_and_tag: &[u8],
) -> Vec<u8> {
    let salt_len = u8::try_from(salt.len()).expect("envelope salt length must fit in u8");
    let nonce_len = u8::try_from(nonce.len()).expect("envelope nonce length must fit in u8");

    let total_len =
        FIXED_PREFIX_LEN + salt.len() + 1 + nonce.len() + COMMIT_TAG_LEN + ciphertext_and_tag.len();
    let mut out = Vec::with_capacity(total_len);
    out.push(ENVELOPE_FORMAT_VERSION);
    out.push(algorithm.as_u8());
    out.push(usage.as_u8());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.push(salt_len);
    out.extend_from_slice(salt);
    out.push(nonce_len);
    out.extend_from_slice(nonce);
    out.extend_from_slice(commit_tag);
    out.extend_from_slice(ciphertext_and_tag);
    out
}

/// Decodes a binary ciphertext envelope using checked arithmetic and bounds checks.
pub fn decode_binary(bytes: &[u8]) -> Result<ParsedEnvelope<'_>, CoreError> {
    let header = bytes
        .get(..FIXED_PREFIX_LEN)
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated in header".into()))?;

    let format_version = header[0];
    if format_version != ENVELOPE_FORMAT_VERSION {
        return Err(CoreError::InvalidInput(format!(
            "unsupported envelope format version: 0x{format_version:02x}"
        )));
    }

    let algorithm = CipherAlgorithm::from_u8(header[1])?;
    let usage = CipherUsage::from_u8(header[2])?;
    let version_bytes: [u8; 4] = header
        .get(3..7)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated in key version".into()))?;
    let key_version = u32::from_be_bytes(version_bytes);

    let salt_len = usize::from(header[7]);
    let salt_start = FIXED_PREFIX_LEN;
    let salt_end = salt_start
        .checked_add(salt_len)
        .ok_or_else(|| CoreError::InvalidInput("envelope salt length overflow".into()))?;
    let salt = bytes
        .get(salt_start..salt_end)
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated in salt".into()))?;

    let nonce_len = usize::from(
        *bytes
            .get(salt_end)
            .ok_or_else(|| CoreError::InvalidInput("envelope truncated in nonce length".into()))?,
    );
    let nonce_start = salt_end
        .checked_add(1)
        .ok_or_else(|| CoreError::InvalidInput("envelope nonce offset overflow".into()))?;
    let nonce_end = nonce_start
        .checked_add(nonce_len)
        .ok_or_else(|| CoreError::InvalidInput("envelope nonce length overflow".into()))?;
    let nonce = bytes
        .get(nonce_start..nonce_end)
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated in nonce".into()))?;

    let commit_end = nonce_end
        .checked_add(COMMIT_TAG_LEN)
        .ok_or_else(|| CoreError::InvalidInput("envelope commit tag offset overflow".into()))?;
    let commit_tag: [u8; COMMIT_TAG_LEN] = bytes
        .get(nonce_end..commit_end)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated in commit tag".into()))?;

    let ciphertext_and_tag = bytes
        .get(commit_end..)
        .ok_or_else(|| CoreError::InvalidInput("envelope truncated after commit tag".into()))?;

    Ok(ParsedEnvelope {
        algorithm,
        usage,
        key_version,
        salt,
        nonce,
        commit_tag,
        ciphertext_and_tag,
    })
}

/// Encodes a binary envelope into `<CIPHERTEXT_PREFIX><base64url-no-pad>` REST format.
pub fn encode_rest(binary: &[u8]) -> String {
    let mut out = String::with_capacity(REST_PREFIX.len() + binary.len().div_ceil(3) * 4);
    out.push_str(REST_PREFIX);
    URL_SAFE_NO_PAD.encode_string(binary, &mut out);
    out
}

/// Decodes a `<CIPHERTEXT_PREFIX><base64url-no-pad>` REST ciphertext into its binary envelope bytes.
pub fn decode_rest(s: &str) -> Result<Vec<u8>, CoreError> {
    let encoded = s
        .strip_prefix(REST_PREFIX)
        .ok_or_else(|| CoreError::InvalidInput(format!("ciphertext must start with '{REST_PREFIX}'")))?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| CoreError::InvalidInput(format!("invalid base64url ciphertext: {e}")))
}
