//! Length-bounded newline-delimited JSON protocol and envelope framing for `tirocrypt-pkcs11`.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const ROOT_KEY_LEN: usize = 32;
pub const AES_GCM_IV_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;
pub const SHA256_LEN: usize = 32;
pub const KEY_WRAP_PAD_PLAINTEXT_LEN: usize = SHA256_LEN + ROOT_KEY_LEN;
pub const MAX_KEY_ID_LEN: usize = 256;

pub const ENVELOPE_PREFIX_AES_GCM: u8 = 0x01;
pub const ENVELOPE_PREFIX_AES_KEY_WRAP_PAD: u8 = 0x02;

pub const MECH_AES_GCM: &str = "aes-gcm";
pub const MECH_AES_KEY_WRAP_PAD: &str = "aes-key-wrap-pad";

/// Supported PKCS#11 wrapping mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MechanismKind {
    #[value(name = "aes-gcm")]
    AesGcm,
    #[value(name = "aes-key-wrap-pad")]
    AesKeyWrapPad,
}

impl MechanismKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AesGcm => MECH_AES_GCM,
            Self::AesKeyWrapPad => MECH_AES_KEY_WRAP_PAD,
        }
    }

    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            MECH_AES_GCM => Ok(Self::AesGcm),
            MECH_AES_KEY_WRAP_PAD => Ok(Self::AesKeyWrapPad),
            _ => Err("unsupported mechanism"),
        }
    }
}

/// Validates a PKCS#11 key label/identifier (matches `vault-server::seal_pkcs11_uds`).
pub fn validate_key_id(value: &str, field: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.len() > MAX_KEY_ID_LEN {
        return Err(format!("{field} must be at most {MAX_KEY_ID_LEN} bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

/// Encodes `0x01 || iv[12] || ct_with_tag`.
pub fn encode_gcm_envelope(
    iv: &[u8; AES_GCM_IV_LEN],
    ct_with_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct_with_tag.len() < AES_GCM_TAG_LEN {
        return Err("aes-gcm output is shorter than authentication tag");
    }
    let mut out = Vec::with_capacity(1 + AES_GCM_IV_LEN + ct_with_tag.len());
    out.push(ENVELOPE_PREFIX_AES_GCM);
    out.extend_from_slice(iv);
    out.extend_from_slice(ct_with_tag);
    Ok(out)
}

/// Splits `0x01 || iv[12] || ct_with_tag` into `(iv, ct_with_tag)`.
pub fn decode_gcm_envelope(blob: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if blob.len() < 1 + AES_GCM_IV_LEN + AES_GCM_TAG_LEN {
        return Err("aes-gcm envelope is truncated");
    }
    if blob[0] != ENVELOPE_PREFIX_AES_GCM {
        return Err("aes-gcm envelope prefix mismatch");
    }
    let iv = &blob[1..1 + AES_GCM_IV_LEN];
    let ct_with_tag = &blob[1 + AES_GCM_IV_LEN..];
    Ok((iv, ct_with_tag))
}

/// Builds the 64-byte RFC 5649 payload `SHA-256(aad)[32] || root_key[32]`.
pub fn build_key_wrap_pad_payload(
    aad: &[u8],
    root_key: &[u8],
) -> Result<Zeroizing<[u8; KEY_WRAP_PAD_PLAINTEXT_LEN]>, &'static str> {
    if root_key.len() != ROOT_KEY_LEN {
        return Err("root key must be 32 bytes");
    }
    let aad_hash = Sha256::digest(aad);
    let mut payload = Zeroizing::new([0u8; KEY_WRAP_PAD_PLAINTEXT_LEN]);
    payload[..SHA256_LEN].copy_from_slice(&aad_hash);
    payload[SHA256_LEN..].copy_from_slice(root_key);
    Ok(payload)
}

/// Verifies `SHA-256(aad)` in constant time and returns the 32-byte root key.
pub fn verify_key_wrap_pad_payload(
    payload: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, &'static str> {
    if payload.len() != KEY_WRAP_PAD_PLAINTEXT_LEN {
        return Err("unwrapped key-wrap-pad payload has invalid length");
    }
    let expected_hash = Sha256::digest(aad);
    let matches: bool = payload[..SHA256_LEN].ct_eq(expected_hash.as_slice()).into();
    if !matches {
        return Err("aad verification failed");
    }
    let mut root_key = Zeroizing::new([0u8; ROOT_KEY_LEN]);
    root_key.copy_from_slice(&payload[SHA256_LEN..]);
    Ok(root_key)
}

/// Encodes `0x02 || rfc5649_wrapped_bytes`.
pub fn encode_kwp_envelope(wrapped: &[u8]) -> Result<Vec<u8>, &'static str> {
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Err("aes-key-wrap-pad output has invalid length");
    }
    let mut out = Vec::with_capacity(1 + wrapped.len());
    out.push(ENVELOPE_PREFIX_AES_KEY_WRAP_PAD);
    out.extend_from_slice(wrapped);
    Ok(out)
}

/// Decodes `0x02 || rfc5649_wrapped_bytes`.
pub fn decode_kwp_envelope(blob: &[u8]) -> Result<&[u8], &'static str> {
    if blob.len() < 1 + 16 {
        return Err("aes-key-wrap-pad envelope is truncated");
    }
    if blob[0] != ENVELOPE_PREFIX_AES_KEY_WRAP_PAD {
        return Err("aes-key-wrap-pad envelope prefix mismatch");
    }
    let wrapped = &blob[1..];
    if !wrapped.len().is_multiple_of(8) {
        return Err("aes-key-wrap-pad ciphertext length must be a multiple of 8");
    }
    Ok(wrapped)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum HelperRequest {
    Ping,
    Wrap {
        plaintext_b64: String,
        aad_b64: String,
        key_id: String,
    },
    Unwrap {
        ciphertext_b64: String,
        aad_b64: String,
        key_id: String,
        mechanism: String,
    },
}

impl Zeroize for HelperRequest {
    fn zeroize(&mut self) {
        match self {
            Self::Ping => {}
            Self::Wrap {
                plaintext_b64,
                aad_b64,
                ..
            } => {
                plaintext_b64.zeroize();
                aad_b64.zeroize();
            }
            Self::Unwrap {
                ciphertext_b64,
                aad_b64,
                ..
            } => {
                ciphertext_b64.zeroize();
                aad_b64.zeroize();
            }
        }
    }
}

impl Drop for HelperRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping => f.write_str("HelperRequest::Ping"),
            Self::Wrap { key_id, .. } => f
                .debug_struct("HelperRequest::Wrap")
                .field("key_id", key_id)
                .field("plaintext_b64", &"[REDACTED]")
                .field("aad_b64", &"[REDACTED]")
                .finish(),
            Self::Unwrap {
                key_id, mechanism, ..
            } => f
                .debug_struct("HelperRequest::Unwrap")
                .field("key_id", key_id)
                .field("mechanism", mechanism)
                .field("ciphertext_b64", &"[REDACTED]")
                .field("aad_b64", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct HelperResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    mechanism: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    error: Option<&'static str>,
}

impl HelperResponse {
    fn error(message: &'static str) -> Self {
        Self {
            ok: false,
            ciphertext_b64: None,
            plaintext_b64: None,
            key_id: None,
            mechanism: None,
            error: Some(message),
        }
    }
}

impl fmt::Debug for HelperResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperResponse")
            .field("ok", &self.ok)
            .field("key_id", &self.key_id)
            .field("mechanism", &self.mechanism)
            .field("has_ciphertext", &self.ciphertext_b64.is_some())
            .field("has_plaintext", &self.plaintext_b64.is_some())
            .field("error", &self.error)
            .finish()
    }
}

/// Abstract cryptographic backend used by the JSON-lines request handler.
pub trait KeyBackend: Send + Sync {
    fn active_key_id(&self) -> &str;
    fn mechanism(&self) -> MechanismKind;
    fn is_allowed_unwrap_key(&self, key_id: &str) -> bool;
    fn wrap(&self, key_id: &str, plaintext: &[u8; ROOT_KEY_LEN], aad: &[u8]) -> Result<Vec<u8>, &'static str>;
    fn unwrap(
        &self,
        key_id: &str,
        mechanism: MechanismKind,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, &'static str>;
}

/// Processes a single JSON request line (without trailing `\n`) and returns a newline-terminated
/// response frame bounded by [`MAX_FRAME_BYTES`].
pub fn handle_request_frame(frame: &[u8], backend: &dyn KeyBackend) -> Zeroizing<Vec<u8>> {
    let response = process_request(frame, backend);
    let mut out = Zeroizing::new(Vec::new());
    if serde_json::to_writer(&mut *out, &response).is_err() || out.len() + 1 > MAX_FRAME_BYTES {
        let fallback = HelperResponse::error("response encoding failed or exceeded frame limit");
        out.zeroize();
        out.clear();
        let _ = serde_json::to_writer(&mut *out, &fallback);
    }
    out.push(b'\n');
    out
}

fn process_request(frame: &[u8], backend: &dyn KeyBackend) -> HelperResponse {
    if frame.len() >= MAX_FRAME_BYTES {
        return HelperResponse::error("request exceeded frame limit");
    }

    let req: HelperRequest = match serde_json::from_slice(frame) {
        Ok(req) => req,
        Err(_) => return HelperResponse::error("invalid JSON request"),
    };

    match req {
        HelperRequest::Ping => HelperResponse {
            ok: true,
            ciphertext_b64: None,
            plaintext_b64: None,
            key_id: Some(backend.active_key_id().to_string()),
            mechanism: Some(backend.mechanism().as_str()),
            error: None,
        },
        HelperRequest::Wrap {
            ref plaintext_b64,
            ref aad_b64,
            ref key_id,
        } => {
            if validate_key_id(key_id, "key_id").is_err() || key_id != backend.active_key_id() {
                return HelperResponse::error("wrap key_id does not match active key label");
            }
            let plaintext = match STANDARD.decode(plaintext_b64.trim()) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => return HelperResponse::error("invalid plaintext_b64 encoding"),
            };
            if plaintext.len() != ROOT_KEY_LEN {
                return HelperResponse::error("plaintext root key must be 32 bytes");
            }
            let aad = match STANDARD.decode(aad_b64.trim()) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => return HelperResponse::error("invalid aad_b64 encoding"),
            };
            let mut key_buf = Zeroizing::new([0u8; ROOT_KEY_LEN]);
            key_buf.copy_from_slice(&plaintext);
            match backend.wrap(key_id, &key_buf, &aad) {
                Ok(ciphertext) => HelperResponse {
                    ok: true,
                    ciphertext_b64: Some(STANDARD.encode(ciphertext)),
                    plaintext_b64: None,
                    key_id: Some(backend.active_key_id().to_string()),
                    mechanism: Some(backend.mechanism().as_str()),
                    error: None,
                },
                Err(msg) => HelperResponse::error(msg),
            }
        }
        HelperRequest::Unwrap {
            ref ciphertext_b64,
            ref aad_b64,
            ref key_id,
            ref mechanism,
        } => {
            if validate_key_id(key_id, "key_id").is_err() || !backend.is_allowed_unwrap_key(key_id)
            {
                return HelperResponse::error("unwrap key_id is not in configured allowlist");
            }
            let mech = match MechanismKind::parse(mechanism) {
                Ok(m) if m == backend.mechanism() => m,
                Ok(_) => return HelperResponse::error("mechanism mismatch"),
                Err(msg) => return HelperResponse::error(msg),
            };
            let ciphertext = match STANDARD.decode(ciphertext_b64.trim()) {
                Ok(bytes) if !bytes.is_empty() => bytes,
                _ => return HelperResponse::error("invalid ciphertext_b64 encoding"),
            };
            let aad = match STANDARD.decode(aad_b64.trim()) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => return HelperResponse::error("invalid aad_b64 encoding"),
            };
            match backend.unwrap(key_id, mech, &ciphertext, &aad) {
                Ok(plaintext) => HelperResponse {
                    ok: true,
                    ciphertext_b64: None,
                    plaintext_b64: Some(STANDARD.encode(plaintext.as_slice())),
                    key_id: None,
                    mechanism: None,
                    error: None,
                },
                Err(msg) => HelperResponse::error(msg),
            }
        }
    }
}

/// Errors encountered while reading a newline-delimited request frame.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Io,
    Incomplete,
    TooLarge,
}

/// Reads a single newline-delimited frame bounded by [`MAX_FRAME_BYTES`] (including `\n`).
pub async fn read_frame_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut total = 0usize;

    loop {
        let n = reader.read(chunk.as_mut()).await.map_err(|_| FrameError::Io)?;
        if n == 0 {
            return if total == 0 {
                Ok(None)
            } else {
                Err(FrameError::Incomplete)
            };
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            total = total.saturating_add(pos + 1);
            if total > MAX_FRAME_BYTES {
                return Err(FrameError::TooLarge);
            }
            buf.extend_from_slice(&chunk[..pos]);
            return Ok(Some(buf));
        }
        total = total.saturating_add(n);
        if total >= MAX_FRAME_BYTES {
            return Err(FrameError::TooLarge);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FakeBackend {
        active: String,
        previous: Vec<String>,
        mechanism: MechanismKind,
    }

    impl FakeBackend {
        fn new(mechanism: MechanismKind) -> Self {
            Self {
                active: "wrap-v2".into(),
                previous: vec!["wrap-v1".into()],
                mechanism,
            }
        }
    }

    impl KeyBackend for FakeBackend {
        fn active_key_id(&self) -> &str {
            &self.active
        }

        fn mechanism(&self) -> MechanismKind {
            self.mechanism
        }

        fn is_allowed_unwrap_key(&self, key_id: &str) -> bool {
            self.active == key_id || self.previous.iter().any(|k| k == key_id)
        }

        fn wrap(
            &self,
            key_id: &str,
            plaintext: &[u8; ROOT_KEY_LEN],
            aad: &[u8],
        ) -> Result<Vec<u8>, &'static str> {
            match self.mechanism {
                MechanismKind::AesGcm => {
                    let iv = [0x42u8; AES_GCM_IV_LEN];
                    let mut ct = Vec::with_capacity(ROOT_KEY_LEN + AES_GCM_TAG_LEN);
                    ct.extend_from_slice(plaintext);
                    let mut tag_input = Vec::new();
                    tag_input.extend_from_slice(key_id.as_bytes());
                    tag_input.extend_from_slice(aad);
                    let digest = Sha256::digest(&tag_input);
                    ct.extend_from_slice(&digest[..AES_GCM_TAG_LEN]);
                    encode_gcm_envelope(&iv, &ct)
                }
                MechanismKind::AesKeyWrapPad => {
                    let payload = build_key_wrap_pad_payload(aad, plaintext)?;
                    let mut wrapped = vec![0u8; 72];
                    wrapped[..64].copy_from_slice(payload.as_slice());
                    wrapped[64..].copy_from_slice(&[0xA5; 8]);
                    encode_kwp_envelope(&wrapped)
                }
            }
        }

        fn unwrap(
            &self,
            key_id: &str,
            mechanism: MechanismKind,
            ciphertext: &[u8],
            aad: &[u8],
        ) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, &'static str> {
            assert_eq!(mechanism, self.mechanism);
            match mechanism {
                MechanismKind::AesGcm => {
                    let (_iv, ct_tag) = decode_gcm_envelope(ciphertext)?;
                    if ct_tag.len() != ROOT_KEY_LEN + AES_GCM_TAG_LEN {
                        return Err("bad ciphertext length");
                    }
                    let mut tag_input = Vec::new();
                    tag_input.extend_from_slice(key_id.as_bytes());
                    tag_input.extend_from_slice(aad);
                    let digest = Sha256::digest(&tag_input);
                    let ok: bool = ct_tag[ROOT_KEY_LEN..].ct_eq(&digest[..AES_GCM_TAG_LEN]).into();
                    if !ok {
                        return Err("aad verification failed");
                    }
                    let mut out = Zeroizing::new([0u8; ROOT_KEY_LEN]);
                    out.copy_from_slice(&ct_tag[..ROOT_KEY_LEN]);
                    Ok(out)
                }
                MechanismKind::AesKeyWrapPad => {
                    let wrapped = decode_kwp_envelope(ciphertext)?;
                    if wrapped.len() != 72 {
                        return Err("bad kwp ciphertext length");
                    }
                    verify_key_wrap_pad_payload(&wrapped[..64], aad)
                }
            }
        }
    }

    #[test]
    fn ping_wrap_and_unwrap_round_trip_both_mechanisms() {
        for mech in [MechanismKind::AesGcm, MechanismKind::AesKeyWrapPad] {
            let backend = FakeBackend::new(mech);

            let ping = handle_request_frame(br#"{"op":"ping"}"#, &backend);
            let ping_json: serde_json::Value = serde_json::from_slice(&ping).unwrap();
            assert_eq!(ping_json["ok"], true);
            assert_eq!(ping_json["key_id"], "wrap-v2");
            assert_eq!(ping_json["mechanism"], mech.as_str());
            assert!(ping.ends_with(b"\n"));

            let rk = [0x11u8; ROOT_KEY_LEN];
            let aad = b"vault:v1:auto-seal-rk\x00\x00\x00\x01pkcs11_uds";
            let wrap_req = serde_json::to_vec(&serde_json::json!({
                "op": "wrap",
                "plaintext_b64": STANDARD.encode(rk),
                "aad_b64": STANDARD.encode(aad),
                "key_id": "wrap-v2"
            }))
            .unwrap();
            let wrap_resp = handle_request_frame(&wrap_req, &backend);
            let wrap_json: serde_json::Value = serde_json::from_slice(&wrap_resp).unwrap();
            assert_eq!(wrap_json["ok"], true);
            assert_eq!(wrap_json["key_id"], "wrap-v2");
            assert_eq!(wrap_json["mechanism"], mech.as_str());
            let ct_b64 = wrap_json["ciphertext_b64"].as_str().unwrap();

            let unwrap_req = serde_json::to_vec(&serde_json::json!({
                "op": "unwrap",
                "ciphertext_b64": ct_b64,
                "aad_b64": STANDARD.encode(aad),
                "key_id": "wrap-v2",
                "mechanism": mech.as_str()
            }))
            .unwrap();
            let unwrap_resp = handle_request_frame(&unwrap_req, &backend);
            let unwrap_json: serde_json::Value = serde_json::from_slice(&unwrap_resp).unwrap();
            assert_eq!(unwrap_json["ok"], true);
            assert_eq!(
                STANDARD
                    .decode(unwrap_json["plaintext_b64"].as_str().unwrap())
                    .unwrap(),
                rk
            );

            // Wrong AAD fails closed.
            let bad_aad_req = serde_json::to_vec(&serde_json::json!({
                "op": "unwrap",
                "ciphertext_b64": ct_b64,
                "aad_b64": STANDARD.encode(b"tampered-aad"),
                "key_id": "wrap-v2",
                "mechanism": mech.as_str()
            }))
            .unwrap();
            let bad_aad_resp: serde_json::Value =
                serde_json::from_slice(&handle_request_frame(&bad_aad_req, &backend)).unwrap();
            assert_eq!(bad_aad_resp["ok"], false);
        }
    }

    #[test]
    fn wrap_rejects_previous_or_unknown_key_and_unwrap_allows_previous_only() {
        let backend = FakeBackend::new(MechanismKind::AesKeyWrapPad);
        let rk = [0x22u8; ROOT_KEY_LEN];
        let aad = b"aad-data";

        for bad_key in ["wrap-v1", "unknown"] {
            let req = serde_json::to_vec(&serde_json::json!({
                "op": "wrap",
                "plaintext_b64": STANDARD.encode(rk),
                "aad_b64": STANDARD.encode(aad),
                "key_id": bad_key
            }))
            .unwrap();
            let resp: serde_json::Value =
                serde_json::from_slice(&handle_request_frame(&req, &backend)).unwrap();
            assert_eq!(resp["ok"], false);
            assert!(resp["error"].as_str().unwrap().contains("active key"));
        }

        // Build blob under previous key wrap-v1: allowed on unwrap.
        let prev_ct = backend.wrap("wrap-v1", &rk, aad).unwrap();
        let prev_req = serde_json::to_vec(&serde_json::json!({
            "op": "unwrap",
            "ciphertext_b64": STANDARD.encode(&prev_ct),
            "aad_b64": STANDARD.encode(aad),
            "key_id": "wrap-v1",
            "mechanism": "aes-key-wrap-pad"
        }))
        .unwrap();
        let prev_resp: serde_json::Value =
            serde_json::from_slice(&handle_request_frame(&prev_req, &backend)).unwrap();
        assert_eq!(prev_resp["ok"], true);

        // Unknown key denied on unwrap.
        let denied_req = serde_json::to_vec(&serde_json::json!({
            "op": "unwrap",
            "ciphertext_b64": STANDARD.encode(&prev_ct),
            "aad_b64": STANDARD.encode(aad),
            "key_id": "attacker-key",
            "mechanism": "aes-key-wrap-pad"
        }))
        .unwrap();
        let denied_resp: serde_json::Value =
            serde_json::from_slice(&handle_request_frame(&denied_req, &backend)).unwrap();
        assert_eq!(denied_resp["ok"], false);
    }

    #[test]
    fn rejects_mechanism_mismatch_bad_root_key_len_and_redacts_debug() {
        let backend = FakeBackend::new(MechanismKind::AesGcm);

        let mismatch_req = serde_json::to_vec(&serde_json::json!({
            "op": "unwrap",
            "ciphertext_b64": STANDARD.encode([0x02u8; 73]),
            "aad_b64": STANDARD.encode(b"aad"),
            "key_id": "wrap-v2",
            "mechanism": "aes-key-wrap-pad"
        }))
        .unwrap();
        let mismatch_resp: serde_json::Value =
            serde_json::from_slice(&handle_request_frame(&mismatch_req, &backend)).unwrap();
        assert_eq!(mismatch_resp["ok"], false);
        assert_eq!(mismatch_resp["error"], "mechanism mismatch");

        let short_req = serde_json::to_vec(&serde_json::json!({
            "op": "wrap",
            "plaintext_b64": STANDARD.encode([0xAAu8; 16]),
            "aad_b64": STANDARD.encode(b"aad"),
            "key_id": "wrap-v2"
        }))
        .unwrap();
        let short_resp: serde_json::Value =
            serde_json::from_slice(&handle_request_frame(&short_req, &backend)).unwrap();
        assert_eq!(short_resp["ok"], false);
        assert!(short_resp["error"].as_str().unwrap().contains("32 bytes"));

        let secret = "U0VDUkVUX1JPT1RfS0VZX0JBU0U2NA==";
        let dbg_req = HelperRequest::Wrap {
            plaintext_b64: secret.into(),
            aad_b64: secret.into(),
            key_id: "wrap-v2".into(),
        };
        assert!(!format!("{dbg_req:?}").contains(secret));

        let dbg_resp = HelperResponse {
            ok: true,
            ciphertext_b64: Some(secret.into()),
            plaintext_b64: Some(secret.into()),
            key_id: Some("wrap-v2".into()),
            mechanism: Some(MECH_AES_GCM),
            error: None,
        };
        assert!(!format!("{dbg_resp:?}").contains(secret));
    }

    #[test]
    fn envelope_framing_and_kwp_constant_time_aad_check() {
        let iv = [0x09u8; AES_GCM_IV_LEN];
        let ct = vec![0x55u8; ROOT_KEY_LEN + AES_GCM_TAG_LEN];
        let env = encode_gcm_envelope(&iv, &ct).unwrap();
        assert_eq!(env[0], 0x01);
        let (dec_iv, dec_ct) = decode_gcm_envelope(&env).unwrap();
        assert_eq!(dec_iv, iv);
        assert_eq!(dec_ct, ct.as_slice());

        let mut wrong_prefix = env.clone();
        wrong_prefix[0] = 0x02;
        assert!(decode_gcm_envelope(&wrong_prefix).is_err());
        assert!(decode_gcm_envelope(&[0x01; 10]).is_err());

        let rk = [0x77u8; ROOT_KEY_LEN];
        let payload = build_key_wrap_pad_payload(b"gen-1", &rk).unwrap();
        assert_eq!(payload.len(), 64);
        assert_eq!(
            verify_key_wrap_pad_payload(payload.as_slice(), b"gen-1")
                .unwrap()
                .as_slice(),
            &rk
        );
        assert!(verify_key_wrap_pad_payload(payload.as_slice(), b"gen-2").is_err());

        let mut flipped = *payload;
        flipped[0] ^= 0x01;
        assert!(verify_key_wrap_pad_payload(&flipped, b"gen-1").is_err());
        assert!(verify_key_wrap_pad_payload(&[0u8; 63], b"gen-1").is_err());

        let kwp = encode_kwp_envelope(&[0x33u8; 72]).unwrap();
        assert_eq!(kwp[0], 0x02);
        assert_eq!(decode_kwp_envelope(&kwp).unwrap().len(), 72);
        assert!(encode_kwp_envelope(&[0x33u8; 71]).is_err());
        assert!(decode_kwp_envelope(&[0x01; 73]).is_err());
        assert!(decode_kwp_envelope(&[0x02; 72]).is_err());
    }

    #[test]
    fn key_id_validation_matches_server_rules() {
        assert!(validate_key_id("tirocrypt-root-wrap_v1.0", "key_id").is_ok());
        assert!(validate_key_id("", "key_id").is_err());
        assert!(validate_key_id("   ", "key_id").is_err());
        assert!(validate_key_id("bad\nlabel", "key_id").is_err());
        assert!(validate_key_id(&"a".repeat(MAX_KEY_ID_LEN + 1), "key_id").is_err());
    }

    #[tokio::test]
    async fn read_frame_bounded_enforces_limit_and_eof() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_frame_bounded(&mut empty).await.unwrap(), None);

        let mut valid = Cursor::new(br#"{"op":"ping"}"#.to_vec());
        valid.get_mut().push(b'\n');
        let frame = read_frame_bounded(&mut valid).await.unwrap().unwrap();
        assert_eq!(frame.as_slice(), br#"{"op":"ping"}"#);

        let mut incomplete = Cursor::new(br#"{"op":"ping"}"#.to_vec());
        assert_eq!(
            read_frame_bounded(&mut incomplete).await.unwrap_err(),
            FrameError::Incomplete
        );

        let mut exact_overflow = Cursor::new(vec![b'a'; MAX_FRAME_BYTES]);
        exact_overflow.get_mut().push(b'\n');
        assert_eq!(
            read_frame_bounded(&mut exact_overflow).await.unwrap_err(),
            FrameError::TooLarge
        );

        let mut huge_no_nl = Cursor::new(vec![b'a'; MAX_FRAME_BYTES + 10]);
        assert_eq!(
            read_frame_bounded(&mut huge_no_nl).await.unwrap_err(),
            FrameError::TooLarge
        );

        // Request frame directly exceeding limit is also rejected by handle_request_frame.
        let backend = FakeBackend::new(MechanismKind::AesGcm);
        let resp: serde_json::Value = serde_json::from_slice(&handle_request_frame(
            &vec![b'x'; MAX_FRAME_BYTES],
            &backend,
        ))
        .unwrap();
        assert_eq!(resp["ok"], false);
        assert!(resp["error"].as_str().unwrap().contains("frame limit"));
    }
}
