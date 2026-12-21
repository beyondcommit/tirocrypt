//! Pure-Rust Unix domain socket client implementing [`RootKeyWrapper`] for `tirocrypt-pkcs11`.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use vault_core::{CoreError, RootKeyWrapper, SecretBytes, WrappedKeyBlob};

#[cfg(unix)]
use base64::engine::general_purpose::STANDARD;
#[cfg(unix)]
use base64::Engine as _;
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{Pkcs11UdsConfig, MAX_SEAL_TIMEOUT_SECS};

pub const SEAL_TYPE_PKCS11_UDS: &str = "pkcs11_uds";
#[cfg(unix)]
const ROOT_KEY_LEN: usize = 32;
#[cfg(unix)]
const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_KEY_ID_LEN: usize = 256;

/// Validates a PKCS#11 key identifier/label (non-empty, bounded length, no control chars).
pub(crate) fn validate_pkcs11_key_id(value: &str, field: &str) -> Result<(), String> {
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

/// Parses the effective UID (second column of `Uid:`) from Linux `/proc/self/status`.
#[cfg(any(target_os = "linux", test))]
fn parse_effective_uid_from_proc_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            let effective = cols.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn verify_owner_uid(socket_uid: u32, parent_uid: u32) -> Result<(), CoreError> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|_| CoreError::Internal("unable to verify current process effective UID".into()))?;
    let euid = parse_effective_uid_from_proc_status(&status)
        .ok_or_else(|| CoreError::Internal("unable to parse current process effective UID".into()))?;
    if socket_uid != euid || parent_uid != euid {
        return Err(CoreError::Internal(
            "pkcs11_uds socket or parent directory is not owned by the current effective UID"
                .into(),
        ));
    }
    Ok(())
}

/// Non-Linux Unix fallback: pure safe Rust std without `libc` cannot query `geteuid()`, so
/// ownership checks are enforced on Linux via `/proc/self/status`, while symlink, socket-type,
/// and strict `mode & 0o077 == 0` checks on both socket and parent directory run on all Unix.
#[cfg(all(unix, not(target_os = "linux")))]
fn verify_owner_uid(_socket_uid: u32, _parent_uid: u32) -> Result<(), CoreError> {
    Ok(())
}

#[cfg(unix)]
fn verify_socket_security(path: &Path) -> Result<(), CoreError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| CoreError::SealUnavailable("pkcs11_uds socket is unavailable".into()))?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::Internal(
            "pkcs11_uds socket path must not be a symlink".into(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(CoreError::Internal(
            "pkcs11_uds socket path is not a Unix domain socket".into(),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(CoreError::Internal(
            "pkcs11_uds socket permissions are too permissive (expected mode 0600)".into(),
        ));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CoreError::Internal("pkcs11_uds socket path must have a parent directory".into())
        })?;
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|_| {
        CoreError::Internal("pkcs11_uds socket parent directory is unavailable".into())
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(CoreError::Internal(
            "pkcs11_uds socket parent must be a real directory".into(),
        ));
    }
    if parent_meta.mode() & 0o077 != 0 {
        return Err(CoreError::Internal(
            "pkcs11_uds socket parent directory permissions are too permissive (expected mode 0700)"
                .into(),
        ));
    }

    verify_owner_uid(meta.uid(), parent_meta.uid())
}

#[cfg(unix)]
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct WrapRequest<'a> {
    #[zeroize(skip)]
    op: &'static str,
    plaintext_b64: String,
    aad_b64: String,
    #[zeroize(skip)]
    key_id: &'a str,
}

#[cfg(unix)]
#[derive(Serialize)]
struct UnwrapRequest<'a> {
    op: &'static str,
    ciphertext_b64: String,
    aad_b64: String,
    key_id: &'a str,
    mechanism: &'a str,
}

#[cfg(unix)]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct HelperResponse {
    ok: bool,
    #[serde(default)]
    ciphertext_b64: Option<String>,
    #[serde(default)]
    plaintext_b64: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    mechanism: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    error: Option<String>,
}

/// Client adapter talking to an isolated `tirocrypt-pkcs11` helper over a private Unix socket.
pub struct Pkcs11UdsWrapper {
    socket_path: PathBuf,
    key_id: String,
    previous_key_ids: Vec<String>,
    timeout: Duration,
}

impl fmt::Debug for Pkcs11UdsWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11UdsWrapper")
            .field("socket_path", &self.socket_path)
            .field("key_id", &self.key_id)
            .field("previous_key_ids", &self.previous_key_ids)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Pkcs11UdsWrapper {
    /// Constructs a validated [`Pkcs11UdsWrapper`] from [`Pkcs11UdsConfig`].
    pub fn new(cfg: &Pkcs11UdsConfig) -> Result<Self, String> {
        let socket_path = cfg
            .socket_path
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                "seal.pkcs11_uds.socket_path is required when seal.type = \"pkcs11_uds\""
                    .to_string()
            })?;
        if !socket_path.is_absolute() {
            return Err("seal.pkcs11_uds.socket_path must be an absolute path".into());
        }
        validate_pkcs11_key_id(&cfg.key_id, "seal.pkcs11_uds.key_id")?;
        for prev in &cfg.previous_key_ids {
            validate_pkcs11_key_id(prev, "seal.pkcs11_uds.previous_key_ids entry")?;
        }
        if cfg.timeout_secs == 0 || cfg.timeout_secs > MAX_SEAL_TIMEOUT_SECS {
            return Err(format!(
                "seal.pkcs11_uds.timeout_secs must be between 1 and {MAX_SEAL_TIMEOUT_SECS}"
            ));
        }

        Ok(Self {
            socket_path,
            key_id: cfg.key_id.clone(),
            previous_key_ids: cfg.previous_key_ids.clone(),
            timeout: Duration::from_secs(cfg.timeout_secs),
        })
    }

    #[cfg(unix)]
    fn is_allowed_key_id(&self, key_id: &str) -> bool {
        self.key_id == key_id || self.previous_key_ids.iter().any(|k| k == key_id)
    }

    #[cfg(unix)]
    async fn send_request(&self, op: &str, frame: Zeroizing<Vec<u8>>) -> Result<HelperResponse, CoreError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "pkcs11_uds {op} request exceeded {MAX_FRAME_BYTES} byte frame limit"
            )));
        }

        let socket_path = self.socket_path.clone();
        let fut = async move {
            verify_socket_security(&socket_path)?;
            let mut stream = UnixStream::connect(&socket_path).await.map_err(|_| {
                CoreError::SealUnavailable("failed to connect to pkcs11_uds socket".into())
            })?;

            stream.write_all(&frame).await.map_err(|_| {
                CoreError::SealUnavailable("failed to write pkcs11_uds request".into())
            })?;
            stream.flush().await.map_err(|_| {
                CoreError::SealUnavailable("failed to flush pkcs11_uds request".into())
            })?;

            let mut resp_buf = Zeroizing::new(Vec::new());
            let mut chunk = Zeroizing::new([0u8; 4096]);
            let mut total_bytes = 0usize;

            loop {
                let n = stream.read(chunk.as_mut()).await.map_err(|_| {
                    CoreError::SealUnavailable("failed to read pkcs11_uds response".into())
                })?;
                if n == 0 {
                    return Err(CoreError::SealUnavailable(
                        "pkcs11_uds helper closed connection before completing response".into(),
                    ));
                }
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    total_bytes = total_bytes.saturating_add(pos + 1);
                    if total_bytes > MAX_FRAME_BYTES {
                        return Err(CoreError::Internal(format!(
                            "pkcs11_uds {op} response exceeded {MAX_FRAME_BYTES} byte frame limit"
                        )));
                    }
                    resp_buf.extend_from_slice(&chunk[..pos]);
                    break;
                }
                total_bytes = total_bytes.saturating_add(n);
                if total_bytes > MAX_FRAME_BYTES {
                    return Err(CoreError::Internal(format!(
                        "pkcs11_uds {op} response exceeded {MAX_FRAME_BYTES} byte frame limit"
                    )));
                }
                resp_buf.extend_from_slice(&chunk[..n]);
            }

            let parsed: HelperResponse = serde_json::from_slice(&resp_buf).map_err(|_| {
                CoreError::CryptoError(format!("pkcs11_uds {op} returned invalid JSON"))
            })?;
            if !parsed.ok {
                // Never echo remote error text directly in case a vendor driver leaks secrets.
                return Err(CoreError::Internal(format!(
                    "pkcs11_uds helper rejected {op} request"
                )));
            }
            Ok(parsed)
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| CoreError::SealUnavailable(format!("pkcs11_uds {op} request timed out")))?
    }
}

#[cfg(unix)]
fn serialize_frame<T: Serialize>(payload: &T, op: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut buf = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *buf, payload)
        .map_err(|_| CoreError::Internal(format!("failed to serialize pkcs11_uds {op} request")))?;
    buf.push(b'\n');
    Ok(buf)
}

#[async_trait]
impl RootKeyWrapper for Pkcs11UdsWrapper {
    fn seal_type(&self) -> &'static str {
        SEAL_TYPE_PKCS11_UDS
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    #[cfg(unix)]
    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        if plaintext.len() != ROOT_KEY_LEN {
            return Err(CoreError::InvalidInput("root key must be 32 bytes".into()));
        }

        let req = WrapRequest {
            op: "wrap",
            plaintext_b64: STANDARD.encode(plaintext.as_bytes()),
            aad_b64: STANDARD.encode(aad),
            key_id: &self.key_id,
        };
        let frame = serialize_frame(&req, "wrap")?;
        let resp = self.send_request("wrap", frame).await?;

        let key_id = resp
            .key_id
            .as_deref()
            .filter(|k| *k == self.key_id)
            .ok_or_else(|| {
                CoreError::CryptoError("pkcs11_uds wrap returned unexpected key_id".into())
            })?
            .to_string();
        let mechanism = resp
            .mechanism
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .ok_or_else(|| {
                CoreError::CryptoError("pkcs11_uds wrap returned empty mechanism".into())
            })?
            .to_string();
        let ct_b64 = resp.ciphertext_b64.as_deref().ok_or_else(|| {
            CoreError::CryptoError("pkcs11_uds wrap response missing ciphertext_b64".into())
        })?;
        let ciphertext = STANDARD.decode(ct_b64.trim()).map_err(|_| {
            CoreError::CryptoError("pkcs11_uds wrap returned invalid base64".into())
        })?;
        if ciphertext.is_empty() {
            return Err(CoreError::CryptoError(
                "pkcs11_uds wrap returned empty ciphertext".into(),
            ));
        }

        Ok(WrappedKeyBlob {
            seal_type: SEAL_TYPE_PKCS11_UDS.to_string(),
            key_id,
            mechanism,
            ciphertext,
        })
    }

    #[cfg(unix)]
    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        if blob.seal_type != SEAL_TYPE_PKCS11_UDS {
            return Err(CoreError::CryptoError(
                "wrapped key blob seal_type does not match pkcs11_uds".into(),
            ));
        }
        if blob.ciphertext.is_empty() {
            return Err(CoreError::CryptoError(
                "wrapped key blob ciphertext is empty".into(),
            ));
        }
        if !self.is_allowed_key_id(&blob.key_id) {
            return Err(CoreError::CryptoError(
                "wrapped key blob key_id is not in configured allowlist".into(),
            ));
        }

        let req = UnwrapRequest {
            op: "unwrap",
            ciphertext_b64: STANDARD.encode(&blob.ciphertext),
            aad_b64: STANDARD.encode(aad),
            key_id: &blob.key_id,
            mechanism: &blob.mechanism,
        };
        let frame = serialize_frame(&req, "unwrap")?;
        let resp = self.send_request("unwrap", frame).await?;

        let pt_b64 = resp.plaintext_b64.as_deref().ok_or_else(|| {
            CoreError::CryptoError("pkcs11_uds unwrap response missing plaintext_b64".into())
        })?;
        let decoded = Zeroizing::new(STANDARD.decode(pt_b64.trim()).map_err(|_| {
            CoreError::CryptoError("pkcs11_uds unwrap returned invalid base64".into())
        })?);
        if decoded.len() != ROOT_KEY_LEN {
            return Err(CoreError::CryptoError(
                "pkcs11_uds unwrap returned root key with invalid length".into(),
            ));
        }
        Ok(SecretBytes::from_slice(&decoded))
    }

    #[cfg(not(unix))]
    async fn wrap(&self, _plaintext: &SecretBytes, _aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        Err(CoreError::InvalidInput(
            "pkcs11_uds is only supported on Unix platforms".into(),
        ))
    }

    #[cfg(not(unix))]
    async fn unwrap(&self, _blob: &WrappedKeyBlob, _aad: &[u8]) -> Result<SecretBytes, CoreError> {
        Err(CoreError::InvalidInput(
            "pkcs11_uds is only supported on Unix platforms".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_effective_uid_from_linux_proc_status() {
        let sample = "Name:\ttirocryptd\nUid:\t1000\t1001\t1001\t1001\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid_from_proc_status(sample), Some(1001));
        assert_eq!(parse_effective_uid_from_proc_status("Name:\tfoo\n"), None);
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::UnixListener;

        struct TempSocketDir(PathBuf);
        impl TempSocketDir {
            fn new(mode: u32) -> Self {
                use std::sync::atomic::{AtomicU64, Ordering};
                static COUNTER: AtomicU64 = AtomicU64::new(0);
                let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
                let dir = std::env::temp_dir().join(format!(
                    "tc-p11-{}-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                    seq
                ));
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
                Self(dir)
            }
        }
        impl Drop for TempSocketDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn cfg_for(socket_path: PathBuf) -> Pkcs11UdsConfig {
            Pkcs11UdsConfig {
                socket_path: Some(socket_path),
                key_id: "hsm-v2".into(),
                previous_key_ids: vec!["hsm-v1".into()],
                timeout_secs: 5,
            }
        }

        #[tokio::test]
        async fn wrap_unwrap_round_trip_allowlist_and_redacted_debug() {
            let dir = TempSocketDir::new(0o700);
            let sock = dir.0.join("pkcs11.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let (r, mut w) = stream.split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap() == 0 {
                            return;
                        }
                        let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let resp = match req["op"].as_str() {
                            Some("wrap") => {
                                let pt = req["plaintext_b64"].as_str().unwrap();
                                let aad = req["aad_b64"].as_str().unwrap();
                                let kid = req["key_id"].as_str().unwrap();
                                let ct = STANDARD.encode(format!("{kid}|{aad}|{pt}").as_bytes());
                                serde_json::json!({
                                    "ok": true,
                                    "ciphertext_b64": ct,
                                    "key_id": kid,
                                    "mechanism": "aes-gcm"
                                })
                            }
                            Some("unwrap") => {
                                let ct = STANDARD
                                    .decode(req["ciphertext_b64"].as_str().unwrap())
                                    .unwrap();
                                let s = String::from_utf8(ct).unwrap();
                                let mut parts = s.splitn(3, '|');
                                let kid = parts.next().unwrap();
                                let aad = parts.next().unwrap();
                                let pt = parts.next().unwrap();
                                assert_eq!(kid, req["key_id"].as_str().unwrap());
                                assert_eq!(aad, req["aad_b64"].as_str().unwrap());
                                serde_json::json!({
                                    "ok": true,
                                    "plaintext_b64": pt
                                })
                            }
                            _ => serde_json::json!({ "ok": false, "error": "bad op" }),
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap();
                        out.push(b'\n');
                        let _ = w.write_all(&out).await;
                    });
                }
            });

            let wrapper = Pkcs11UdsWrapper::new(&cfg_for(sock)).unwrap();
            assert!(format!("{wrapper:?}").contains("Pkcs11UdsWrapper"));

            let rk = SecretBytes::from_slice(&[0x55u8; ROOT_KEY_LEN]);
            let aad = b"vault:v1:auto-seal-rk:pkcs11";
            let blob = wrapper.wrap(&rk, aad).await.unwrap();
            assert_eq!(blob.seal_type, "pkcs11_uds");
            assert_eq!(blob.key_id, "hsm-v2");
            assert_eq!(blob.mechanism, "aes-gcm");
            assert_eq!(wrapper.unwrap(&blob, aad).await.unwrap(), rk);

            // Allowlisted previous key_id works.
            let old_ct = format!(
                "hsm-v1|{}|{}",
                STANDARD.encode(aad),
                STANDARD.encode(rk.as_bytes())
            )
            .into_bytes();
            let old_blob = WrappedKeyBlob {
                seal_type: "pkcs11_uds".into(),
                key_id: "hsm-v1".into(),
                mechanism: "aes-gcm".into(),
                ciphertext: old_ct,
            };
            assert_eq!(wrapper.unwrap(&old_blob, aad).await.unwrap(), rk);

            // Unlisted key_id rejected without hitting helper.
            let mut unlisted = old_blob;
            unlisted.key_id = "other-key".into();
            assert!(matches!(
                wrapper.unwrap(&unlisted, aad).await,
                Err(CoreError::CryptoError(_))
            ));

            server.abort();
        }

        #[tokio::test]
        async fn rejects_insecure_socket_and_symlink_and_oversized_and_sanitizes_errors() {
            let dir = TempSocketDir::new(0o700);
            let sock = dir.0.join("pkcs11.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o644)).unwrap();

            let rk = SecretBytes::from_slice(&[0x33u8; ROOT_KEY_LEN]);
            let wrapper = Pkcs11UdsWrapper::new(&cfg_for(sock.clone())).unwrap();
            let err_perm = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(
                err_perm.contains("permissive"),
                "unexpected error: {err_perm}"
            );

            // Tighten socket and test symlink rejection.
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.0.join("link.sock");
            std::os::unix::fs::symlink(&sock, &link).unwrap();
            let link_wrapper = Pkcs11UdsWrapper::new(&cfg_for(link)).unwrap();
            let err_link = link_wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(err_link.contains("symlink"), "unexpected error: {err_link}");

            // Server sends error with secret value, then oversized frame.
            let server = tokio::spawn(async move {
                // First connection: error response containing sensitive text.
                let (mut s1, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s1.read(&mut buf).await;
                let msg = serde_json::json!({"ok": false, "error": "SECRET_HSM_PIN_12345"});
                let mut out = serde_json::to_vec(&msg).unwrap();
                out.push(b'\n');
                let _ = s1.write_all(&out).await;

                // Second connection: oversized frame (>64 KiB).
                let (mut s2, _) = listener.accept().await.unwrap();
                let _ = s2.read(&mut buf).await;
                let mut big = vec![b'a'; MAX_FRAME_BYTES + 128];
                big.push(b'\n');
                let _ = s2.write_all(&big).await;
            });

            let err_remote = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(!err_remote.contains("SECRET_HSM_PIN_12345"));
            assert!(err_remote.contains("rejected"));

            let err_big = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(err_big.contains("exceeded"), "unexpected error: {err_big}");

            server.abort();
        }

        #[tokio::test]
        async fn rejects_insecure_parent_directory() {
            let dir = TempSocketDir::new(0o755);
            let sock = dir.0.join("pkcs11.sock");
            let _listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

            let wrapper = Pkcs11UdsWrapper::new(&cfg_for(sock)).unwrap();
            let rk = SecretBytes::from_slice(&[0x77u8; ROOT_KEY_LEN]);
            let err = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(err.contains("parent directory"), "unexpected error: {err}");
        }

        #[tokio::test]
        async fn wrap_rejects_previous_or_unexpected_key_id_and_unwrap_rejects_wrong_type() {
            let dir = TempSocketDir::new(0o700);
            let sock = dir.0.join("pkcs11.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

            let server = tokio::spawn(async move {
                for returned_key in ["hsm-v1", "unexpected-key"] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let resp = serde_json::json!({
                        "ok": true,
                        "ciphertext_b64": STANDARD.encode(b"ct"),
                        "key_id": returned_key,
                        "mechanism": "aes-gcm"
                    });
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = stream.write_all(&out).await;
                }
            });

            let wrapper = Pkcs11UdsWrapper::new(&cfg_for(sock)).unwrap();
            let rk = SecretBytes::from_slice(&[0x88u8; ROOT_KEY_LEN]);

            assert!(matches!(
                wrapper.wrap(&rk, b"aad").await,
                Err(CoreError::CryptoError(_))
            ));
            assert!(matches!(
                wrapper.wrap(&rk, b"aad").await,
                Err(CoreError::CryptoError(_))
            ));

            let wrong_type = WrappedKeyBlob {
                seal_type: "http_kms".into(),
                key_id: "hsm-v2".into(),
                mechanism: "aes-gcm".into(),
                ciphertext: vec![1, 2, 3],
            };
            assert!(matches!(
                wrapper.unwrap(&wrong_type, b"aad").await,
                Err(CoreError::CryptoError(_))
            ));

            server.abort();
        }

        #[tokio::test]
        async fn rejects_regular_file_and_eof_before_newline() {
            let dir = TempSocketDir::new(0o700);
            let regular = dir.0.join("not-a-socket");
            std::fs::write(&regular, b"hello").unwrap();
            std::fs::set_permissions(&regular, std::fs::Permissions::from_mode(0o600)).unwrap();

            let rk = SecretBytes::from_slice(&[0x99u8; ROOT_KEY_LEN]);
            let file_wrapper = Pkcs11UdsWrapper::new(&cfg_for(regular)).unwrap();
            let err_file = file_wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
            assert!(
                err_file.contains("Unix domain socket"),
                "unexpected error: {err_file}"
            );

            let sock = dir.0.join("eof.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(br#"{"ok":true}"#).await;
                // Close without trailing '\n'.
            });

            let eof_wrapper = Pkcs11UdsWrapper::new(&cfg_for(sock)).unwrap();
            let err_eof = eof_wrapper.wrap(&rk, b"aad").await.unwrap_err();
            assert!(
                matches!(err_eof, CoreError::SealUnavailable(_)),
                "expected SealUnavailable for EOF, got: {err_eof:?}"
            );
            let err_eof = err_eof.to_string();
            assert!(
                err_eof.contains("closed connection"),
                "unexpected error: {err_eof}"
            );

            let missing_wrapper = Pkcs11UdsWrapper::new(&cfg_for(dir.0.join("missing.sock"))).unwrap();
            let err_missing = missing_wrapper.wrap(&rk, b"aad").await.unwrap_err();
            assert!(
                matches!(err_missing, CoreError::SealUnavailable(_)),
                "expected SealUnavailable for missing socket, got: {err_missing:?}"
            );

            server.abort();
        }
    }
}
