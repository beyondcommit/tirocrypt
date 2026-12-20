//! Native HTTP/KMS [`RootKeyWrapper`] supporting `"generic"` and Vault/OpenBao `"transit"` profiles.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Certificate, Client, Identity, Response, Url};
use serde::{Deserialize, Serialize};
use vault_core::{CoreError, RootKeyWrapper, SecretBytes, WrappedKeyBlob};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{HttpKmsConfig, HttpKmsProfile, MAX_SEAL_TIMEOUT_SECS};

pub const SEAL_TYPE_HTTP_KMS: &str = "http_kms";
const ROOT_KEY_LEN: usize = 32;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const GENERIC_DEFAULT_MECHANISM: &str = "http-generic";
const TRANSIT_MECHANISM: &str = "vault-transit";
const MAX_PATH_SEGMENT_LEN: usize = 256;

/// Validates an HTTP/Transit path segment against `^[a-zA-Z0-9._-]+$` and forbids `..`.
pub(crate) fn is_valid_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_LEN
        && segment != "."
        && !segment.contains("..")
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates and normalizes an `http_kms` endpoint URL.
///
/// Returns `(normalized_endpoint_without_trailing_slash, is_plaintext_http)`.
pub(crate) fn validate_endpoint(endpoint: &str, allow_insecure_http: bool) -> Result<(String, bool), String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("seal.http_kms.endpoint is required when seal.type = \"http_kms\"".into());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("seal.http_kms.endpoint must not contain whitespace".into());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| "seal.http_kms.endpoint is not a valid URL".to_string())?;
    if !parsed.has_host() {
        return Err("seal.http_kms.endpoint must include a host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("seal.http_kms.endpoint must not embed credentials".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("seal.http_kms.endpoint must not contain query parameters or fragments".into());
    }

    let is_http = match parsed.scheme() {
        "https" => false,
        "http" if allow_insecure_http => true,
        "http" => {
            return Err(
                "seal.http_kms.endpoint must use https:// (set allow_insecure_http = true only for dev/test)"
                    .into(),
            );
        }
        _ => {
            return Err("seal.http_kms.endpoint scheme must be https (or http with allow_insecure_http = true)".into());
        }
    };

    Ok((parsed.as_str().trim_end_matches('/').to_string(), is_http))
}

/// Normalizes optional filesystem paths by treating empty or whitespace-only values as unset.
pub(crate) fn normalize_optional_path(path: Option<&std::path::Path>) -> Option<&std::path::Path> {
    path.filter(|p| !p.as_os_str().is_empty() && p.to_str().is_none_or(|s| !s.trim().is_empty()))
}

fn read_file_bytes(path: &std::path::Path, label: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path)
        .map_err(|e| format!("failed to read {label} '{}': {e}", path.display()))
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct GenericWrapRequest<'a> {
    plaintext_b64: String,
    aad_b64: String,
    #[zeroize(skip)]
    key_id: &'a str,
}

#[derive(Deserialize)]
struct GenericWrapResponse {
    ciphertext_b64: String,
    key_id: String,
    #[serde(default)]
    mechanism: Option<String>,
}

#[derive(Serialize)]
struct GenericUnwrapRequest<'a> {
    ciphertext_b64: String,
    aad_b64: String,
    key_id: &'a str,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct GenericUnwrapResponse {
    plaintext_b64: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct TransitEncryptRequest {
    plaintext: String,
    context: String,
}

#[derive(Deserialize)]
struct TransitEncryptResponse {
    data: TransitEncryptData,
}

#[derive(Deserialize)]
struct TransitEncryptData {
    ciphertext: String,
}

#[derive(Serialize)]
struct TransitDecryptRequest<'a> {
    ciphertext: &'a str,
    context: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TransitDecryptResponse {
    data: TransitDecryptData,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TransitDecryptData {
    plaintext: String,
}

/// HTTP/KMS-backed [`RootKeyWrapper`] supporting `"generic"` and `"transit"` profiles.
pub struct HttpKmsWrapper {
    client: Client,
    profile: HttpKmsProfile,
    endpoint: String,
    key_id: String,
    previous_key_ids: Vec<String>,
    mount: String,
    vault_namespace: Option<String>,
    token_file: Option<PathBuf>,
    static_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for HttpKmsWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKmsWrapper")
            .field("profile", &self.profile)
            .field("endpoint", &self.endpoint)
            .field("key_id", &self.key_id)
            .field("previous_key_ids", &self.previous_key_ids)
            .field("mount", &self.mount)
            .field("vault_namespace", &self.vault_namespace)
            .field("token_file", &self.token_file)
            .field(
                "static_token",
                &self.static_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HttpKmsWrapper {
    /// Constructs a validated [`HttpKmsWrapper`] from [`HttpKmsConfig`].
    pub fn new(cfg: &HttpKmsConfig) -> Result<Self, String> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (endpoint, is_insecure_http) =
            validate_endpoint(&cfg.endpoint, cfg.allow_insecure_http)?;
        if is_insecure_http {
            tracing::warn!(
                endpoint = %endpoint,
                "SECURITY WARNING: seal.http_kms is using plaintext http:// with allow_insecure_http = true. Root key wrapping requests and tokens are NOT encrypted in transit. Do NOT use in production."
            );
        }

        if !is_valid_path_segment(&cfg.key_id) {
            return Err(
                "seal.http_kms.key_id must match ^[a-zA-Z0-9._-]+$ without '..'".into(),
            );
        }
        for prev in &cfg.previous_key_ids {
            if !is_valid_path_segment(prev) {
                return Err(
                    "seal.http_kms.previous_key_ids entries must match ^[a-zA-Z0-9._-]+$ without '..'"
                        .into(),
                );
            }
        }
        if cfg.profile == HttpKmsProfile::Transit && !is_valid_path_segment(&cfg.mount) {
            return Err(
                "seal.http_kms.mount must match ^[a-zA-Z0-9._-]+$ without '..'".into(),
            );
        }
        if cfg.timeout_secs == 0 || cfg.timeout_secs > MAX_SEAL_TIMEOUT_SECS {
            return Err(format!(
                "seal.http_kms.timeout_secs must be between 1 and {MAX_SEAL_TIMEOUT_SECS}"
            ));
        }

        let vault_namespace = cfg
            .vault_namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ns) = &vault_namespace {
            if HeaderValue::from_str(ns).is_err() {
                return Err("seal.http_kms.vault_namespace contains invalid header characters".into());
            }
        }

        let mut builder = Client::builder()
            .use_rustls_tls()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(cfg.timeout_secs));

        if let Some(ca_path) = normalize_optional_path(cfg.ca_cert_path.as_deref()) {
            let ca_pem = read_file_bytes(ca_path, "seal.http_kms.ca_cert_path")?;
            let certs = Certificate::from_pem_bundle(&ca_pem).map_err(|e| {
                format!(
                    "failed to parse seal.http_kms.ca_cert_path '{}': {e}",
                    ca_path.display()
                )
            })?;
            if certs.is_empty() {
                return Err(format!(
                    "no certificates found in seal.http_kms.ca_cert_path '{}'",
                    ca_path.display()
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        match (
            normalize_optional_path(cfg.client_cert_path.as_deref()),
            normalize_optional_path(cfg.client_key_path.as_deref()),
        ) {
            (Some(cert_path), Some(key_path)) => {
                let mut combined =
                    Zeroizing::new(read_file_bytes(cert_path, "seal.http_kms.client_cert_path")?);
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                let key_bytes =
                    Zeroizing::new(read_file_bytes(key_path, "seal.http_kms.client_key_path")?);
                combined.extend_from_slice(&key_bytes);
                let identity = Identity::from_pem(&combined).map_err(|e| {
                    format!("failed to load seal.http_kms client mTLS identity: {e}")
                })?;
                builder = builder.identity(identity);
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "seal.http_kms.client_cert_path and client_key_path must both be set together"
                        .into(),
                );
            }
            (None, None) => {}
        }

        let client = builder
            .build()
            .map_err(|e| format!("failed to construct http_kms HTTP client: {e}"))?;

        let token_file =
            normalize_optional_path(cfg.token_file.as_deref()).map(std::path::Path::to_path_buf);
        let static_token = cfg
            .token
            .as_ref()
            .map(|t| Zeroizing::new(t.trim().to_string()))
            .filter(|t| !t.is_empty());

        Ok(Self {
            client,
            profile: cfg.profile,
            endpoint,
            key_id: cfg.key_id.clone(),
            previous_key_ids: cfg.previous_key_ids.clone(),
            mount: cfg.mount.clone(),
            vault_namespace,
            token_file,
            static_token,
        })
    }

    fn is_allowed_key_id(&self, key_id: &str) -> bool {
        self.key_id == key_id || self.previous_key_ids.iter().any(|k| k == key_id)
    }

    async fn load_token(&self) -> Result<Option<Zeroizing<String>>, CoreError> {
        if let Some(path) = self.token_file.clone() {
            let raw = tokio::task::spawn_blocking(move || {
                std::fs::read_to_string(path).map(Zeroizing::new)
            })
            .await
            .map_err(|_| CoreError::Internal("failed to read http_kms token file".into()))?
            .map_err(|_| CoreError::Internal("failed to read http_kms token file".into()))?;
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err(CoreError::Internal("http_kms token file is empty".into()));
            }
            return Ok(Some(trimmed));
        }
        Ok(self.static_token.clone())
    }

    fn apply_auth_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        token: Option<&Zeroizing<String>>,
    ) -> Result<reqwest::RequestBuilder, CoreError> {
        req = req.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        match self.profile {
            HttpKmsProfile::Generic => {
                if let Some(tok) = token {
                    let bearer = Zeroizing::new(format!("Bearer {}", tok.as_str()));
                    let mut val = HeaderValue::from_str(&bearer).map_err(|_| {
                        CoreError::Internal("http_kms bearer token contains invalid header characters".into())
                    })?;
                    val.set_sensitive(true);
                    req = req.header(AUTHORIZATION, val);
                }
            }
            HttpKmsProfile::Transit => {
                if let Some(tok) = token {
                    let mut val = HeaderValue::from_str(tok.as_str()).map_err(|_| {
                        CoreError::Internal("http_kms vault token contains invalid header characters".into())
                    })?;
                    val.set_sensitive(true);
                    req = req.header(HeaderName::from_static("x-vault-token"), val);
                }
                if let Some(ns) = &self.vault_namespace {
                    let val = HeaderValue::from_str(ns).map_err(|_| {
                        CoreError::Internal("http_kms vault_namespace contains invalid header characters".into())
                    })?;
                    req = req.header(HeaderName::from_static("x-vault-namespace"), val);
                }
            }
        }
        Ok(req)
    }

    async fn post_json_bounded(
        &self,
        op: &str,
        url: &str,
        mut body: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let token = self.load_token().await?;
        let req = self
            .apply_auth_headers(self.client.post(url), token.as_ref())?
            .body(std::mem::take(&mut *body));

        let resp = req.send().await.map_err(|err| {
            let kind = if err.is_timeout() {
                "timeout"
            } else if err.is_connect() {
                "connection error"
            } else {
                "transport error"
            };
            CoreError::SealUnavailable(format!("http_kms {op} failed: {kind}"))
        })?;

        let status = resp.status();
        if !status.is_success() {
            // Never echo the remote HTTP body because it may contain sensitive details.
            let msg = format!("http_kms {op} failed with HTTP {}", status.as_u16());
            return Err(
                if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    CoreError::SealUnavailable(msg)
                } else {
                    CoreError::Internal(msg)
                },
            );
        }

        read_bounded_body(op, resp).await
    }
}

async fn read_bounded_body(op: &str, mut resp: Response) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if let Some(len) = resp.content_length() {
        if len > MAX_RESPONSE_BYTES as u64 {
            return Err(CoreError::Internal(format!(
                "http_kms {op} response exceeded {MAX_RESPONSE_BYTES} byte limit"
            )));
        }
    }

    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        let kind = if err.is_timeout() {
            "timeout"
        } else {
            "read error"
        };
        CoreError::SealUnavailable(format!("http_kms {op} response {kind}"))
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(CoreError::Internal(format!(
                "http_kms {op} response exceeded {MAX_RESPONSE_BYTES} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

fn serialize_zeroizing<T: Serialize>(value: &T, op: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut buf = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *buf, value)
        .map_err(|_| CoreError::Internal(format!("failed to serialize http_kms {op} request")))?;
    Ok(buf)
}

fn decode_root_key_b64(encoded: &str) -> Result<SecretBytes, CoreError> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(encoded.trim())
            .map_err(|_| CoreError::CryptoError("http_kms unwrap returned invalid base64".into()))?,
    );
    if decoded.len() != ROOT_KEY_LEN {
        return Err(CoreError::CryptoError(
            "http_kms unwrap returned root key with invalid length".into(),
        ));
    }
    Ok(SecretBytes::from_slice(&decoded))
}

#[async_trait]
impl RootKeyWrapper for HttpKmsWrapper {
    fn seal_type(&self) -> &'static str {
        SEAL_TYPE_HTTP_KMS
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        if plaintext.len() != ROOT_KEY_LEN {
            return Err(CoreError::InvalidInput("root key must be 32 bytes".into()));
        }

        let plaintext_b64 = STANDARD.encode(plaintext.as_bytes());
        let aad_b64 = STANDARD.encode(aad);

        match self.profile {
            HttpKmsProfile::Generic => {
                let url = format!("{}/wrap", self.endpoint);
                let payload = GenericWrapRequest {
                    plaintext_b64,
                    aad_b64,
                    key_id: &self.key_id,
                };
                let body = serialize_zeroizing(&payload, "wrap")?;
                let resp_bytes = self.post_json_bounded("wrap", &url, body).await?;
                let parsed: GenericWrapResponse = serde_json::from_slice(&resp_bytes).map_err(
                    |_| CoreError::CryptoError("http_kms wrap returned invalid JSON".into()),
                )?;
                if parsed.key_id != self.key_id {
                    return Err(CoreError::CryptoError(
                        "http_kms wrap returned unexpected key_id".into(),
                    ));
                }
                let ciphertext = STANDARD.decode(parsed.ciphertext_b64.trim()).map_err(|_| {
                    CoreError::CryptoError("http_kms wrap returned invalid base64".into())
                })?;
                if ciphertext.is_empty() {
                    return Err(CoreError::CryptoError(
                        "http_kms wrap returned empty ciphertext".into(),
                    ));
                }
                let mechanism = parsed
                    .mechanism
                    .map(|m| m.trim().to_string())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| GENERIC_DEFAULT_MECHANISM.to_string());
                Ok(WrappedKeyBlob {
                    seal_type: SEAL_TYPE_HTTP_KMS.to_string(),
                    key_id: parsed.key_id,
                    mechanism,
                    ciphertext,
                })
            }
            HttpKmsProfile::Transit => {
                let url = format!("{}/v1/{}/encrypt/{}", self.endpoint, self.mount, self.key_id);
                let payload = TransitEncryptRequest {
                    plaintext: plaintext_b64,
                    context: aad_b64,
                };
                let body = serialize_zeroizing(&payload, "wrap")?;
                let resp_bytes = self.post_json_bounded("wrap", &url, body).await?;
                let parsed: TransitEncryptResponse = serde_json::from_slice(&resp_bytes).map_err(
                    |_| CoreError::CryptoError("http_kms transit encrypt returned invalid JSON".into()),
                )?;
                let ct = parsed.data.ciphertext;
                if ct.trim().is_empty() {
                    return Err(CoreError::CryptoError(
                        "http_kms transit encrypt returned empty ciphertext".into(),
                    ));
                }
                Ok(WrappedKeyBlob {
                    seal_type: SEAL_TYPE_HTTP_KMS.to_string(),
                    key_id: self.key_id.clone(),
                    mechanism: TRANSIT_MECHANISM.to_string(),
                    ciphertext: ct.into_bytes(),
                })
            }
        }
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        if blob.seal_type != SEAL_TYPE_HTTP_KMS {
            return Err(CoreError::CryptoError(
                "wrapped key blob seal_type does not match http_kms".into(),
            ));
        }
        if blob.ciphertext.is_empty() {
            return Err(CoreError::CryptoError(
                "wrapped key blob ciphertext is empty".into(),
            ));
        }
        if !is_valid_path_segment(&blob.key_id) || !self.is_allowed_key_id(&blob.key_id) {
            return Err(CoreError::CryptoError(
                "wrapped key blob key_id is not in configured allowlist".into(),
            ));
        }

        let aad_b64 = STANDARD.encode(aad);

        match self.profile {
            HttpKmsProfile::Generic => {
                let url = format!("{}/unwrap", self.endpoint);
                let payload = GenericUnwrapRequest {
                    ciphertext_b64: STANDARD.encode(&blob.ciphertext),
                    aad_b64,
                    key_id: &blob.key_id,
                };
                let body = serialize_zeroizing(&payload, "unwrap")?;
                let resp_bytes = self.post_json_bounded("unwrap", &url, body).await?;
                let parsed: GenericUnwrapResponse = serde_json::from_slice(&resp_bytes).map_err(
                    |_| CoreError::CryptoError("http_kms unwrap returned invalid JSON".into()),
                )?;
                decode_root_key_b64(&parsed.plaintext_b64)
            }
            HttpKmsProfile::Transit => {
                let ciphertext_str = std::str::from_utf8(&blob.ciphertext).map_err(|_| {
                    CoreError::CryptoError("transit wrapped ciphertext is not valid UTF-8".into())
                })?;
                let url = format!(
                    "{}/v1/{}/decrypt/{}",
                    self.endpoint, self.mount, blob.key_id
                );
                let payload = TransitDecryptRequest {
                    ciphertext: ciphertext_str,
                    context: aad_b64,
                };
                let body = serialize_zeroizing(&payload, "unwrap")?;
                let resp_bytes = self.post_json_bounded("unwrap", &url, body).await?;
                let parsed: TransitDecryptResponse = serde_json::from_slice(&resp_bytes).map_err(
                    |_| CoreError::CryptoError("http_kms transit decrypt returned invalid JSON".into()),
                )?;
                decode_root_key_b64(&parsed.data.plaintext)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    struct TempFile(PathBuf);
    impl TempFile {
        fn new(name: &str, contents: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "tirocrypt-http-kms-test-{}-{name}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn spawn_mock_server(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{addr}"), handle)
    }

    fn base_http_cfg(endpoint: String, profile: HttpKmsProfile) -> HttpKmsConfig {
        HttpKmsConfig {
            profile,
            endpoint,
            key_id: "root-v2".into(),
            previous_key_ids: vec!["root-v1".into()],
            mount: "transit".into(),
            vault_namespace: None,
            token_file: None,
            token: None,
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            timeout_secs: 5,
            allow_insecure_http: true,
        }
    }

    #[test]
    fn path_segment_and_https_validation_and_redacted_debug() {
        assert!(is_valid_path_segment("root-key_v1.2"));
        for bad in ["", ".", "..", "a..b", "a/b", "a?b", "a#b", "a b", "a\\b"] {
            assert!(!is_valid_path_segment(bad), "expected reject for '{bad}'");
        }

        let mut cfg = base_http_cfg("http://kms.internal:8443".into(), HttpKmsProfile::Generic);
        cfg.allow_insecure_http = false;
        cfg.token = Some(Zeroizing::new("super-secret-kms-token".into()));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-kms-token"));
        assert!(dbg.contains("[REDACTED]"));

        assert!(HttpKmsWrapper::new(&cfg).is_err());

        cfg.endpoint = "https://kms.internal:8443".into();
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();
        let wdbg = format!("{wrapper:?}");
        assert!(!wdbg.contains("super-secret-kms-token"));
        assert!(wdbg.contains("[REDACTED]"));

        cfg.endpoint = "https://kms.internal:8443?token=bad".into();
        assert!(HttpKmsWrapper::new(&cfg).is_err());
        cfg.endpoint = "https://kms.internal:8443".into();
        cfg.key_id = "../escape".into();
        assert!(HttpKmsWrapper::new(&cfg).is_err());
    }

    #[tokio::test]
    async fn generic_profile_round_trip_token_reload_allowlist_and_errors() {
        let seen_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let state = seen_tokens.clone();

        let router = Router::new()
            .route(
                "/wrap",
                post(
                    |State(tokens): State<Arc<Mutex<Vec<String>>>>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        tokens.lock().unwrap().push(auth);
                        let pt = body["plaintext_b64"].as_str().unwrap();
                        let aad = body["aad_b64"].as_str().unwrap();
                        let kid = body["key_id"].as_str().unwrap();
                        let ct = STANDARD.encode(format!("{kid}|{aad}|{pt}").as_bytes());
                        Json(serde_json::json!({
                            "ciphertext_b64": ct,
                            "key_id": kid,
                        }))
                    },
                ),
            )
            .route(
                "/unwrap",
                post(
                    |State(tokens): State<Arc<Mutex<Vec<String>>>>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        tokens.lock().unwrap().push(auth);
                        let ct = STANDARD
                            .decode(body["ciphertext_b64"].as_str().unwrap())
                            .unwrap();
                        let s = String::from_utf8(ct).unwrap();
                        let mut parts = s.splitn(3, '|');
                        let kid = parts.next().unwrap();
                        let aad = parts.next().unwrap();
                        let pt = parts.next().unwrap();
                        assert_eq!(kid, body["key_id"].as_str().unwrap());
                        assert_eq!(aad, body["aad_b64"].as_str().unwrap());
                        Json(serde_json::json!({ "plaintext_b64": pt }))
                    },
                ),
            )
            .with_state(state);

        let (endpoint, handle) = spawn_mock_server(router).await;
        let token_file = TempFile::new("generic-tok", "token-one\n");

        let mut cfg = base_http_cfg(endpoint, HttpKmsProfile::Generic);
        cfg.token_file = Some(token_file.0.clone());
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();

        let rk = SecretBytes::from_slice(&[0x42u8; ROOT_KEY_LEN]);
        let aad = b"vault:v1:auto-seal-rk:gen1";
        let blob = wrapper.wrap(&rk, aad).await.unwrap();
        assert_eq!(blob.seal_type, "http_kms");
        assert_eq!(blob.key_id, "root-v2");
        assert_eq!(blob.mechanism, "http-generic");

        // Rotate token file on disk without recreating wrapper.
        std::fs::write(&token_file.0, "token-two\n").unwrap();
        let recovered = wrapper.unwrap(&blob, aad).await.unwrap();
        assert_eq!(recovered, rk);

        let recorded = seen_tokens.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec!["Bearer token-one".to_string(), "Bearer token-two".to_string()]
        );

        // Listed previous key_id is accepted on unwrap.
        let old_blob_raw = WrappedKeyBlob {
            seal_type: "http_kms".into(),
            key_id: "root-v1".into(),
            mechanism: "http-generic".into(),
            ciphertext: format!(
                "root-v1|{}|{}",
                STANDARD.encode(aad),
                STANDARD.encode(rk.as_bytes())
            )
            .into_bytes(),
        };
        assert_eq!(wrapper.unwrap(&old_blob_raw, aad).await.unwrap(), rk);

        // Unlisted key_id is rejected before calling server.
        let mut unlisted = old_blob_raw;
        unlisted.key_id = "untrusted-key".into();
        assert!(matches!(
            wrapper.unwrap(&unlisted, aad).await,
            Err(CoreError::CryptoError(_))
        ));

        // Wrong seal_type rejected.
        let mut wrong_type = blob.clone();
        wrong_type.seal_type = "pkcs11_uds".into();
        assert!(matches!(
            wrapper.unwrap(&wrong_type, aad).await,
            Err(CoreError::CryptoError(_))
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn transit_profile_round_trip_and_namespace_header() {
        let router = Router::new()
            .route(
                "/v1/{mount}/encrypt/{key_id}",
                post(
                    |AxumPath((mount, key_id)): AxumPath<(String, String)>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(mount, "custom-transit");
                        assert_eq!(key_id, "root-v2");
                        assert_eq!(
                            headers.get("x-vault-token").and_then(|v| v.to_str().ok()),
                            Some("vault-tok")
                        );
                        assert_eq!(
                            headers
                                .get("x-vault-namespace")
                                .and_then(|v| v.to_str().ok()),
                            Some("admin/prod")
                        );
                        let pt = body["plaintext"].as_str().unwrap();
                        let ctx = body["context"].as_str().unwrap();
                        Json(serde_json::json!({
                            "data": { "ciphertext": format!("vault:v1:{key_id}:{ctx}:{pt}") }
                        }))
                    },
                ),
            )
            .route(
                "/v1/{mount}/decrypt/{key_id}",
                post(
                    |AxumPath((mount, key_id)): AxumPath<(String, String)>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(mount, "custom-transit");
                        assert_eq!(
                            headers.get("x-vault-token").and_then(|v| v.to_str().ok()),
                            Some("vault-tok")
                        );
                        let ct = body["ciphertext"].as_str().unwrap();
                        let mut parts = ct.splitn(5, ':');
                        assert_eq!(parts.next(), Some("vault"));
                        assert_eq!(parts.next(), Some("v1"));
                        assert_eq!(parts.next(), Some(key_id.as_str()));
                        assert_eq!(parts.next(), body["context"].as_str());
                        let pt = parts.next().unwrap();
                        Json(serde_json::json!({
                            "data": { "plaintext": pt }
                        }))
                    },
                ),
            );

        let (endpoint, handle) = spawn_mock_server(router).await;
        let mut cfg = base_http_cfg(endpoint, HttpKmsProfile::Transit);
        cfg.mount = "custom-transit".into();
        cfg.vault_namespace = Some("admin/prod".into());
        cfg.token = Some(Zeroizing::new("vault-tok".into()));
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();

        let rk = SecretBytes::from_slice(&[0xABu8; ROOT_KEY_LEN]);
        let aad = b"vault:v1:auto-seal-rk";
        let blob = wrapper.wrap(&rk, aad).await.unwrap();
        assert_eq!(blob.mechanism, "vault-transit");
        assert!(std::str::from_utf8(&blob.ciphertext)
            .unwrap()
            .starts_with("vault:v1:"));
        assert_eq!(wrapper.unwrap(&blob, aad).await.unwrap(), rk);

        handle.abort();
    }

    #[tokio::test]
    async fn oversized_response_and_http_500_are_rejected_and_sanitized() {
        let router = Router::new()
            .route(
                "/wrap",
                post(|| async {
                    let big = "a".repeat(MAX_RESPONSE_BYTES + 1024);
                    (StatusCode::OK, big)
                }),
            )
            .route(
                "/unwrap",
                post(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "INTERNAL_LEAK_SECRET_VALUE",
                    )
                }),
            );

        let (endpoint, handle) = spawn_mock_server(router).await;
        let cfg = base_http_cfg(endpoint, HttpKmsProfile::Generic);
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();

        let rk = SecretBytes::from_slice(&[0x11u8; ROOT_KEY_LEN]);
        let err_big = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
        assert!(err_big.contains("exceeded"), "unexpected error: {err_big}");

        let blob = WrappedKeyBlob {
            seal_type: "http_kms".into(),
            key_id: "root-v2".into(),
            mechanism: "http-generic".into(),
            ciphertext: vec![1, 2, 3],
        };
        let err_500 = wrapper.unwrap(&blob, b"aad").await.unwrap_err();
        assert!(
            matches!(err_500, CoreError::SealUnavailable(_)),
            "expected SealUnavailable, got: {err_500:?}"
        );
        let err_500 = err_500.to_string();
        assert!(err_500.contains("HTTP 500"), "unexpected error: {err_500}");
        assert!(!err_500.contains("INTERNAL_LEAK_SECRET_VALUE"));

        handle.abort();
    }

    #[tokio::test]
    async fn generic_wrap_rejects_previous_or_unexpected_key_id() {
        let router = Router::new().route(
            "/wrap",
            post(|Json(body): Json<serde_json::Value>| async move {
                let returned_key = match body["key_id"].as_str() {
                    Some("active-prev") => "root-v1",
                    _ => "unexpected-key",
                };
                Json(serde_json::json!({
                    "ciphertext_b64": STANDARD.encode(b"ct"),
                    "key_id": returned_key,
                }))
            }),
        );

        let (endpoint, handle) = spawn_mock_server(router).await;
        let rk = SecretBytes::from_slice(&[0x22u8; ROOT_KEY_LEN]);

        let mut cfg_prev = base_http_cfg(endpoint.clone(), HttpKmsProfile::Generic);
        cfg_prev.key_id = "active-prev".into();
        let wrapper_prev = HttpKmsWrapper::new(&cfg_prev).unwrap();
        assert!(matches!(
            wrapper_prev.wrap(&rk, b"aad").await,
            Err(CoreError::CryptoError(_))
        ));

        let mut cfg_other = base_http_cfg(endpoint, HttpKmsProfile::Generic);
        cfg_other.key_id = "active-other".into();
        let wrapper_other = HttpKmsWrapper::new(&cfg_other).unwrap();
        assert!(matches!(
            wrapper_other.wrap(&rk, b"aad").await,
            Err(CoreError::CryptoError(_))
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn transit_previous_key_ids_allowlist_accepts_listed_and_rejects_unlisted() {
        let router = Router::new().route(
            "/v1/{mount}/decrypt/{key_id}",
            post(
                |AxumPath((mount, key_id)): AxumPath<(String, String)>,
                 Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(mount, "transit");
                    assert_eq!(key_id, "root-v1");
                    let ct = body["ciphertext"].as_str().unwrap();
                    let pt = ct.strip_prefix("vault:v1:").unwrap();
                    Json(serde_json::json!({ "data": { "plaintext": pt } }))
                },
            ),
        );

        let (endpoint, handle) = spawn_mock_server(router).await;
        let cfg = base_http_cfg(endpoint, HttpKmsProfile::Transit);
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();
        let rk = SecretBytes::from_slice(&[0x33u8; ROOT_KEY_LEN]);

        let listed_blob = WrappedKeyBlob {
            seal_type: "http_kms".into(),
            key_id: "root-v1".into(),
            mechanism: "vault-transit".into(),
            ciphertext: format!("vault:v1:{}", STANDARD.encode(rk.as_bytes())).into_bytes(),
        };
        assert_eq!(wrapper.unwrap(&listed_blob, b"aad").await.unwrap(), rk);

        let mut unlisted = listed_blob;
        unlisted.key_id = "root-unlisted".into();
        assert!(matches!(
            wrapper.unwrap(&unlisted, b"aad").await,
            Err(CoreError::CryptoError(_))
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn streaming_response_without_content_length_and_redirects_are_rejected() {
        use tokio::io::AsyncWriteExt;

        // Raw TCP responder emitting chunked transfer encoding (no Content-Length) > 64 KiB,
        // plus a 302 redirect endpoint.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let n = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf)
                        .await
                        .unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    if req.starts_with("POST /wrap ") {
                        let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(header.as_bytes()).await;
                        let chunk = vec![b'x'; 8 * 1024];
                        let chunk_hdr = format!("{:x}\r\n", chunk.len());
                        for _ in 0..9 {
                            let _ = sock.write_all(chunk_hdr.as_bytes()).await;
                            let _ = sock.write_all(&chunk).await;
                            let _ = sock.write_all(b"\r\n").await;
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    } else if req.starts_with("POST /unwrap ") {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cfg = base_http_cfg(format!("http://{addr}"), HttpKmsProfile::Generic);
        let wrapper = HttpKmsWrapper::new(&cfg).unwrap();
        let rk = SecretBytes::from_slice(&[0x44u8; ROOT_KEY_LEN]);

        let err_chunked = wrapper.wrap(&rk, b"aad").await.unwrap_err().to_string();
        assert!(
            err_chunked.contains("exceeded"),
            "unexpected error: {err_chunked}"
        );

        let blob = WrappedKeyBlob {
            seal_type: "http_kms".into(),
            key_id: "root-v2".into(),
            mechanism: "http-generic".into(),
            ciphertext: vec![1, 2, 3],
        };
        let err_redirect = wrapper.unwrap(&blob, b"aad").await.unwrap_err();
        assert!(
            matches!(err_redirect, CoreError::Internal(_)),
            "expected Internal for HTTP 302, got: {err_redirect:?}"
        );
        let err_redirect = err_redirect.to_string();
        assert!(
            err_redirect.contains("HTTP 302"),
            "unexpected error: {err_redirect}"
        );

        server.abort();
    }
}
