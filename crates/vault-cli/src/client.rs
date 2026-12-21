use std::path::Path;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Certificate, Client, Identity, Method, Response, StatusCode};
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct ClientConfig {
    pub base_url: String,
    pub token: Option<Zeroizing<String>>,
    pub ca_cert_path: Option<std::path::PathBuf>,
    pub client_cert_path: Option<std::path::PathBuf>,
    pub client_key_path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_path", &self.ca_cert_path)
            .field("client_cert_path", &self.client_cert_path)
            .field("client_key_path", &self.client_key_path)
            .finish()
    }
}

pub struct VaultClient {
    http: Client,
    base_url: String,
    token: Option<Zeroizing<String>>,
}

impl VaultClient {
    pub fn new(cfg: ClientConfig) -> Result<Self, String> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = Client::builder().use_rustls_tls();

        if let Some(ca_path) = &cfg.ca_cert_path {
            let ca_pem = std::fs::read(ca_path)
                .map_err(|e| format!("failed to read CA cert '{}': {e}", ca_path.display()))?;
            let certs = Certificate::from_pem_bundle(&ca_pem)
                .map_err(|e| format!("failed to parse CA cert '{}': {e}", ca_path.display()))?;
            if certs.is_empty() {
                return Err(format!("no certificates found in '{}'", ca_path.display()));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        match (&cfg.client_cert_path, &cfg.client_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let mut combined = Zeroizing::new(read_file_bytes(cert_path, "client cert")?);
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                let key_bytes = Zeroizing::new(read_file_bytes(key_path, "client key")?);
                combined.extend_from_slice(&key_bytes);
                let identity = Identity::from_pem(&combined)
                    .map_err(|e| format!("failed to load client mTLS identity: {e}"))?;
                builder = builder.identity(identity);
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "--client-cert and --client-key must both be provided together".into(),
                );
            }
            (None, None) => {}
        }

        let http = builder
            .build()
            .map_err(|e| format!("failed to construct HTTP client: {e}"))?;

        Ok(Self {
            http,
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            token: cfg.token,
        })
    }

    pub async fn get(&self, path: &str) -> Result<Value, String> {
        self.request_json(Method::GET, path, Option::<&Value>::None, false)
            .await
    }

    pub async fn get_allow_503(&self, path: &str) -> Result<(StatusCode, Value), String> {
        let resp = self.send(Method::GET, path, Option::<&Value>::None, false).await?;
        let status = resp.status();
        let text = read_body_text(resp).await?;
        if status.is_success() || status == StatusCode::SERVICE_UNAVAILABLE {
            let body = parse_json_text(&text)?;
            Ok((status, body))
        } else {
            Err(format_api_error_text(status, &text))
        }
    }

    pub async fn post_json<B: Serialize>(&self, path: &str, body: &B, auth: bool) -> Result<Value, String> {
        self.request_json(Method::POST, path, Some(body), auth).await
    }

    pub async fn post_empty(&self, path: &str, auth: bool) -> Result<Value, String> {
        self.request_json(Method::POST, path, Option::<&Value>::None, auth)
            .await
    }

    pub async fn patch_json<B: Serialize>(&self, path: &str, body: &B) -> Result<Value, String> {
        self.request_json(Method::PATCH, path, Some(body), true).await
    }

    pub async fn put_json<B: Serialize>(&self, path: &str, body: &B) -> Result<Value, String> {
        self.request_json(Method::PUT, path, Some(body), true).await
    }

    pub async fn delete(&self, path: &str) -> Result<Option<Value>, String> {
        let resp = self
            .send(Method::DELETE, path, Option::<&Value>::None, true)
            .await?;
        let status = resp.status();
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let text = read_body_text(resp).await?;
        if status.is_success() {
            Ok(Some(parse_json_text(&text)?))
        } else {
            Err(format_api_error_text(status, &text))
        }
    }

    /// GET a resource, returning `None` only for HTTP 404.
    pub async fn get_optional(&self, path: &str) -> Result<Option<Value>, String> {
        let resp = self
            .send(Method::GET, path, Option::<&Value>::None, true)
            .await?;
        let status = resp.status();
        let text = read_body_text(resp).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status.is_success() {
            parse_json_text(&text).map(Some)
        } else {
            Err(format_api_error_text(status, &text))
        }
    }

    pub async fn get_with_query(
        &self,
        path: &str,
        query: &[(String, String)],
        auth: bool,
    ) -> Result<Value, String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(Method::GET, &url).query(query);
        if auth {
            if let Some(tok) = &self.token {
                req = req.header(AUTHORIZATION, format!("Bearer {}", tok.as_str()));
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("request to {path} failed: {e}"))?;
        let status = resp.status();
        let text = read_body_text(resp).await?;
        if status.is_success() {
            parse_json_text(&text)
        } else {
            Err(format_api_error_text(status, &text))
        }
    }

    async fn request_json<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        auth: bool,
    ) -> Result<Value, String> {
        let resp = self.send(method, path, body, auth).await?;
        let status = resp.status();
        let text = read_body_text(resp).await?;
        if status.is_success() {
            parse_json_text(&text)
        } else {
            Err(format_api_error_text(status, &text))
        }
    }

    async fn send<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        auth: bool,
    ) -> Result<Response, String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url);
        if auth {
            if let Some(tok) = &self.token {
                req = req.header(AUTHORIZATION, format!("Bearer {}", tok.as_str()));
            }
        }
        if let Some(payload) = body {
            req = req.header(CONTENT_TYPE, "application/json").json(payload);
        }
        req.send()
            .await
            .map_err(|e| format!("request to {path} failed: {e}"))
    }
}

fn read_file_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("failed to read {label} '{}': {e}", path.display()))
}

async fn read_body_text(resp: Response) -> Result<String, String> {
    resp.text()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))
}

fn parse_json_text(text: &str) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(text).map_err(|e| format!("failed to parse JSON response: {e}"))
}

fn format_api_error_text(status: StatusCode, text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return format!("server error ({status})");
    }
    if let Ok(body) = serde_json::from_str::<Value>(trimmed) {
        return format_api_error(status, &body);
    }
    const MAX_SNIPPET_CHARS: usize = 200;
    let snippet: String = trimmed.chars().take(MAX_SNIPPET_CHARS).collect();
    if trimmed.chars().count() > MAX_SNIPPET_CHARS {
        format!("server error ({status}): {snippet}...")
    } else {
        format!("server error ({status}): {snippet}")
    }
}

fn format_api_error(status: StatusCode, body: &Value) -> String {
    let nested = body.get("error").and_then(|e| {
        e.get("code")
            .and_then(|v| v.as_str())
            .zip(e.get("message").and_then(|v| v.as_str()))
    });
    if let Some((code, msg)) = nested {
        return format!("server error ({status}): [{code}] {msg}");
    }
    if let (Some(code), Some(msg)) = (
        body.get("code").and_then(|v| v.as_str()),
        body.get("message").and_then(|v| v.as_str()),
    ) {
        return format!("server error ({status}): [{code}] {msg}");
    }
    format!("server returned {status}: {body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_debug_redacts_token() {
        let cfg = ClientConfig {
            base_url: "https://vault.example".into(),
            token: Some(Zeroizing::new(format!(
                "{}super_secret",
                vault_core::brand::TOKEN_PREFIX
            ))),
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("super_secret"));
    }

    #[test]
    fn format_api_error_handles_nested_envelope_and_plain_text() {
        let envelope = r#"{"error":{"code":"PERMISSION_DENIED","message":"permission denied"}}"#;
        assert_eq!(
            format_api_error_text(StatusCode::FORBIDDEN, envelope),
            "server error (403 Forbidden): [PERMISSION_DENIED] permission denied"
        );
        assert_eq!(
            format_api_error_text(StatusCode::PAYLOAD_TOO_LARGE, "length limit exceeded"),
            "server error (413 Payload Too Large): length limit exceeded"
        );
        assert_eq!(
            format_api_error_text(StatusCode::BAD_REQUEST, "   "),
            "server error (400 Bad Request)"
        );
    }
}
