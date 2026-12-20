//! Pure-Rust TLS 1.3 and mTLS server configuration (`rustls` + `ring`).

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use vault_core::{AuthRequest, CoreError};
use vault_service::VaultMetrics;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

/// TLS 1.3 / mTLS listener configuration.
#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub client_ca_path: Option<PathBuf>,
    pub require_client_cert: bool,
}

/// Extracted leaf-certificate identity attributes passed to [`vault_core::Authenticator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerIdentities {
    pub san_uris: Vec<String>,
    pub dns_names: Vec<String>,
    pub common_name: Option<String>,
}

impl PeerIdentities {
    /// Copies extracted certificate identities into an [`AuthRequest`].
    pub fn apply_to_auth_request(&self, req: &mut AuthRequest) {
        req.mtls_san_uris.extend(self.san_uris.iter().cloned());
        req.mtls_dns_names.extend(self.dns_names.iter().cloned());
        if req.mtls_cn.is_none() {
            req.mtls_cn.clone_from(&self.common_name);
        }
    }
}

/// Hot-reloadable TLS certificate resolver backed by `rustls` + `ring`.
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    metrics: Option<Arc<VaultMetrics>>,
    current: RwLock<Arc<CertifiedKey>>,
    last_mtimes: RwLock<(Option<SystemTime>, Option<SystemTime>)>,
}

impl std::fmt::Debug for ReloadableCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableCertResolver")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .finish()
    }
}

impl ReloadableCertResolver {
    /// Loads the initial certificate chain and private key from disk.
    pub fn load(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        metrics: Option<Arc<VaultMetrics>>,
    ) -> Result<Self, CoreError> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let mtimes = (file_mtime(&cert_path), file_mtime(&key_path));
        let certified_key = load_certified_key(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            metrics,
            current: RwLock::new(Arc::new(certified_key)),
            last_mtimes: RwLock::new(mtimes),
        })
    }

    /// Returns the currently active [`CertifiedKey`].
    pub fn current_cert_key(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Reloads the certificate chain and private key from disk.
    ///
    /// On read, parse, or key-match failure, the previously loaded valid
    /// [`CertifiedKey`] remains active, the error is logged, and
    /// `<metric_prefix>_tls_reloads_total{outcome="error"}` is incremented.
    pub fn reload(&self) -> Result<bool, CoreError> {
        let mtimes = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        match load_certified_key(&self.cert_path, &self.key_path) {
            Ok(new_key) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(new_key);
                *self.last_mtimes.write().unwrap_or_else(|e| e.into_inner()) = mtimes;
                if let Some(metrics) = &self.metrics {
                    metrics.record_tls_reload(true);
                }
                tracing::info!("reloaded TLS certificate and private key");
                Ok(true)
            }
            Err(err) => {
                if let Some(metrics) = &self.metrics {
                    metrics.record_tls_reload(false);
                }
                tracing::error!(
                    error = %err,
                    "failed to reload TLS certificate/key; retaining previous valid certificate"
                );
                Err(err)
            }
        }
    }

    /// Reloads only if either file's modification time has changed since the last successful load.
    pub fn reload_if_modified(&self) -> Result<bool, CoreError> {
        let current_mtimes = (file_mtime(&self.cert_path), file_mtime(&self.key_path));
        let last_mtimes = *self.last_mtimes.read().unwrap_or_else(|e| e.into_inner());
        if current_mtimes == last_mtimes {
            return Ok(false);
        }
        self.reload()
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current_cert_key())
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey, CoreError> {
    let certs = load_certs(cert_path, "TLS certificate chain")?;
    let key = load_private_key(key_path)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| CoreError::InvalidInput(format!("invalid TLS private key: {e}")))?;
    let certified_key = CertifiedKey::new(certs, signing_key);
    certified_key.keys_match().map_err(|e| {
        CoreError::InvalidInput(format!("TLS certificate and private key do not match: {e}"))
    })?;
    Ok(certified_key)
}

fn build_server_config_builder(
    cfg: &TlsConfig,
    provider: Arc<CryptoProvider>,
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>, CoreError> {
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Internal(format!("failed to configure TLS 1.3: {e}")))?;

    let builder = match &cfg.client_ca_path {
        Some(ca_path) => {
            let ca_certs = load_certs(ca_path, "client CA bundle")?;
            let mut roots = RootCertStore::empty();
            for cert in ca_certs {
                roots
                    .add(cert)
                    .map_err(|e| CoreError::InvalidInput(format!("invalid client CA cert: {e}")))?;
            }
            if roots.is_empty() {
                return Err(CoreError::InvalidInput(
                    "client CA bundle contained no valid certificates".into(),
                ));
            }
            let verifier_builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            let verifier_builder = if cfg.require_client_cert {
                verifier_builder
            } else {
                verifier_builder.allow_unauthenticated()
            };
            let verifier = verifier_builder.build().map_err(|e| {
                CoreError::InvalidInput(format!("failed to build client cert verifier: {e}"))
            })?;
            builder.with_client_cert_verifier(verifier)
        }
        None if cfg.require_client_cert => {
            return Err(CoreError::InvalidInput(
                "require_client_cert requires client_ca_path to be configured".into(),
            ));
        }
        None => builder.with_no_client_auth(),
    };

    Ok(builder)
}

/// Builds a TLS 1.3-only `rustls::ServerConfig` backed by a [`ReloadableCertResolver`].
pub fn build_reloadable_server_config(
    cfg: &TlsConfig,
    resolver: Arc<ReloadableCertResolver>,
) -> Result<rustls::ServerConfig, CoreError> {
    // Intentionally use the pure-Rust `ring` provider to avoid C++/aws-lc-rs and OpenSSL deps.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = build_server_config_builder(cfg, provider)?;
    Ok(builder.with_cert_resolver(resolver))
}

fn load_certs(path: &Path, label: &str) -> Result<Vec<CertificateDer<'static>>, CoreError> {
    let bytes = std::fs::read(path)
        .map_err(|e| CoreError::InvalidInput(format!("failed to read {label}: {e}")))?;
    let mut reader = Cursor::new(bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CoreError::InvalidInput(format!("failed to parse {label}: {e}")))?;
    if certs.is_empty() {
        return Err(CoreError::InvalidInput(format!(
            "no PEM certificates found in {label}"
        )));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, CoreError> {
    let bytes = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| CoreError::InvalidInput(format!("failed to read TLS private key: {e}")))?,
    );
    let mut reader = Cursor::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| CoreError::InvalidInput(format!("failed to parse TLS private key: {e}")))?
        .ok_or_else(|| CoreError::InvalidInput("no private key found in TLS key file".into()))
}

/// Builds a TLS 1.3-only `rustls::ServerConfig` using an explicit `ring` crypto provider.
pub fn build_server_config(cfg: &TlsConfig) -> Result<rustls::ServerConfig, CoreError> {
    // Intentionally use the pure-Rust `ring` provider to avoid C++/aws-lc-rs and OpenSSL deps.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs = load_certs(&cfg.cert_path, "TLS certificate chain")?;
    let key = load_private_key(&cfg.key_path)?;
    let builder = build_server_config_builder(cfg, provider)?;
    builder
        .with_single_cert(certs, key)
        .map_err(|e| CoreError::InvalidInput(format!("invalid TLS certificate or key: {e}")))
}

/// Builds an [`axum_server::tls_rustls::RustlsConfig`] backed by [`build_server_config`].
pub fn build_axum_tls_config(
    cfg: &TlsConfig,
) -> Result<axum_server::tls_rustls::RustlsConfig, CoreError> {
    let server_config = Arc::new(build_server_config(cfg)?);
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        server_config,
    ))
}

/// Extracts SAN URIs, DNS SANs, and Subject CN from the leaf certificate only.
///
/// Returns [`PeerIdentities::default`] when `der_certs` is empty or the leaf
/// certificate cannot be parsed.
pub fn extract_peer_identities(der_certs: &[CertificateDer<'_>]) -> PeerIdentities {
    let Some(leaf) = der_certs.first() else {
        return PeerIdentities::default();
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return PeerIdentities::default();
    };

    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);

    let mut san_uris = Vec::new();
    let mut dns_names = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::URI(uri) => san_uris.push((*uri).to_string()),
                GeneralName::DNSName(dns) => dns_names.push((*dns).to_string()),
                _ => {}
            }
        }
    }

    PeerIdentities {
        san_uris,
        dns_names,
        common_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use vault_core::SealState;
    use uuid::Uuid;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("vault-tls-test-{}", Uuid::now_v7()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn generate_self_signed_cert(cert_path: &Path, key_path: &Path, cn: &str) {
        let subj = format!("/CN={cn}");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
            ])
            .arg(key_path)
            .arg("-out")
            .arg(cert_path)
            .args(["-days", "1", "-subj", &subj])
            .output()
            .expect("run openssl to generate ephemeral test cert");
        assert!(
            status.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[test]
    fn extract_peer_identities_handles_empty_and_malformed_der() {
        assert_eq!(extract_peer_identities(&[]), PeerIdentities::default());
        let garbage = CertificateDer::from(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            extract_peer_identities(&[garbage]),
            PeerIdentities::default()
        );
    }

    #[test]
    fn build_server_config_rejects_missing_client_ca_when_required() {
        let cfg = TlsConfig {
            cert_path: PathBuf::from("/nonexistent/cert.pem"),
            key_path: PathBuf::from("/nonexistent/key.pem"),
            client_ca_path: None,
            require_client_cert: true,
        };
        assert!(build_server_config(&cfg).is_err());
    }

    #[test]
    fn reloadable_cert_resolver_preserves_valid_cert_on_corrupt_or_mismatched_reload() {
        let tmp = TempDir::new();
        let cert_path = tmp.0.join("server.crt");
        let key_path = tmp.0.join("server.key");
        let alt_cert_path = tmp.0.join("alt.crt");
        let alt_key_path = tmp.0.join("alt.key");

        generate_self_signed_cert(&cert_path, &key_path, "initial.vault.local");
        generate_self_signed_cert(&alt_cert_path, &alt_key_path, "rotated.vault.local");

        let metrics = Arc::new(VaultMetrics::new());
        let resolver = Arc::new(
            ReloadableCertResolver::load(&cert_path, &key_path, Some(metrics.clone()))
                .expect("load initial valid cert"),
        );
        let initial_leaf = resolver.current_cert_key().cert[0].as_ref().to_vec();

        // Reloadable server config builds cleanly.
        let tls_cfg = TlsConfig {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            client_ca_path: None,
            require_client_cert: false,
        };
        assert!(build_reloadable_server_config(&tls_cfg, resolver.clone()).is_ok());

        // Overwrite cert with corrupt PEM bytes -> reload returns Err, keeps previous cert, increments error counter.
        std::fs::write(&cert_path, b"not a valid pem certificate").unwrap();
        assert!(resolver.reload().is_err());
        assert_eq!(
            resolver.current_cert_key().cert[0].as_ref(),
            initial_leaf.as_slice()
        );
        let rendered = metrics.render_prometheus(SealState::Unsealed);
        assert!(rendered.contains(&format!(
            "{}_tls_reloads_total{{outcome=\"error\"}} 1",
            vault_core::brand::METRIC_PREFIX
        )));

        // Overwrite with mismatched cert (alt cert + initial key) -> reload fails and keeps initial cert.
        std::fs::copy(&alt_cert_path, &cert_path).unwrap();
        assert!(resolver.reload().is_err());
        assert_eq!(
            resolver.current_cert_key().cert[0].as_ref(),
            initial_leaf.as_slice()
        );
        let rendered = metrics.render_prometheus(SealState::Unsealed);
        assert!(rendered.contains(&format!(
            "{}_tls_reloads_total{{outcome=\"error\"}} 2",
            vault_core::brand::METRIC_PREFIX
        )));

        // Overwrite with matching rotated cert+key -> reload succeeds and swaps active cert.
        std::fs::copy(&alt_key_path, &key_path).unwrap();
        assert!(resolver.reload().unwrap());
        let rotated_leaf = resolver.current_cert_key().cert[0].as_ref().to_vec();
        assert_ne!(rotated_leaf, initial_leaf);
        let rendered = metrics.render_prometheus(SealState::Unsealed);
        assert!(rendered.contains(&format!(
            "{}_tls_reloads_total{{outcome=\"ok\"}} 1",
            vault_core::brand::METRIC_PREFIX
        )));

        // Unchanged files -> reload_if_modified returns Ok(false).
        assert!(!resolver.reload_if_modified().unwrap());

        // Replacing files with a new pair triggers reload_if_modified -> Ok(true).
        let third_cert = tmp.0.join("third.crt");
        let third_key = tmp.0.join("third.key");
        generate_self_signed_cert(&third_cert, &third_key, "third.vault.local");
        // Ensure mtime advances on filesystems with coarse timestamp resolution.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::copy(&third_cert, &cert_path).unwrap();
        std::fs::copy(&third_key, &key_path).unwrap();
        assert!(resolver.reload_if_modified().unwrap());
        assert_ne!(resolver.current_cert_key().cert[0].as_ref(), rotated_leaf.as_slice());
    }
}
