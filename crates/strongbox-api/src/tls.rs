//! Pure-Rust TLS 1.3 and mTLS server configuration (`rustls` + `ring`).

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use strongbox_core::{AuthRequest, CoreError};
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

/// Extracted leaf-certificate identity attributes passed to [`strongbox_core::Authenticator`].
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

fn load_certs(path: &PathBuf, label: &str) -> Result<Vec<CertificateDer<'static>>, CoreError> {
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

fn load_private_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>, CoreError> {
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
}
