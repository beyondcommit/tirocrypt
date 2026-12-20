use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vault_api::RateLimitConfig;
use vault_audit::CompositeMode;
use vault_auth::{MtlsRule, OidcIssuerConfig};
use vault_core::brand;
use vault_core::types::{
    DEFAULT_CACHE_TTL_SECS, DEFAULT_DELETION_GRACE_SECS, DEFAULT_MAX_BATCH_SIZE,
    DEFAULT_MIN_ROTATION_INTERVAL_SECS, DEFAULT_SERVER_MAX_PAYLOAD_BYTES,
    DEFAULT_TOKEN_MAX_TTL_SECS, MAX_DELETION_GRACE_SECS, MIN_DELETION_GRACE_SECS,
};
use vault_service::{
    ServiceConfig, DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS, DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_SCHEDULER_POLL_SECS,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub server: ServerSettings,
    pub tls: TlsSettings,
    pub storage: StorageConfig,
    pub audit: AuditConfig,
    pub auth: AuthConfig,
    pub service: ServiceSettings,
    pub rate_limit: RateLimitSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSettings {
    pub node_id: String,
    pub rest_listen_addr: SocketAddr,
    pub grpc_listen_addr: SocketAddr,
    pub trusted_proxies: Vec<String>,
    pub cors_allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub max_concurrency: usize,
    pub metrics_enabled: bool,
    pub metrics_listen_addr: Option<SocketAddr>,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            node_id: "node-1".to_string(),
            rest_listen_addr: SocketAddr::from(([127, 0, 0, 1], 8200)),
            grpc_listen_addr: SocketAddr::from(([127, 0, 0, 1], 8201)),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
            max_body_bytes: 10 * 1024 * 1024,
            max_concurrency: 1024,
            metrics_enabled: true,
            metrics_listen_addr: None,
        }
    }
}

pub const DEFAULT_TLS_RELOAD_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsSettings {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
    pub require_client_cert: bool,
    pub reload_interval_secs: u64,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            client_ca_path: None,
            require_client_cert: false,
            reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub requests_per_sec: u32,
    pub burst: u32,
    pub unseal_requests_per_sec: u32,
    pub unseal_burst: u32,
    pub max_tracked_ips: usize,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_sec: 500,
            burst: 1000,
            unseal_requests_per_sec: 2,
            unseal_burst: 10,
            max_tracked_ips: 16384,
        }
    }
}

impl RateLimitSettings {
    pub fn to_rate_limit_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            enabled: self.enabled,
            requests_per_sec: self.requests_per_sec,
            burst: self.burst,
            unseal_requests_per_sec: self.unseal_requests_per_sec,
            unseal_burst: self.unseal_burst,
            max_tracked_ips: self.max_tracked_ips,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackendKind {
    Memory,
    #[default]
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub backend: StorageBackendKind,
    pub database_url: Option<String>,
    pub max_connections: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: StorageBackendKind::Sqlite,
            database_url: Some(brand::DEFAULT_SQLITE_URL.to_string()),
            max_connections: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuditFailureMode {
    #[default]
    AllMustSucceed,
    AtLeastOneRequired,
}

impl From<AuditFailureMode> for CompositeMode {
    fn from(value: AuditFailureMode) -> Self {
        match value {
            AuditFailureMode::AllMustSucceed => CompositeMode::AllMustSucceed,
            AuditFailureMode::AtLeastOneRequired => CompositeMode::AtLeastOneRequired,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub mode: AuditFailureMode,
    pub json_file: JsonFileAuditConfig,
    pub stdout: StdoutAuditConfig,
    pub postgres: PostgresAuditConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct JsonFileAuditConfig {
    pub enabled: bool,
    pub path: PathBuf,
    pub fsync: bool,
}

impl Default for JsonFileAuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(brand::DEFAULT_AUDIT_LOG_PATH),
            fsync: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StdoutAuditConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PostgresAuditConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub mtls: MtlsAuthConfig,
    pub oidc: OidcAuthConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MtlsAuthConfig {
    pub enabled: bool,
    pub rules: Vec<MtlsRule>,
}

impl MtlsAuthConfig {
    pub fn is_active(&self) -> bool {
        self.enabled || !self.rules.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcAuthConfig {
    pub issuers: Vec<OidcIssuerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceSettings {
    pub server_max_payload_bytes: usize,
    pub max_batch_size: usize,
    pub token_max_ttl_secs: u64,
    pub bootstrap_token_ttl_secs: u64,
    pub min_deletion_grace_secs: u64,
    pub max_deletion_grace_secs: u64,
    pub default_deletion_grace_secs: u64,
    pub min_rotation_interval_secs: u64,
    pub cache_ttl_secs: u64,
    pub cache_max_entries: usize,
    pub scheduler_poll_secs: u64,
    pub enable_scheduler: bool,
}

impl Default for ServiceSettings {
    fn default() -> Self {
        Self {
            server_max_payload_bytes: DEFAULT_SERVER_MAX_PAYLOAD_BYTES,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            token_max_ttl_secs: DEFAULT_TOKEN_MAX_TTL_SECS,
            bootstrap_token_ttl_secs: DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS,
            min_deletion_grace_secs: MIN_DELETION_GRACE_SECS,
            max_deletion_grace_secs: MAX_DELETION_GRACE_SECS,
            default_deletion_grace_secs: DEFAULT_DELETION_GRACE_SECS,
            min_rotation_interval_secs: DEFAULT_MIN_ROTATION_INTERVAL_SECS,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            scheduler_poll_secs: DEFAULT_SCHEDULER_POLL_SECS,
            enable_scheduler: true,
        }
    }
}

pub(crate) fn parse_bool_env(key: &str, val: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean in {key}: '{val}'")),
    }
}

impl ServerConfig {
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("failed to parse TOML config: {e}"))
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config file '{}': {e}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), String> {
        self.apply_env_overrides_with(|key| std::env::var(key).ok())
    }

    pub fn apply_env_overrides_with<F>(&mut self, get_env: F) -> Result<(), String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |suffix: &str| get_env(&brand::env_var(suffix));
        if let Some(val) = get("NODE_ID") {
            self.server.node_id = val;
        }
        if let Some(val) = get("REST_LISTEN_ADDR") {
            let key = brand::env_var("REST_LISTEN_ADDR");
            self.server.rest_listen_addr = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("GRPC_LISTEN_ADDR") {
            let key = brand::env_var("GRPC_LISTEN_ADDR");
            self.server.grpc_listen_addr = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("METRICS_ENABLED") {
            let key = brand::env_var("METRICS_ENABLED");
            self.server.metrics_enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("METRICS_LISTEN_ADDR") {
            let key = brand::env_var("METRICS_LISTEN_ADDR");
            self.server.metrics_listen_addr = if val.trim().is_empty() {
                None
            } else {
                Some(
                    val.parse()
                        .map_err(|e| format!("invalid {key} '{val}': {e}"))?,
                )
            };
        }
        if let Some(val) = get("TLS_CERT_PATH") {
            self.tls.cert_path = (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("TLS_KEY_PATH") {
            self.tls.key_path = (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("TLS_CLIENT_CA_PATH") {
            self.tls.client_ca_path = (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("TLS_REQUIRE_CLIENT_CERT") {
            let key = brand::env_var("TLS_REQUIRE_CLIENT_CERT");
            self.tls.require_client_cert = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("TLS_RELOAD_INTERVAL_SECS") {
            let key = brand::env_var("TLS_RELOAD_INTERVAL_SECS");
            self.tls.reload_interval_secs = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("STORAGE_BACKEND") {
            let key = brand::env_var("STORAGE_BACKEND");
            self.storage.backend = match val.trim().to_ascii_lowercase().as_str() {
                "memory" => StorageBackendKind::Memory,
                "sqlite" => StorageBackendKind::Sqlite,
                "postgres" => StorageBackendKind::Postgres,
                _ => {
                    return Err(format!(
                        "invalid {key} '{val}': expected memory, sqlite, or postgres"
                    ))
                }
            };
        }
        if let Some(val) = get("DATABASE_URL").or_else(|| get("STORAGE_DATABASE_URL")) {
            self.storage.database_url = (!val.trim().is_empty()).then_some(val);
        }
        if let Some(val) = get("STORAGE_MAX_CONNECTIONS") {
            let key = brand::env_var("STORAGE_MAX_CONNECTIONS");
            self.storage.max_connections = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("AUDIT_MODE") {
            let key = brand::env_var("AUDIT_MODE");
            self.audit.mode = match val.trim().to_ascii_lowercase().as_str() {
                "all_must_succeed" => AuditFailureMode::AllMustSucceed,
                "at_least_one_required" => AuditFailureMode::AtLeastOneRequired,
                _ => {
                    return Err(format!(
                        "invalid {key} '{val}': expected all_must_succeed or at_least_one_required"
                    ))
                }
            };
        }
        if let Some(val) = get("AUDIT_JSON_FILE_ENABLED") {
            let key = brand::env_var("AUDIT_JSON_FILE_ENABLED");
            self.audit.json_file.enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("AUDIT_JSON_FILE_PATH").or_else(|| get("AUDIT_JSON_FILE")) {
            self.audit.json_file.path = PathBuf::from(val);
        }
        if let Some(val) = get("AUDIT_JSON_FILE_FSYNC") {
            let key = brand::env_var("AUDIT_JSON_FILE_FSYNC");
            self.audit.json_file.fsync = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("AUDIT_STDOUT_ENABLED") {
            let key = brand::env_var("AUDIT_STDOUT_ENABLED");
            self.audit.stdout.enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("AUDIT_POSTGRES_ENABLED") {
            let key = brand::env_var("AUDIT_POSTGRES_ENABLED");
            self.audit.postgres.enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("AUTH_MTLS_ENABLED") {
            let key = brand::env_var("AUTH_MTLS_ENABLED");
            self.auth.mtls.enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("ENABLE_SCHEDULER") {
            let key = brand::env_var("ENABLE_SCHEDULER");
            self.service.enable_scheduler = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("RATE_LIMIT_ENABLED") {
            let key = brand::env_var("RATE_LIMIT_ENABLED");
            self.rate_limit.enabled = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("RATE_LIMIT_REQUESTS_PER_SEC") {
            let key = brand::env_var("RATE_LIMIT_REQUESTS_PER_SEC");
            self.rate_limit.requests_per_sec = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("RATE_LIMIT_BURST") {
            let key = brand::env_var("RATE_LIMIT_BURST");
            self.rate_limit.burst = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("RATE_LIMIT_UNSEAL_REQUESTS_PER_SEC") {
            let key = brand::env_var("RATE_LIMIT_UNSEAL_REQUESTS_PER_SEC");
            self.rate_limit.unseal_requests_per_sec = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("RATE_LIMIT_UNSEAL_BURST") {
            let key = brand::env_var("RATE_LIMIT_UNSEAL_BURST");
            self.rate_limit.unseal_burst = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("RATE_LIMIT_MAX_TRACKED_IPS") {
            let key = brand::env_var("RATE_LIMIT_MAX_TRACKED_IPS");
            self.rate_limit.max_tracked_ips = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        Ok(())
    }

    pub fn validate(&self, insecure_allow_plaintext: bool) -> Result<(), String> {
        let mtls_active = self.auth.mtls.is_active();
        if insecure_allow_plaintext && mtls_active {
            return Err(
                "refusing to start: --insecure-allow-plaintext cannot be used when auth.mtls is enabled"
                    .into(),
            );
        }

        if !insecure_allow_plaintext {
            let cert_missing = self
                .tls
                .cert_path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty());
            let key_missing = self
                .tls
                .key_path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty());
            if cert_missing || key_missing {
                return Err(
                    "TLS cert_path and key_path are required unless --insecure-allow-plaintext is set"
                        .into(),
                );
            }

            let ca_missing = self
                .tls
                .client_ca_path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty());
            if (mtls_active || self.tls.require_client_cert) && ca_missing {
                return Err(
                    "tls.client_ca_path is required when auth.mtls or tls.require_client_cert is enabled"
                        .into(),
                );
            }
        }

        if self.server.max_body_bytes == 0 {
            return Err("server.max_body_bytes must be > 0".into());
        }
        if self.server.max_concurrency == 0 {
            return Err("server.max_concurrency must be > 0".into());
        }
        vault_api::TrustedProxies::parse(&self.server.trusted_proxies)?;
        if self.server.rest_listen_addr == self.server.grpc_listen_addr
            && self.server.rest_listen_addr.port() != 0
        {
            return Err("server.rest_listen_addr and server.grpc_listen_addr must differ".into());
        }
        if let Some(metrics_addr) = self.server.metrics_listen_addr {
            if metrics_addr.port() != 0 {
                if metrics_addr == self.server.rest_listen_addr {
                    return Err(
                        "server.metrics_listen_addr and server.rest_listen_addr must differ".into(),
                    );
                }
                if metrics_addr == self.server.grpc_listen_addr {
                    return Err(
                        "server.metrics_listen_addr and server.grpc_listen_addr must differ".into(),
                    );
                }
            }
        }
        if self.rate_limit.enabled {
            if self.rate_limit.requests_per_sec == 0 {
                return Err("rate_limit.requests_per_sec must be > 0".into());
            }
            if self.rate_limit.burst == 0 {
                return Err("rate_limit.burst must be > 0".into());
            }
            if self.rate_limit.unseal_requests_per_sec == 0 {
                return Err("rate_limit.unseal_requests_per_sec must be > 0".into());
            }
            if self.rate_limit.unseal_burst == 0 {
                return Err("rate_limit.unseal_burst must be > 0".into());
            }
            if self.rate_limit.max_tracked_ips == 0 {
                return Err("rate_limit.max_tracked_ips must be > 0".into());
            }
        }

        match self.storage.backend {
            StorageBackendKind::Memory => {}
            StorageBackendKind::Sqlite => {
                if self
                    .storage
                    .database_url
                    .as_deref()
                    .is_none_or(|u| u.trim().is_empty())
                {
                    return Err("storage.database_url is required for sqlite backend".into());
                }
            }
            StorageBackendKind::Postgres => {
                if self
                    .storage
                    .database_url
                    .as_deref()
                    .is_none_or(|u| u.trim().is_empty())
                {
                    return Err("storage.database_url is required for postgres backend".into());
                }
                if self.storage.max_connections < 2 {
                    return Err(
                        "storage.max_connections must be >= 2 for postgres backend (invalidation listener reserves 1 connection)"
                            .into(),
                    );
                }
            }
        }

        let any_audit =
            self.audit.json_file.enabled || self.audit.stdout.enabled || self.audit.postgres.enabled;
        if !any_audit {
            return Err(
                "at least one audit sink (json_file, stdout, or postgres) must be enabled".into(),
            );
        }
        if self.audit.json_file.enabled && self.audit.json_file.path.as_os_str().is_empty() {
            return Err("audit.json_file.path must not be empty when json_file audit is enabled".into());
        }
        if self.audit.postgres.enabled && self.storage.backend != StorageBackendKind::Postgres {
            return Err(
                "audit.postgres.enabled requires storage.backend = \"postgres\"".into(),
            );
        }

        self.to_service_config()
            .validate()
            .map_err(|e| format!("invalid service configuration: {e}"))?;

        Ok(())
    }

    pub fn to_service_config(&self) -> ServiceConfig {
        ServiceConfig {
            node_id: self.server.node_id.clone(),
            server_max_payload_bytes: self.service.server_max_payload_bytes,
            max_batch_size: self.service.max_batch_size,
            token_max_ttl_secs: self.service.token_max_ttl_secs,
            bootstrap_token_ttl_secs: self.service.bootstrap_token_ttl_secs,
            min_deletion_grace_secs: self.service.min_deletion_grace_secs,
            max_deletion_grace_secs: self.service.max_deletion_grace_secs,
            default_deletion_grace_secs: self.service.default_deletion_grace_secs,
            min_rotation_interval_secs: self.service.min_rotation_interval_secs,
            cache_ttl_secs: self.service.cache_ttl_secs,
            cache_max_entries: self.service.cache_max_entries,
            scheduler_poll_secs: self.service.scheduler_poll_secs,
            enable_scheduler: self.service.enable_scheduler,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use vault_auth::MtlsMatchType;

    #[test]
    fn insecure_plaintext_with_mtls_fails_fast() {
        let mut cfg = ServerConfig::default();
        cfg.auth.mtls.enabled = true;
        cfg.auth.mtls.rules.push(MtlsRule {
            match_type: MtlsMatchType::SpiffeUri,
            pattern: "spiffe://prod.internal/ns/default/sa/app".into(),
            allowed_namespaces: vec!["default".into()],
            roles: vec!["app".into()],
        });
        let err = cfg.validate(true).unwrap_err();
        assert!(
            err.to_lowercase().contains("mtls") || err.to_lowercase().contains("plaintext"),
            "unexpected error: {err}"
        );

        // Also reject when rules are non-empty even if enabled=false.
        cfg.auth.mtls.enabled = false;
        assert!(cfg.validate(true).is_err());
    }

    #[test]
    fn missing_tls_certs_without_insecure_flag_fails_fast() {
        let cfg = ServerConfig::default();
        let err = cfg.validate(false).unwrap_err();
        assert!(
            err.to_lowercase().contains("tls") || err.to_lowercase().contains("cert"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn example_config_toml_parses_cleanly() {
        let raw = include_str!("../../../config/tirocrypt.example.toml");
        let cfg = ServerConfig::from_toml_str(raw).expect("example config should parse");
        cfg.validate(false)
            .expect("example config should validate with TLS");
    }

    #[test]
    fn env_overrides_and_audit_storage_invariants_work() {
        let mut cfg = ServerConfig::default();
        let env = HashMap::from([
            (brand::env_var("NODE_ID"), "node-override"),
            (brand::env_var("STORAGE_BACKEND"), "memory"),
            (brand::env_var("REST_LISTEN_ADDR"), "127.0.0.1:0"),
            (brand::env_var("GRPC_LISTEN_ADDR"), "127.0.0.1:0"),
            (brand::env_var("AUDIT_STDOUT_ENABLED"), "true"),
            (brand::env_var("AUDIT_JSON_FILE_ENABLED"), "false"),
        ]);
        cfg.apply_env_overrides_with(|k| env.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.server.node_id, "node-override");
        assert_eq!(cfg.storage.backend, StorageBackendKind::Memory);
        assert!(cfg.validate(true).is_ok());

        cfg.audit.stdout.enabled = false;
        assert!(cfg.validate(true).is_err());

        cfg.audit.postgres.enabled = true;
        assert!(cfg.validate(true).is_err());
    }

    #[test]
    fn rate_limit_metrics_and_tls_reload_defaults_match_spec() {
        let cfg = ServerConfig::default();
        assert!(cfg.server.metrics_enabled);
        assert!(cfg.server.metrics_listen_addr.is_none());
        assert_eq!(cfg.tls.reload_interval_secs, 60);

        assert!(cfg.rate_limit.enabled);
        assert_eq!(cfg.rate_limit.requests_per_sec, 500);
        assert_eq!(cfg.rate_limit.burst, 1000);
        assert_eq!(cfg.rate_limit.unseal_requests_per_sec, 2);
        assert_eq!(cfg.rate_limit.unseal_burst, 10);
        assert_eq!(cfg.rate_limit.max_tracked_ips, 16384);
    }

    #[test]
    fn rate_limit_and_metrics_listen_addr_validation_and_env_overrides() {
        let mut cfg = ServerConfig::default();
        cfg.rate_limit.requests_per_sec = 0;
        assert!(cfg.validate(true).is_err());

        cfg = ServerConfig::default();
        cfg.rate_limit.burst = 0;
        assert!(cfg.validate(true).is_err());

        cfg = ServerConfig::default();
        cfg.rate_limit.unseal_requests_per_sec = 0;
        assert!(cfg.validate(true).is_err());

        cfg = ServerConfig::default();
        cfg.rate_limit.unseal_burst = 0;
        assert!(cfg.validate(true).is_err());

        cfg = ServerConfig::default();
        cfg.rate_limit.max_tracked_ips = 0;
        assert!(cfg.validate(true).is_err());

        // Disabled rate limiter allows zero values.
        cfg.rate_limit.enabled = false;
        assert!(cfg.validate(true).is_ok());

        // Dedicated metrics listener must not collide with REST or gRPC ports.
        let mut collision = ServerConfig::default();
        collision.server.metrics_listen_addr = Some(collision.server.rest_listen_addr);
        assert!(collision.validate(true).is_err());
        collision.server.metrics_listen_addr = Some(collision.server.grpc_listen_addr);
        assert!(collision.validate(true).is_err());

        let env = HashMap::from([
            (brand::env_var("METRICS_ENABLED"), "false"),
            (brand::env_var("METRICS_LISTEN_ADDR"), "127.0.0.1:9090"),
            (brand::env_var("TLS_RELOAD_INTERVAL_SECS"), "0"),
            (brand::env_var("RATE_LIMIT_ENABLED"), "true"),
            (brand::env_var("RATE_LIMIT_REQUESTS_PER_SEC"), "250"),
            (brand::env_var("RATE_LIMIT_BURST"), "500"),
            (brand::env_var("RATE_LIMIT_UNSEAL_REQUESTS_PER_SEC"), "3"),
            (brand::env_var("RATE_LIMIT_UNSEAL_BURST"), "6"),
            (brand::env_var("RATE_LIMIT_MAX_TRACKED_IPS"), "4096"),
        ]);
        let mut overridden = ServerConfig::default();
        overridden
            .apply_env_overrides_with(|k| env.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert!(!overridden.server.metrics_enabled);
        assert_eq!(
            overridden.server.metrics_listen_addr,
            Some(SocketAddr::from(([127, 0, 0, 1], 9090)))
        );
        assert_eq!(overridden.tls.reload_interval_secs, 0);
        assert_eq!(overridden.rate_limit.requests_per_sec, 250);
        assert_eq!(overridden.rate_limit.burst, 500);
        assert_eq!(overridden.rate_limit.unseal_requests_per_sec, 3);
        assert_eq!(overridden.rate_limit.unseal_burst, 6);
        assert_eq!(overridden.rate_limit.max_tracked_ips, 4096);
    }
}
