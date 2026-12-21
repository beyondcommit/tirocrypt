use std::fmt;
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
use zeroize::Zeroizing;

use crate::seal_http::{is_valid_path_segment, normalize_optional_path, validate_endpoint};
use crate::seal_pkcs11_uds::validate_pkcs11_key_id;

pub const DEFAULT_SEAL_STARTUP_RETRIES: u32 = 3;
pub const MAX_SEAL_STARTUP_RETRIES: u32 = 20;
pub const DEFAULT_SEAL_STARTUP_RETRY_DELAY_SECS: u64 = 2;
pub const DEFAULT_SEAL_TIMEOUT_SECS: u64 = 10;
pub const MAX_SEAL_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_TRANSIT_MOUNT: &str = "transit";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub server: ServerSettings,
    pub tls: TlsSettings,
    pub seal: SealConfig,
    pub storage: StorageConfig,
    pub audit: AuditConfig,
    pub auth: AuthConfig,
    pub service: ServiceSettings,
    pub rate_limit: RateLimitSettings,
    pub transit_compat: TransitCompatSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransitCompatSettings {
    pub enabled: bool,
    /// Native namespace that Transit keys live in.
    pub namespace: String,
}

impl Default for TransitCompatSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            namespace: "transit".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SealKind {
    #[default]
    Shamir,
    HttpKms,
    Pkcs11Uds,
}

impl SealKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shamir => "shamir",
            Self::HttpKms => "http_kms",
            Self::Pkcs11Uds => "pkcs11_uds",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SealConfig {
    #[serde(rename = "type")]
    pub seal_type: SealKind,
    pub startup_retries: u32,
    pub startup_retry_delay_secs: u64,
    pub http_kms: HttpKmsConfig,
    pub pkcs11_uds: Pkcs11UdsConfig,
}

impl Default for SealConfig {
    fn default() -> Self {
        Self {
            seal_type: SealKind::Shamir,
            startup_retries: DEFAULT_SEAL_STARTUP_RETRIES,
            startup_retry_delay_secs: DEFAULT_SEAL_STARTUP_RETRY_DELAY_SECS,
            http_kms: HttpKmsConfig::default(),
            pkcs11_uds: Pkcs11UdsConfig::default(),
        }
    }
}

impl SealConfig {
    pub const fn seal_type(&self) -> &'static str {
        self.seal_type.as_str()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HttpKmsProfile {
    #[default]
    Generic,
    Transit,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpKmsConfig {
    pub profile: HttpKmsProfile,
    pub endpoint: String,
    pub key_id: String,
    pub previous_key_ids: Vec<String>,
    pub mount: String,
    pub vault_namespace: Option<String>,
    pub token_file: Option<PathBuf>,
    #[serde(skip)]
    pub token: Option<Zeroizing<String>>,
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub timeout_secs: u64,
    pub allow_insecure_http: bool,
}

impl Default for HttpKmsConfig {
    fn default() -> Self {
        Self {
            profile: HttpKmsProfile::Generic,
            endpoint: String::new(),
            key_id: String::new(),
            previous_key_ids: Vec::new(),
            mount: DEFAULT_TRANSIT_MOUNT.to_string(),
            vault_namespace: None,
            token_file: None,
            token: None,
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            timeout_secs: DEFAULT_SEAL_TIMEOUT_SECS,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for HttpKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKmsConfig")
            .field("profile", &self.profile)
            .field("endpoint", &self.endpoint)
            .field("key_id", &self.key_id)
            .field("previous_key_ids", &self.previous_key_ids)
            .field("mount", &self.mount)
            .field("vault_namespace", &self.vault_namespace)
            .field("token_file", &self.token_file)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_path", &self.ca_cert_path)
            .field("client_cert_path", &self.client_cert_path)
            .field("client_key_path", &self.client_key_path)
            .field("timeout_secs", &self.timeout_secs)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Pkcs11UdsConfig {
    pub socket_path: Option<PathBuf>,
    pub key_id: String,
    pub previous_key_ids: Vec<String>,
    pub timeout_secs: u64,
}

impl Default for Pkcs11UdsConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            key_id: String::new(),
            previous_key_ids: Vec::new(),
            timeout_secs: DEFAULT_SEAL_TIMEOUT_SECS,
        }
    }
}

fn parse_csv_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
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
        if let Some(val) = get("SEAL_TYPE") {
            let key = brand::env_var("SEAL_TYPE");
            self.seal.seal_type = match val.trim().to_ascii_lowercase().as_str() {
                "shamir" => SealKind::Shamir,
                "http_kms" => SealKind::HttpKms,
                "pkcs11_uds" => SealKind::Pkcs11Uds,
                _ => {
                    return Err(format!(
                        "invalid {key} '{val}': expected shamir, http_kms, or pkcs11_uds"
                    ))
                }
            };
        }
        if let Some(val) = get("SEAL_STARTUP_RETRIES") {
            let key = brand::env_var("SEAL_STARTUP_RETRIES");
            self.seal.startup_retries = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("SEAL_STARTUP_RETRY_DELAY_SECS") {
            let key = brand::env_var("SEAL_STARTUP_RETRY_DELAY_SECS");
            self.seal.startup_retry_delay_secs = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("SEAL_HTTP_PROFILE") {
            let key = brand::env_var("SEAL_HTTP_PROFILE");
            self.seal.http_kms.profile = match val.trim().to_ascii_lowercase().as_str() {
                "generic" => HttpKmsProfile::Generic,
                "transit" => HttpKmsProfile::Transit,
                _ => {
                    return Err(format!(
                        "invalid {key} '{val}': expected generic or transit"
                    ))
                }
            };
        }
        if let Some(val) = get("SEAL_HTTP_ENDPOINT") {
            self.seal.http_kms.endpoint = val;
        }
        if let Some(val) = get("SEAL_HTTP_KEY_ID") {
            self.seal.http_kms.key_id = val;
        }
        if let Some(val) = get("SEAL_HTTP_PREVIOUS_KEY_IDS") {
            self.seal.http_kms.previous_key_ids = parse_csv_list(&val);
        }
        if let Some(val) = get("SEAL_HTTP_MOUNT") {
            self.seal.http_kms.mount = val;
        }
        if let Some(val) = get("SEAL_HTTP_VAULT_NAMESPACE") {
            self.seal.http_kms.vault_namespace = (!val.trim().is_empty()).then_some(val);
        }
        if let Some(val) = get("SEAL_HTTP_TOKEN_FILE") {
            self.seal.http_kms.token_file = (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("SEAL_HTTP_TOKEN") {
            let tok = Zeroizing::new(val);
            self.seal.http_kms.token = (!tok.trim().is_empty()).then_some(tok);
        }
        if let Some(val) = get("SEAL_HTTP_CA_CERT_PATH") {
            self.seal.http_kms.ca_cert_path = (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("SEAL_HTTP_CLIENT_CERT_PATH") {
            self.seal.http_kms.client_cert_path =
                (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("SEAL_HTTP_CLIENT_KEY_PATH") {
            self.seal.http_kms.client_key_path =
                (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("SEAL_HTTP_TIMEOUT_SECS") {
            let key = brand::env_var("SEAL_HTTP_TIMEOUT_SECS");
            self.seal.http_kms.timeout_secs = val
                .parse()
                .map_err(|e| format!("invalid {key} '{val}': {e}"))?;
        }
        if let Some(val) = get("SEAL_HTTP_ALLOW_INSECURE_HTTP") {
            let key = brand::env_var("SEAL_HTTP_ALLOW_INSECURE_HTTP");
            self.seal.http_kms.allow_insecure_http = parse_bool_env(&key, &val)?;
        }
        if let Some(val) = get("SEAL_PKCS11_SOCKET_PATH") {
            self.seal.pkcs11_uds.socket_path =
                (!val.trim().is_empty()).then(|| PathBuf::from(val));
        }
        if let Some(val) = get("SEAL_PKCS11_KEY_ID") {
            self.seal.pkcs11_uds.key_id = val;
        }
        if let Some(val) = get("SEAL_PKCS11_PREVIOUS_KEY_IDS") {
            self.seal.pkcs11_uds.previous_key_ids = parse_csv_list(&val);
        }
        if let Some(val) = get("SEAL_PKCS11_TIMEOUT_SECS") {
            let key = brand::env_var("SEAL_PKCS11_TIMEOUT_SECS");
            self.seal.pkcs11_uds.timeout_secs = val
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
        self.validate_with_mode(insecure_allow_plaintext, false)
    }

    pub fn validate_with_mode(&self, insecure_allow_plaintext: bool, dev: bool) -> Result<(), String> {
        if dev && self.seal.seal_type != SealKind::Shamir {
            return Err(
                "refusing to start: --dev cannot be combined with non-shamir [seal].type".into(),
            );
        }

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

        self.validate_seal_config()?;

        self.to_service_config()
            .validate()
            .map_err(|e| format!("invalid service configuration: {e}"))?;

        Ok(())
    }

    fn validate_seal_config(&self) -> Result<(), String> {
        if self.seal.startup_retries > MAX_SEAL_STARTUP_RETRIES {
            return Err(format!(
                "seal.startup_retries must be <= {MAX_SEAL_STARTUP_RETRIES}"
            ));
        }
        if self.seal.startup_retry_delay_secs > 3600 {
            return Err("seal.startup_retry_delay_secs must be <= 3600".into());
        }

        match self.seal.seal_type {
            SealKind::Shamir => Ok(()),
            SealKind::HttpKms => {
                let http = &self.seal.http_kms;
                validate_endpoint(&http.endpoint, http.allow_insecure_http)?;
                if !is_valid_path_segment(&http.key_id) {
                    return Err(
                        "seal.http_kms.key_id must match ^[a-zA-Z0-9._-]+$ without '..'".into(),
                    );
                }
                for prev in &http.previous_key_ids {
                    if !is_valid_path_segment(prev) {
                        return Err(
                            "seal.http_kms.previous_key_ids entries must match ^[a-zA-Z0-9._-]+$ without '..'"
                                .into(),
                        );
                    }
                }
                if http.profile == HttpKmsProfile::Transit && !is_valid_path_segment(&http.mount) {
                    return Err(
                        "seal.http_kms.mount must match ^[a-zA-Z0-9._-]+$ without '..'".into(),
                    );
                }
                if let Some(ns) = &http.vault_namespace {
                    if !ns.trim().is_empty() && http::HeaderValue::from_str(ns.trim()).is_err() {
                        return Err(
                            "seal.http_kms.vault_namespace contains invalid header characters"
                                .into(),
                        );
                    }
                }
                match (
                    normalize_optional_path(http.client_cert_path.as_deref()),
                    normalize_optional_path(http.client_key_path.as_deref()),
                ) {
                    (Some(_), Some(_)) | (None, None) => {}
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(
                            "seal.http_kms.client_cert_path and client_key_path must both be set together"
                                .into(),
                        );
                    }
                }
                if http.timeout_secs == 0 || http.timeout_secs > MAX_SEAL_TIMEOUT_SECS {
                    return Err(format!(
                        "seal.http_kms.timeout_secs must be between 1 and {MAX_SEAL_TIMEOUT_SECS}"
                    ));
                }
                Ok(())
            }
            SealKind::Pkcs11Uds => {
                let p11 = &self.seal.pkcs11_uds;
                let socket = p11
                    .socket_path
                    .as_ref()
                    .filter(|p| !p.as_os_str().is_empty())
                    .ok_or_else(|| {
                        "seal.pkcs11_uds.socket_path is required when seal.type = \"pkcs11_uds\""
                            .to_string()
                    })?;
                if !socket.is_absolute() {
                    return Err("seal.pkcs11_uds.socket_path must be an absolute path".into());
                }
                validate_pkcs11_key_id(&p11.key_id, "seal.pkcs11_uds.key_id")?;
                for prev in &p11.previous_key_ids {
                    validate_pkcs11_key_id(prev, "seal.pkcs11_uds.previous_key_ids entry")?;
                }
                if p11.timeout_secs == 0 || p11.timeout_secs > MAX_SEAL_TIMEOUT_SECS {
                    return Err(format!(
                        "seal.pkcs11_uds.timeout_secs must be between 1 and {MAX_SEAL_TIMEOUT_SECS}"
                    ));
                }
                Ok(())
            }
        }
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
            auto_unseal_startup_retries: self.seal.startup_retries,
            auto_unseal_retry_delay_secs: self.seal.startup_retry_delay_secs,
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

    #[test]
    fn seal_config_defaults_toml_env_overrides_and_validation() {
        let defaults = ServerConfig::default();
        assert_eq!(defaults.seal.seal_type, SealKind::Shamir);
        assert_eq!(defaults.seal.seal_type(), "shamir");
        assert_eq!(defaults.seal.startup_retries, 3);
        assert_eq!(defaults.seal.startup_retry_delay_secs, 2);
        assert_eq!(defaults.seal.http_kms.profile, HttpKmsProfile::Generic);
        assert_eq!(defaults.seal.http_kms.mount, "transit");
        assert_eq!(defaults.seal.http_kms.timeout_secs, 10);
        assert!(!defaults.seal.http_kms.allow_insecure_http);
        assert_eq!(defaults.seal.pkcs11_uds.timeout_secs, 10);

        let toml_raw = r#"
[seal]
type = "http_kms"
startup_retries = 5
startup_retry_delay_secs = 1

[seal.http_kms]
profile = "transit"
endpoint = "https://kms.internal:8443"
key_id = "root-v2"
previous_key_ids = ["root-v1"]
mount = "transit-prod"
vault_namespace = "secops"
token_file = "/run/secrets/kms-token"
timeout_secs = 15
"#;
        let mut parsed = ServerConfig::from_toml_str(toml_raw).unwrap();
        assert_eq!(parsed.seal.seal_type, SealKind::HttpKms);
        assert_eq!(parsed.seal.startup_retries, 5);
        assert_eq!(parsed.seal.http_kms.profile, HttpKmsProfile::Transit);
        assert_eq!(parsed.seal.http_kms.previous_key_ids, vec!["root-v1"]);
        assert!(parsed.validate(true).is_ok());

        // --dev combined with non-shamir seal rejected.
        assert!(parsed.validate_with_mode(true, true).is_err());

        // http:// rejected unless allow_insecure_http = true.
        parsed.seal.http_kms.endpoint = "http://kms.internal:8443".into();
        assert!(parsed.validate(true).is_err());
        parsed.seal.http_kms.allow_insecure_http = true;
        assert!(parsed.validate(true).is_ok());

        // Path-segment injection rejected for key_id, previous_key_ids, and mount.
        parsed.seal.http_kms.key_id = "bad/key".into();
        assert!(parsed.validate(true).is_err());
        parsed.seal.http_kms.key_id = "root-v2".into();
        parsed.seal.http_kms.previous_key_ids = vec!["../bad".into()];
        assert!(parsed.validate(true).is_err());
        parsed.seal.http_kms.previous_key_ids = vec!["root-v1".into()];
        parsed.seal.http_kms.mount = "transit?x=1".into();
        assert!(parsed.validate(true).is_err());
        parsed.seal.http_kms.mount = "transit".into();

        // Unpaired mTLS cert/key rejected.
        parsed.seal.http_kms.client_cert_path = Some(PathBuf::from("/etc/ssl/client.crt"));
        assert!(parsed.validate(true).is_err());
        parsed.seal.http_kms.client_key_path = Some(PathBuf::from("/etc/ssl/client.key"));
        assert!(parsed.validate(true).is_ok());

        // Env overrides and redacted Debug.
        let mut cfg = ServerConfig::default();
        let env = HashMap::from([
            (brand::env_var("SEAL_TYPE"), "http_kms"),
            (brand::env_var("SEAL_STARTUP_RETRIES"), "4"),
            (brand::env_var("SEAL_STARTUP_RETRY_DELAY_SECS"), "3"),
            (brand::env_var("SEAL_HTTP_PROFILE"), "transit"),
            (brand::env_var("SEAL_HTTP_ENDPOINT"), "https://vault.example:8200"),
            (brand::env_var("SEAL_HTTP_KEY_ID"), "root-v3"),
            (brand::env_var("SEAL_HTTP_PREVIOUS_KEY_IDS"), "root-v2, root-v1"),
            (brand::env_var("SEAL_HTTP_MOUNT"), "transit"),
            (brand::env_var("SEAL_HTTP_VAULT_NAMESPACE"), "team-a"),
            (brand::env_var("SEAL_HTTP_TOKEN_FILE"), ""),
            (brand::env_var("SEAL_HTTP_TOKEN"), "secret-env-token-xyz"),
            (brand::env_var("SEAL_HTTP_TIMEOUT_SECS"), "20"),
            (brand::env_var("SEAL_HTTP_ALLOW_INSECURE_HTTP"), "false"),
        ]);
        cfg.apply_env_overrides_with(|k| env.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.seal.seal_type, SealKind::HttpKms);
        assert_eq!(cfg.seal.startup_retries, 4);
        assert_eq!(cfg.seal.http_kms.previous_key_ids, vec!["root-v2", "root-v1"]);
        assert_eq!(cfg.seal.http_kms.vault_namespace.as_deref(), Some("team-a"));
        assert!(cfg.seal.http_kms.token_file.is_none());
        assert_eq!(cfg.seal.http_kms.timeout_secs, 20);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-env-token-xyz"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(cfg.validate(true).is_ok());

        // pkcs11_uds env overrides and validation.
        let env_p11 = HashMap::from([
            (brand::env_var("SEAL_TYPE"), "pkcs11_uds"),
            (brand::env_var("SEAL_PKCS11_SOCKET_PATH"), "/run/tirocrypt-pkcs11/pkcs11.sock"),
            (brand::env_var("SEAL_PKCS11_KEY_ID"), "hsm-key-2"),
            (brand::env_var("SEAL_PKCS11_PREVIOUS_KEY_IDS"), "hsm-key-1"),
            (brand::env_var("SEAL_PKCS11_TIMEOUT_SECS"), "12"),
        ]);
        let mut p11_cfg = ServerConfig::default();
        p11_cfg
            .apply_env_overrides_with(|k| env_p11.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(p11_cfg.seal.seal_type, SealKind::Pkcs11Uds);
        assert_eq!(p11_cfg.seal.pkcs11_uds.previous_key_ids, vec!["hsm-key-1"]);
        assert!(p11_cfg.validate(true).is_ok());
        assert!(p11_cfg.validate_with_mode(true, true).is_err());

        p11_cfg.seal.pkcs11_uds.socket_path = Some(PathBuf::from("relative/pkcs11.sock"));
        assert!(p11_cfg.validate(true).is_err());

        // Empty/whitespace-only optional paths in TOML are treated as unset.
        let empty_paths_toml = r#"
[seal]
type = "http_kms"
startup_retries = 20

[seal.http_kms]
profile = "generic"
endpoint = "https://kms.internal:8443"
key_id = "root-v2"
mount = ""
token_file = "   "
ca_cert_path = ""
client_cert_path = ""
client_key_path = "   "
"#;
        let mut empty_paths_cfg = ServerConfig::from_toml_str(empty_paths_toml).unwrap();
        assert!(empty_paths_cfg.validate(true).is_ok());

        // startup_retries above cap rejected.
        empty_paths_cfg.seal.startup_retries = MAX_SEAL_STARTUP_RETRIES + 1;
        assert!(empty_paths_cfg.validate(true).is_err());
        empty_paths_cfg.seal.startup_retries = 0;

        // Unpaired non-empty cert with whitespace-only key still rejected.
        empty_paths_cfg.seal.http_kms.client_cert_path =
            Some(PathBuf::from("/etc/ssl/client.crt"));
        assert!(empty_paths_cfg.validate(true).is_err());
    }
}
