pub const BRAND_NAME: &str = "TiroCrypt";
pub const BRAND_SLUG: &str = "tirocrypt";
pub const DAEMON_NAME: &str = "tirocryptd";
pub const CLI_NAME: &str = "tirocrypt-cli";
pub const ENV_PREFIX: &str = "TIROCRYPT_";
pub const METRIC_PREFIX: &str = "tirocrypt";
pub const CIPHERTEXT_PREFIX: &str = "tc:v1:";
pub const TOKEN_PREFIX: &str = "tc_tok_";
pub const INVALIDATION_CHANNEL: &str = "tirocrypt_invalidation";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/tirocrypt/tirocrypt.toml";
pub const DEFAULT_SQLITE_URL: &str = "sqlite:///var/lib/tirocrypt/tirocrypt.db";
pub const DEFAULT_AUDIT_LOG_PATH: &str = "/var/log/tirocrypt/audit.jsonl";

pub fn env_var(suffix: &str) -> String {
    format!("{ENV_PREFIX}{suffix}")
}
