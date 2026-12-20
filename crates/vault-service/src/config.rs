//! Service configuration defaults and validation.

use serde::{Deserialize, Serialize};
use vault_core::types::{
    DEFAULT_CACHE_TTL_SECS, DEFAULT_DELETION_GRACE_SECS, DEFAULT_MAX_BATCH_SIZE,
    DEFAULT_MIN_ROTATION_INTERVAL_SECS, DEFAULT_SERVER_MAX_PAYLOAD_BYTES,
    DEFAULT_TOKEN_MAX_TTL_SECS, MAX_DELETION_GRACE_SECS, MIN_DELETION_GRACE_SECS,
};
use vault_core::CoreError;

/// Default TTL in seconds for the initial bootstrap service token.
pub const DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS: u64 = 3_600;

/// Default upper bound on cached entries held in [`crate::KeyCache`].
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 10_000;

/// Default background rotation and purge scheduler poll interval in seconds.
pub const DEFAULT_SCHEDULER_POLL_SECS: u64 = 30;

/// Default retry count for peer auto-unseal join after `Uninitialized -> Sealed`.
pub const DEFAULT_AUTO_UNSEAL_STARTUP_RETRIES: u32 = 3;

/// Maximum permitted retry count for auto-unseal startup and peer auto-join.
pub const MAX_AUTO_UNSEAL_STARTUP_RETRIES: u32 = 20;

/// Default delay in seconds between auto-unseal startup / peer auto-join retries.
pub const DEFAULT_AUTO_UNSEAL_RETRY_DELAY_SECS: u64 = 2;

/// Maximum permitted delay in seconds between auto-unseal startup / peer auto-join retries.
pub const MAX_AUTO_UNSEAL_RETRY_DELAY_SECS: u64 = 3_600;

/// Runtime configuration for [`crate::VaultService`], [`crate::KeyCache`], and [`crate::RotationScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub node_id: String,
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
    pub auto_unseal_startup_retries: u32,
    pub auto_unseal_retry_delay_secs: u64,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            node_id: "node-1".to_string(),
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
            auto_unseal_startup_retries: DEFAULT_AUTO_UNSEAL_STARTUP_RETRIES,
            auto_unseal_retry_delay_secs: DEFAULT_AUTO_UNSEAL_RETRY_DELAY_SECS,
        }
    }
}

impl ServiceConfig {
    /// Validates basic invariants across configured limits and intervals.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.node_id.trim().is_empty() {
            return Err(CoreError::InvalidInput("node_id must not be empty".into()));
        }
        if self.server_max_payload_bytes == 0 {
            return Err(CoreError::InvalidInput(
                "server_max_payload_bytes must be > 0".into(),
            ));
        }
        if self.max_batch_size == 0 {
            return Err(CoreError::InvalidInput(
                "max_batch_size must be > 0".into(),
            ));
        }
        if self.token_max_ttl_secs == 0 || self.bootstrap_token_ttl_secs == 0 {
            return Err(CoreError::InvalidInput(
                "token TTL limits must be > 0".into(),
            ));
        }
        if self.min_deletion_grace_secs > self.max_deletion_grace_secs {
            return Err(CoreError::InvalidInput(
                "min_deletion_grace_secs must be <= max_deletion_grace_secs".into(),
            ));
        }
        if self.default_deletion_grace_secs < self.min_deletion_grace_secs
            || self.default_deletion_grace_secs > self.max_deletion_grace_secs
        {
            return Err(CoreError::InvalidInput(
                "default_deletion_grace_secs must lie within [min_deletion_grace_secs, max_deletion_grace_secs]".into(),
            ));
        }
        if self.min_rotation_interval_secs == 0 {
            return Err(CoreError::InvalidInput(
                "min_rotation_interval_secs must be > 0".into(),
            ));
        }
        if self.scheduler_poll_secs == 0 {
            return Err(CoreError::InvalidInput(
                "scheduler_poll_secs must be > 0".into(),
            ));
        }
        if self.auto_unseal_startup_retries > MAX_AUTO_UNSEAL_STARTUP_RETRIES {
            return Err(CoreError::InvalidInput(format!(
                "auto_unseal_startup_retries must be <= {MAX_AUTO_UNSEAL_STARTUP_RETRIES}"
            )));
        }
        if self.auto_unseal_retry_delay_secs > MAX_AUTO_UNSEAL_RETRY_DELAY_SECS {
            return Err(CoreError::InvalidInput(format!(
                "auto_unseal_retry_delay_secs must be <= {MAX_AUTO_UNSEAL_RETRY_DELAY_SECS}"
            )));
        }
        Ok(())
    }
}
