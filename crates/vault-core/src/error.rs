use thiserror::Error;

/// Domain, cryptographic, storage, authentication, and audit error type.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("vault is not initialized")]
    Uninitialized,

    #[error("vault is sealed")]
    Sealed,

    #[error("vault is already initialized")]
    AlreadyInitialized,

    #[error("invalid unseal share")]
    InvalidShare,

    #[error("seal canary verification failed")]
    CanaryMismatch,

    #[error("authentication failed")]
    Unauthenticated,

    #[error("permission denied")]
    PermissionDenied,

    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("payload too large: max {max} bytes, got {actual} bytes")]
    PayloadTooLarge { max: usize, actual: usize },

    #[error("batch too large: max {max} items, got {actual} items")]
    BatchTooLarge { max: usize, actual: usize },

    #[error("key is disabled")]
    KeyDisabled,

    #[error("key is pending deletion")]
    KeyPendingDeletion,

    #[error("key version {version} is below minimum decryption version {min_version}")]
    KeyVersionTooOld { version: u32, min_version: u32 },

    #[error("additional authenticated data (AAD) is required for this key")]
    AadRequired,

    #[error("cryptographic error: {0}")]
    CryptoError(String),

    #[error("audit subsystem unavailable: {0}")]
    AuditUnavailable(String),

    #[error("seal wrapper unavailable: {0}")]
    SealUnavailable(String),

    #[error("storage error: {0}")]
    StorageError(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("internal error: {0}")]
    Internal(String),
}
