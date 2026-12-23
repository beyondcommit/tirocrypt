#![forbid(unsafe_code)]

pub mod audit_chain;
pub mod cache;
pub mod config;
pub mod metrics;
pub mod scheduler;
pub mod service;

pub use audit_chain::{sha256_hex, truncate_to_micros, AuditChainCoordinator, AuditEventDraft};
pub use cache::KeyCache;
pub use config::{
    ServiceConfig, DEFAULT_AUTO_UNSEAL_RETRY_DELAY_SECS, DEFAULT_AUTO_UNSEAL_STARTUP_RETRIES,
    DEFAULT_BOOTSTRAP_TOKEN_TTL_SECS, DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_SCHEDULER_POLL_SECS,
    MAX_AUTO_UNSEAL_RETRY_DELAY_SECS, MAX_AUTO_UNSEAL_STARTUP_RETRIES,
};
pub use metrics::VaultMetrics;
pub use scheduler::RotationScheduler;
pub use service::{
    BatchDecryptItem, BatchEncryptItem, BatchRewrapItem, BindPolicyRequest, CreateKeySpecRequest,
    CreatePolicyRequest, CreateTokenRequest, CreateTokenResponse, DecryptDataKeyRequest,
    DecryptDataKeyResponse, DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse,
    CreateImportTokenResponse, GenerateDataKeyRequest, GenerateDataKeyResponse, HealthResponse,
    ImportKeyRequest, InitRequest, InitResponse,
    PolicyValidation, RekeyInitRequest, RekeyInitResponse, RekeyUpdateRequest, RekeyUpdateResponse,
    RequestContext, RewrapRequest, RewrapResponse, SealResponse, SealStatusResponse,
    UpdateKeySpecPolicyRequest, ValidatePolicyRequest, VaultService,
};
