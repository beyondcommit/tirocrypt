#![forbid(unsafe_code)]

pub mod error;
pub mod grpc;
mod proxy;
pub use proxy::TrustedProxies;
pub mod rate_limit;
pub mod rest;
pub mod tls;

/// Generated protobuf and gRPC service definitions for `vault.v1`.
#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("vault.v1");
}

pub use error::{error_code, error_parts, to_error_body, to_http_response, to_tonic_status, ErrorBody};
pub use grpc::GrpcVaultService;
pub use rate_limit::{RateLimitConfig, RateLimiter, RateTier};
pub use rest::{build_router, RestConfig};
pub use tls::{
    build_axum_tls_config, build_reloadable_server_config, build_server_config,
    extract_peer_identities, PeerIdentities, ReloadableCertResolver, TlsConfig,
};

/// Kubernetes KMS v2 wire types. Only the separate Unix socket plugin serves these RPCs.
#[allow(clippy::result_large_err)]
pub mod kms {
    tonic::include_proto!("v2");
}
