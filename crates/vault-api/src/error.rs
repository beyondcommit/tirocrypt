//! Consistent mapping from [`CoreError`] to HTTP responses and gRPC statuses.

use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use vault_core::CoreError;
use tonic::{Code, Status};

/// Public error payload returned by REST endpoints and batch item failures.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

/// Returns the stable machine-readable error code for a [`CoreError`].
pub fn error_code(err: &CoreError) -> &'static str {
    match err {
        CoreError::Uninitialized => "UNINITIALIZED",
        CoreError::Sealed => "SEALED",
        CoreError::AlreadyInitialized => "ALREADY_INITIALIZED",
        CoreError::InvalidShare => "INVALID_SHARE",
        CoreError::CanaryMismatch => "CANARY_MISMATCH",
        CoreError::Unauthenticated => "UNAUTHENTICATED",
        CoreError::PermissionDenied => "PERMISSION_DENIED",
        CoreError::NotFound(_) => "NOT_FOUND",
        CoreError::AlreadyExists(_) => "ALREADY_EXISTS",
        CoreError::InvalidInput(_) => "INVALID_INPUT",
        CoreError::PayloadTooLarge { .. } => "PAYLOAD_TOO_LARGE",
        CoreError::BatchTooLarge { .. } => "BATCH_TOO_LARGE",
        CoreError::KeyDisabled => "KEY_DISABLED",
        CoreError::KeyPendingDeletion => "KEY_PENDING_DELETION",
        CoreError::KeyVersionTooOld { .. } => "KEY_VERSION_TOO_OLD",
        CoreError::AadRequired => "AAD_REQUIRED",
        CoreError::CryptoError(_) => "CRYPTO_ERROR",
        CoreError::AuditUnavailable(_) => "AUDIT_UNAVAILABLE",
        CoreError::SealUnavailable(_) => "SEAL_UNAVAILABLE",
        CoreError::StorageError(_) => "STORAGE_ERROR",
        CoreError::Conflict(_) => "CONFLICT",
        CoreError::RateLimited { .. } => "RATE_LIMITED",
        CoreError::Internal(_) => "INTERNAL",
    }
}

/// Maps a [`CoreError`] to `(HTTP status, gRPC code, error code, sanitized message)`.
///
/// Internal subsystem details (`StorageError`, `AuditUnavailable`, `SealUnavailable`,
/// `CryptoError`, and `Internal`) are logged server-side and replaced with generic messages so
/// secrets and infrastructure internals never leak to callers.
pub fn error_parts(err: &CoreError) -> (StatusCode, Code, &'static str, String) {
    let code_str = error_code(err);
    match err {
        CoreError::Unauthenticated => (
            StatusCode::UNAUTHORIZED,
            Code::Unauthenticated,
            code_str,
            "authentication failed".into(),
        ),
        CoreError::PermissionDenied => (
            StatusCode::FORBIDDEN,
            Code::PermissionDenied,
            code_str,
            "permission denied".into(),
        ),
        CoreError::NotFound(msg) => (StatusCode::NOT_FOUND, Code::NotFound, code_str, msg.clone()),
        CoreError::AlreadyExists(msg) => (
            StatusCode::CONFLICT,
            Code::AlreadyExists,
            code_str,
            msg.clone(),
        ),
        CoreError::Conflict(msg) => (
            StatusCode::CONFLICT,
            Code::AlreadyExists,
            code_str,
            msg.clone(),
        ),
        CoreError::RateLimited { retry_after_secs } => (
            StatusCode::TOO_MANY_REQUESTS,
            Code::ResourceExhausted,
            code_str,
            format!("rate limit exceeded; retry after {retry_after_secs}s"),
        ),
        CoreError::AlreadyInitialized => (
            StatusCode::CONFLICT,
            Code::AlreadyExists,
            code_str,
            "vault is already initialized".into(),
        ),
        CoreError::InvalidInput(msg) => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            msg.clone(),
        ),
        CoreError::PayloadTooLarge { max, actual } => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            format!("payload too large: max {max} bytes, got {actual} bytes"),
        ),
        CoreError::BatchTooLarge { max, actual } => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            format!("batch too large: max {max} items, got {actual} items"),
        ),
        CoreError::AadRequired => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            "additional authenticated data (AAD) is required for this key".into(),
        ),
        CoreError::KeyVersionTooOld {
            version,
            min_version,
        } => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            format!("key version {version} is below minimum decryption version {min_version}"),
        ),
        CoreError::InvalidShare => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            "invalid unseal share".into(),
        ),
        CoreError::CanaryMismatch => (
            StatusCode::BAD_REQUEST,
            Code::InvalidArgument,
            code_str,
            "seal canary verification failed".into(),
        ),
        CoreError::KeyDisabled => (
            StatusCode::PRECONDITION_FAILED,
            Code::FailedPrecondition,
            code_str,
            "key is disabled".into(),
        ),
        CoreError::KeyPendingDeletion => (
            StatusCode::PRECONDITION_FAILED,
            Code::FailedPrecondition,
            code_str,
            "key is pending deletion".into(),
        ),
        CoreError::CryptoError(detail) => {
            tracing::warn!(code = code_str, detail = %detail, "cryptographic operation failed");
            (
                StatusCode::BAD_REQUEST,
                Code::InvalidArgument,
                code_str,
                "cryptographic operation failed".into(),
            )
        }
        CoreError::AuditUnavailable(detail) => {
            tracing::error!(code = code_str, detail = %detail, "audit subsystem unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Code::Unavailable,
                code_str,
                "audit subsystem unavailable".into(),
            )
        }
        CoreError::SealUnavailable(detail) => {
            tracing::error!(code = code_str, detail = %detail, "seal wrapper unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Code::Unavailable,
                code_str,
                "seal wrapper unavailable".into(),
            )
        }
        CoreError::Sealed => (
            StatusCode::SERVICE_UNAVAILABLE,
            Code::Unavailable,
            code_str,
            "vault is sealed".into(),
        ),
        CoreError::Uninitialized => (
            StatusCode::SERVICE_UNAVAILABLE,
            Code::Unavailable,
            code_str,
            "vault is not initialized".into(),
        ),
        CoreError::StorageError(detail) => {
            tracing::error!(code = code_str, detail = %detail, "storage operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Code::Internal,
                code_str,
                "storage operation failed".into(),
            )
        }
        CoreError::Internal(detail) => {
            tracing::error!(code = code_str, detail = %detail, "internal server error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Code::Internal,
                code_str,
                "internal server error".into(),
            )
        }
    }
}

/// Converts a [`CoreError`] into a sanitized [`ErrorBody`] suitable for batch item errors.
pub fn to_error_body(err: &CoreError) -> ErrorBody {
    let (_, _, code, message) = error_parts(err);
    ErrorBody { code, message }
}

/// Converts a [`CoreError`] into an Axum HTTP response.
pub fn to_http_response(err: CoreError) -> Response {
    let retry_after = match &err {
        CoreError::RateLimited { retry_after_secs } => Some(*retry_after_secs),
        _ => None,
    };
    let (status, _, code, message) = error_parts(&err);
    let mut resp = (
        status,
        Json(ErrorEnvelope {
            error: ErrorBody { code, message },
        }),
    )
        .into_response();
    if let Some(secs) = retry_after {
        if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
    }
    resp
}

/// Converts a [`CoreError`] into a Tonic gRPC [`Status`].
pub fn to_tonic_status(err: CoreError) -> Status {
    let (_, code, _, message) = error_parts(&err);
    Status::new(code, message)
}
