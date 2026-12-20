pub mod memory;
pub mod postgres;
pub mod sqlite;

pub use memory::InMemoryStorage;
pub use postgres::PostgresStorage;
pub use sqlite::SqliteStorage;

use chrono::{DateTime, SecondsFormat, Utc};
use vault_core::{CoreError, KeySpec, KeyState, KeyVersion, SubjectType, VersionState};
use uuid::Uuid;

pub(crate) const INVALIDATION_CHANNEL: &str = vault_core::brand::INVALIDATION_CHANNEL;

pub(crate) fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_ts(raw: &str) -> Result<DateTime<Utc>, CoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| CoreError::StorageError(format!("invalid stored timestamp '{raw}': {e}")))
}

pub(crate) fn parse_uuid(raw: &str) -> Result<Uuid, CoreError> {
    Uuid::parse_str(raw)
        .map_err(|e| CoreError::StorageError(format!("invalid stored uuid '{raw}': {e}")))
}

pub(crate) fn key_state_to_parts(state: &KeyState) -> (&'static str, Option<DateTime<Utc>>) {
    match state {
        KeyState::Active => ("Active", None),
        KeyState::DecryptOnly => ("DecryptOnly", None),
        KeyState::Disabled => ("Disabled", None),
        KeyState::PendingDeletion { delete_after } => ("PendingDeletion", Some(*delete_after)),
    }
}

pub(crate) fn key_state_from_parts(
    state: &str,
    delete_after: Option<DateTime<Utc>>,
) -> Result<KeyState, CoreError> {
    match (state, delete_after) {
        ("Active", None) => Ok(KeyState::Active),
        ("DecryptOnly", None) => Ok(KeyState::DecryptOnly),
        ("Disabled", None) => Ok(KeyState::Disabled),
        ("PendingDeletion", Some(delete_after)) => Ok(KeyState::PendingDeletion { delete_after }),
        _ => Err(CoreError::StorageError(format!(
            "invalid stored key state: {state}"
        ))),
    }
}

pub(crate) fn version_state_to_str(state: VersionState) -> &'static str {
    match state {
        VersionState::Active => "Active",
        VersionState::DecryptOnly => "DecryptOnly",
        VersionState::Destroyed => "Destroyed",
    }
}

pub(crate) fn version_state_from_str(state: &str) -> Result<VersionState, CoreError> {
    match state {
        "Active" => Ok(VersionState::Active),
        "DecryptOnly" => Ok(VersionState::DecryptOnly),
        "Destroyed" => Ok(VersionState::Destroyed),
        other => Err(CoreError::StorageError(format!(
            "invalid stored version state: {other}"
        ))),
    }
}

pub(crate) fn subject_type_to_str(subject_type: SubjectType) -> &'static str {
    match subject_type {
        SubjectType::Principal => "Principal",
        SubjectType::Role => "Role",
    }
}

pub(crate) fn subject_type_from_str(subject_type: &str) -> Result<SubjectType, CoreError> {
    match subject_type {
        "Principal" => Ok(SubjectType::Principal),
        "Role" => Ok(SubjectType::Role),
        other => Err(CoreError::StorageError(format!(
            "invalid stored subject type: {other}"
        ))),
    }
}

pub(crate) fn to_i64_u64(value: u64, field: &str) -> Result<i64, CoreError> {
    i64::try_from(value)
        .map_err(|_| CoreError::InvalidInput(format!("{field} exceeds signed 64-bit range")))
}

pub(crate) fn from_i64_u64(value: i64, field: &str) -> Result<u64, CoreError> {
    u64::try_from(value)
        .map_err(|_| CoreError::StorageError(format!("invalid negative stored {field}: {value}")))
}

pub(crate) fn from_i64_u32(value: i64, field: &str) -> Result<u32, CoreError> {
    u32::try_from(value)
        .map_err(|_| CoreError::StorageError(format!("invalid stored {field}: {value}")))
}

pub(crate) fn from_i64_u8(value: i64, field: &str) -> Result<u8, CoreError> {
    u8::try_from(value)
        .map_err(|_| CoreError::StorageError(format!("invalid stored {field}: {value}")))
}

pub(crate) fn token_hash_from_bytes(bytes: &[u8]) -> Result<[u8; 32], CoreError> {
    bytes.try_into().map_err(|_| {
        CoreError::StorageError(format!(
            "invalid stored token_hash length: expected 32, got {}",
            bytes.len()
        ))
    })
}

pub(crate) fn validate_create_key_spec(
    spec: &KeySpec,
    initial_version: &KeyVersion,
) -> Result<(), CoreError> {
    if initial_version.key_spec_id != spec.id {
        return Err(CoreError::InvalidInput(
            "initial_version.key_spec_id must match spec.id".into(),
        ));
    }
    if initial_version.version != spec.current_version {
        return Err(CoreError::InvalidInput(
            "initial_version.version must match spec.current_version".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_rotate_version(
    key_spec_id: Uuid,
    expected_current_version: u32,
    new_version: &KeyVersion,
) -> Result<(), CoreError> {
    if new_version.key_spec_id != key_spec_id {
        return Err(CoreError::InvalidInput(
            "new_version.key_spec_id must match key_spec_id".into(),
        ));
    }
    let Some(next) = expected_current_version.checked_add(1) else {
        return Err(CoreError::InvalidInput(
            "key version overflow during rotation".into(),
        ));
    };
    if new_version.version != next {
        return Err(CoreError::InvalidInput(format!(
            "new_version.version must equal {next}, got {}",
            new_version.version
        )));
    }
    Ok(())
}
