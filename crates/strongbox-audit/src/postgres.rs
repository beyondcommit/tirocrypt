use async_trait::async_trait;
use sqlx::error::ErrorKind;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use strongbox_core::{
    AuditEvent, AuditOutcome, AuditPage, AuditQuery, AuditSink, AuthMethod, ChainStatus, CoreError,
};
use strongbox_crypto::audit_signer::decode_hex_32;

/// PostgreSQL-backed persistent and queryable audit sink.
#[derive(Debug, Clone)]
pub struct PostgresAuditSink {
    pool: PgPool,
}

impl PostgresAuditSink {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn auth_method_to_str(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::ScopedToken => "ScopedToken",
        AuthMethod::OidcJwt => "OidcJwt",
        AuthMethod::Mtls => "Mtls",
    }
}

fn auth_method_from_str(raw: &str) -> Result<AuthMethod, CoreError> {
    match raw {
        "ScopedToken" => Ok(AuthMethod::ScopedToken),
        "OidcJwt" => Ok(AuthMethod::OidcJwt),
        "Mtls" => Ok(AuthMethod::Mtls),
        other => Err(CoreError::StorageError(format!(
            "invalid stored audit auth_method: {other}"
        ))),
    }
}

fn outcome_to_str(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Success => "Success",
        AuditOutcome::Denied => "Denied",
        AuditOutcome::Error => "Error",
    }
}

fn outcome_from_str(raw: &str) -> Result<AuditOutcome, CoreError> {
    match raw {
        "Success" => Ok(AuditOutcome::Success),
        "Denied" => Ok(AuditOutcome::Denied),
        "Error" => Ok(AuditOutcome::Error),
        other => Err(CoreError::StorageError(format!(
            "invalid stored audit outcome: {other}"
        ))),
    }
}

fn chain_status_to_str(status: ChainStatus) -> &'static str {
    match status {
        ChainStatus::Signed => "Signed",
        ChainStatus::UnsealedPending => "UnsealedPending",
    }
}

fn chain_status_from_str(raw: &str) -> Result<ChainStatus, CoreError> {
    match raw {
        "Signed" => Ok(ChainStatus::Signed),
        "UnsealedPending" => Ok(ChainStatus::UnsealedPending),
        other => Err(CoreError::StorageError(format!(
            "invalid stored audit chain_status: {other}"
        ))),
    }
}

fn to_i64_u64(value: u64, field: &str) -> Result<i64, CoreError> {
    i64::try_from(value)
        .map_err(|_| CoreError::InvalidInput(format!("{field} exceeds signed 64-bit range")))
}

fn from_i64_u64(value: i64, field: &str) -> Result<u64, CoreError> {
    u64::try_from(value)
        .map_err(|_| CoreError::StorageError(format!("invalid negative stored {field}: {value}")))
}

fn from_i64_u32(value: i64, field: &str) -> Result<u32, CoreError> {
    u32::try_from(value)
        .map_err(|_| CoreError::StorageError(format!("invalid stored {field}: {value}")))
}

fn map_pg_record_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.kind() == ErrorKind::UniqueViolation {
            return CoreError::AlreadyExists(db_err.message().into());
        }
    }
    CoreError::AuditUnavailable(err.to_string())
}

fn map_pg_read_err(err: sqlx::Error) -> CoreError {
    CoreError::StorageError(err.to_string())
}

fn decode_audit_event(row: PgRow) -> Result<AuditEvent, CoreError> {
    let auth_method_raw: Option<String> = row.try_get("auth_method").map_err(map_pg_read_err)?;
    let auth_method = auth_method_raw
        .as_deref()
        .map(auth_method_from_str)
        .transpose()?;
    let key_ver_raw: Option<i64> = row
        .try_get("resource_key_version")
        .map_err(map_pg_read_err)?;
    let resource_key_version = key_ver_raw
        .map(|v| from_i64_u32(v, "resource_key_version"))
        .transpose()?;
    let outcome_raw: String = row.try_get("outcome").map_err(map_pg_read_err)?;
    let details_raw: Option<Json<serde_json::Value>> =
        row.try_get("details_json").map_err(map_pg_read_err)?;
    let details = match details_raw {
        None | Some(Json(serde_json::Value::Null)) => None,
        Some(Json(value)) => Some(value),
    };
    let chain_status_raw: String = row.try_get("chain_status").map_err(map_pg_read_err)?;

    Ok(AuditEvent {
        event_id: row.try_get("event_id").map_err(map_pg_read_err)?,
        node_id: row.try_get("node_id").map_err(map_pg_read_err)?,
        boot_id: row.try_get("boot_id").map_err(map_pg_read_err)?,
        seq: from_i64_u64(row.try_get("seq").map_err(map_pg_read_err)?, "seq")?,
        timestamp: row.try_get("timestamp").map_err(map_pg_read_err)?,
        request_id: row.try_get("request_id").map_err(map_pg_read_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_read_err)?,
        principal_id: row.try_get("principal_id").map_err(map_pg_read_err)?,
        auth_method,
        action: row.try_get("action").map_err(map_pg_read_err)?,
        resource_key_spec: row.try_get("resource_key_spec").map_err(map_pg_read_err)?,
        resource_key_version,
        outcome: outcome_from_str(&outcome_raw)?,
        error_code: row.try_get("error_code").map_err(map_pg_read_err)?,
        aad_sha256: row.try_get("aad_sha256").map_err(map_pg_read_err)?,
        client_addr: row.try_get("client_addr").map_err(map_pg_read_err)?,
        details,
        chain_status: chain_status_from_str(&chain_status_raw)?,
        prev_hash: row.try_get("prev_hash").map_err(map_pg_read_err)?,
        event_hash: row.try_get("event_hash").map_err(map_pg_read_err)?,
        signature: row.try_get("signature").map_err(map_pg_read_err)?,
    })
}

#[async_trait]
impl AuditSink for PostgresAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        let seq = to_i64_u64(event.seq, "seq")?;
        let resource_key_version = event.resource_key_version.map(i64::from);
        let auth_method = event.auth_method.map(auth_method_to_str);
        let details_json = match event.details.as_ref() {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(Json(value)),
        };

        sqlx::query(
            "INSERT INTO audit_events (
                event_id, node_id, boot_id, seq, timestamp, request_id,
                namespace_id, principal_id, auth_method, action,
                resource_key_spec, resource_key_version, outcome, error_code,
                aad_sha256, client_addr, details_json, chain_status, prev_hash, event_hash, signature
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, $14,
                $15, $16, $17, $18, $19, $20, $21
            )",
        )
        .bind(event.event_id)
        .bind(&event.node_id)
        .bind(&event.boot_id)
        .bind(seq)
        .bind(event.timestamp)
        .bind(&event.request_id)
        .bind(event.namespace_id)
        .bind(event.principal_id.as_deref())
        .bind(auth_method)
        .bind(&event.action)
        .bind(event.resource_key_spec.as_deref())
        .bind(resource_key_version)
        .bind(outcome_to_str(event.outcome))
        .bind(event.error_code.as_deref())
        .bind(event.aad_sha256.as_deref())
        .bind(event.client_addr.as_deref())
        .bind(details_json)
        .bind(chain_status_to_str(event.chain_status))
        .bind(&event.prev_hash)
        .bind(&event.event_hash)
        .bind(event.signature.as_deref())
        .execute(&self.pool)
        .await
        .map_err(map_pg_record_err)?;

        Ok(())
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let row = sqlx::query(
            "SELECT seq, event_hash
             FROM audit_events
             WHERE node_id = $1 AND chain_status = 'Signed'
             ORDER BY seq DESC, timestamp DESC
             LIMIT 1",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_read_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let seq = from_i64_u64(row.try_get("seq").map_err(map_pg_read_err)?, "seq")?;
        let event_hash: String = row.try_get("event_hash").map_err(map_pg_read_err)?;
        let hash = decode_hex_32(&event_hash)?;
        Ok(Some((seq, hash)))
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        let limit = to_i64_u64(q.limit, "limit")?;
        let offset = to_i64_u64(q.offset, "offset")?;

        let total_i64: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM audit_events
             WHERE ($1::uuid IS NULL OR namespace_id = $1)
               AND ($2::text IS NULL OR action = $2)
               AND ($3::text IS NULL OR resource_key_spec = $3)
               AND ($4::timestamptz IS NULL OR timestamp >= $4)
               AND ($5::timestamptz IS NULL OR timestamp <= $5)",
        )
        .bind(q.namespace_id)
        .bind(q.action.as_deref())
        .bind(q.key_spec.as_deref())
        .bind(q.from)
        .bind(q.to)
        .fetch_one(&self.pool)
        .await
        .map_err(map_pg_read_err)?;

        let rows = sqlx::query(
            "SELECT
                event_id, node_id, boot_id, seq, timestamp, request_id,
                namespace_id, principal_id, auth_method, action,
                resource_key_spec, resource_key_version, outcome, error_code,
                aad_sha256, client_addr, details_json, chain_status, prev_hash, event_hash, signature
             FROM audit_events
             WHERE ($1::uuid IS NULL OR namespace_id = $1)
               AND ($2::text IS NULL OR action = $2)
               AND ($3::text IS NULL OR resource_key_spec = $3)
               AND ($4::timestamptz IS NULL OR timestamp >= $4)
               AND ($5::timestamptz IS NULL OR timestamp <= $5)
             ORDER BY timestamp DESC, seq DESC, event_id DESC
             LIMIT $6 OFFSET $7",
        )
        .bind(q.namespace_id)
        .bind(q.action.as_deref())
        .bind(q.key_spec.as_deref())
        .bind(q.from)
        .bind(q.to)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_read_err)?;

        let events = rows
            .into_iter()
            .map(decode_audit_event)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(AuditPage {
            events,
            total: from_i64_u64(total_i64, "total")?,
            offset: q.offset,
            limit: q.limit,
        })
    }
}
