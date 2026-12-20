use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use futures_util::stream;
use sqlx::error::ErrorKind;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use vault_core::{
    AlgorithmParams, BoxStream, CipherAlgorithm, CoreError, InvalidationEvent, KeySpec,
    KeyUsageFlags, KeyVersion, Namespace, Policy, PolicyBinding, PolicyRule, PurgeCandidate,
    RotationCandidate, RotationPolicy, SealMetadata, ServiceTokenMetadata, ServiceTokenRecord,
    StorageBackend,
};
use uuid::Uuid;

use crate::{
    format_ts, from_i64_u32, from_i64_u64, from_i64_u8, key_state_from_parts, key_state_to_parts,
    parse_ts, parse_uuid, subject_type_from_str, subject_type_to_str, to_i64_u64,
    token_hash_from_bytes, validate_create_key_spec, validate_rotate_version,
    version_state_from_str, version_state_to_str,
};

static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

/// Persistent SQLite [`StorageBackend`] with WAL mode and foreign keys enabled.
#[derive(Debug, Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
}

impl SqliteStorage {
    pub async fn connect(database_url: &str) -> Result<Self, CoreError> {
        let is_memory = database_url == ":memory:"
            || database_url == "sqlite::memory:"
            || (database_url.contains("mode=memory") && !database_url.contains("cache=shared"));

        let base_opts = if database_url == ":memory:" || database_url == "sqlite::memory:" {
            SqliteConnectOptions::new().in_memory(true)
        } else {
            SqliteConnectOptions::from_str(database_url)
                .map_err(|e| CoreError::StorageError(format!("invalid sqlite url: {e}")))?
        };

        let mut opts = base_opts
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }

        let max_connections = if is_memory { 1 } else { 8 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .connect_with(opts)
            .await
            .map_err(map_sqlite_err)?;

        SQLITE_MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| CoreError::StorageError(format!("sqlite migration failed: {e}")))?;

        Ok(Self { pool })
    }
}

fn map_sqlite_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        match db_err.kind() {
            ErrorKind::UniqueViolation => return CoreError::AlreadyExists(db_err.message().into()),
            ErrorKind::ForeignKeyViolation => return CoreError::NotFound(db_err.message().into()),
            _ => {}
        }
    }
    CoreError::StorageError(err.to_string())
}

fn parse_opt_ts(raw: Option<String>) -> Result<Option<OffsetDateTime>, CoreError> {
    raw.as_deref().map(parse_ts).transpose()
}

fn decode_namespace(row: SqliteRow) -> Result<Namespace, CoreError> {
    Ok(Namespace {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        name: row.try_get("name").map_err(map_sqlite_err)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
        deleted_at: parse_opt_ts(row.try_get("deleted_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_key_spec(row: SqliteRow) -> Result<KeySpec, CoreError> {
    let algorithm_id = from_i64_u8(row.try_get("algorithm").map_err(map_sqlite_err)?, "algorithm")?;
    let algorithm_params_raw: String = row.try_get("algorithm_params").map_err(map_sqlite_err)?;
    let algorithm_params: AlgorithmParams = serde_json::from_str(&algorithm_params_raw)
        .map_err(|e| CoreError::StorageError(format!("invalid algorithm_params json: {e}")))?;
    let allowed_ops_bits = from_i64_u8(
        row.try_get("allowed_ops").map_err(map_sqlite_err)?,
        "allowed_ops",
    )?;
    let allowed_ops = KeyUsageFlags::from_bits(allowed_ops_bits).ok_or_else(|| {
        CoreError::StorageError(format!("invalid allowed_ops bits: {allowed_ops_bits}"))
    })?;
    let interval_raw: Option<i64> = row
        .try_get("rotation_interval_secs")
        .map_err(map_sqlite_err)?;
    let interval_secs = interval_raw
        .map(|v| from_i64_u64(v, "rotation_interval_secs"))
        .transpose()?;
    let state_str: String = row.try_get("state").map_err(map_sqlite_err)?;
    let delete_after = parse_opt_ts(row.try_get("delete_after").map_err(map_sqlite_err)?)?;

    Ok(KeySpec {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        namespace_id: parse_uuid(
            &row.try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?,
        name: row.try_get("name").map_err(map_sqlite_err)?,
        algorithm: CipherAlgorithm::from_u8(algorithm_id)?,
        algorithm_params,
        allowed_ops,
        current_version: from_i64_u32(
            row.try_get("current_version").map_err(map_sqlite_err)?,
            "current_version",
        )?,
        min_decryption_version: from_i64_u32(
            row.try_get("min_decryption_version")
                .map_err(map_sqlite_err)?,
            "min_decryption_version",
        )?,
        require_aad: row.try_get::<i64, _>("require_aad").map_err(map_sqlite_err)? != 0,
        max_payload_bytes: from_i64_u32(
            row.try_get("max_payload_bytes").map_err(map_sqlite_err)?,
            "max_payload_bytes",
        )?,
        rotation_policy: RotationPolicy {
            auto_rotate: row.try_get::<i64, _>("auto_rotate").map_err(map_sqlite_err)? != 0,
            interval_secs,
            next_rotation_at: parse_opt_ts(
                row.try_get("next_rotation_at").map_err(map_sqlite_err)?,
            )?,
        },
        state: key_state_from_parts(&state_str, delete_after)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
        updated_at: parse_ts(&row.try_get::<String, _>("updated_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_key_version(row: SqliteRow) -> Result<KeyVersion, CoreError> {
    let state_str: String = row.try_get("state").map_err(map_sqlite_err)?;
    Ok(KeyVersion {
        key_spec_id: parse_uuid(
            &row.try_get::<String, _>("key_spec_id")
                .map_err(map_sqlite_err)?,
        )?,
        version: from_i64_u32(row.try_get("version").map_err(map_sqlite_err)?, "version")?,
        wrapped_dek: row.try_get("wrapped_dek").map_err(map_sqlite_err)?,
        wrap_nonce: row.try_get("wrap_nonce").map_err(map_sqlite_err)?,
        state: version_state_from_str(&state_str)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_policy(row: SqliteRow) -> Result<Policy, CoreError> {
    let rules_raw: String = row.try_get("rules").map_err(map_sqlite_err)?;
    let rules: Vec<PolicyRule> = serde_json::from_str(&rules_raw)
        .map_err(|e| CoreError::StorageError(format!("invalid policy rules json: {e}")))?;
    Ok(Policy {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        namespace_id: parse_uuid(
            &row.try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?,
        name: row.try_get("name").map_err(map_sqlite_err)?,
        rules,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
        updated_at: parse_ts(&row.try_get::<String, _>("updated_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_policy_binding(row: SqliteRow) -> Result<PolicyBinding, CoreError> {
    let subject_type_raw: String = row.try_get("subject_type").map_err(map_sqlite_err)?;
    Ok(PolicyBinding {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        namespace_id: parse_uuid(
            &row.try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?,
        policy_id: parse_uuid(
            &row.try_get::<String, _>("policy_id")
                .map_err(map_sqlite_err)?,
        )?,
        subject_type: subject_type_from_str(&subject_type_raw)?,
        subject_id: row.try_get("subject_id").map_err(map_sqlite_err)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_token_record(row: SqliteRow) -> Result<ServiceTokenRecord, CoreError> {
    let hash_bytes: Vec<u8> = row.try_get("token_hash").map_err(map_sqlite_err)?;
    let policy_ids_raw: String = row.try_get("policy_ids").map_err(map_sqlite_err)?;
    let policy_ids: Vec<Uuid> = serde_json::from_str(&policy_ids_raw)
        .map_err(|e| CoreError::StorageError(format!("invalid token policy_ids json: {e}")))?;
    Ok(ServiceTokenRecord {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        namespace_id: parse_uuid(
            &row.try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?,
        name: row.try_get("name").map_err(map_sqlite_err)?,
        token_hash: token_hash_from_bytes(&hash_bytes)?,
        policy_ids,
        created_by: row.try_get("created_by").map_err(map_sqlite_err)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
        expires_at: parse_ts(&row.try_get::<String, _>("expires_at").map_err(map_sqlite_err)?)?,
        revoked_at: parse_opt_ts(row.try_get("revoked_at").map_err(map_sqlite_err)?)?,
    })
}

fn decode_token_metadata(row: SqliteRow) -> Result<ServiceTokenMetadata, CoreError> {
    let policy_ids_raw: String = row.try_get("policy_ids").map_err(map_sqlite_err)?;
    let policy_ids: Vec<Uuid> = serde_json::from_str(&policy_ids_raw)
        .map_err(|e| CoreError::StorageError(format!("invalid token policy_ids json: {e}")))?;
    Ok(ServiceTokenMetadata {
        id: parse_uuid(&row.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
        namespace_id: parse_uuid(
            &row.try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?,
        name: row.try_get("name").map_err(map_sqlite_err)?,
        policy_ids,
        created_by: row.try_get("created_by").map_err(map_sqlite_err)?,
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
        expires_at: parse_ts(&row.try_get::<String, _>("expires_at").map_err(map_sqlite_err)?)?,
        revoked_at: parse_opt_ts(row.try_get("revoked_at").map_err(map_sqlite_err)?)?,
    })
}

#[async_trait]
impl StorageBackend for SqliteStorage {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError> {
        let row = sqlx::query(
            "SELECT seal_type, threshold, shares, canary_ciphertext, canary_nonce, \
                    generation, wrapped_rk, wrapped_rk_nonce, \
                    auto_seal_ciphertext, auto_seal_key_id, auto_seal_mechanism, created_at \
             FROM seal_metadata WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;

        row.map(|r| {
            Ok(SealMetadata {
                seal_type: r.try_get("seal_type").map_err(map_sqlite_err)?,
                threshold: from_i64_u8(r.try_get("threshold").map_err(map_sqlite_err)?, "threshold")?,
                shares: from_i64_u8(r.try_get("shares").map_err(map_sqlite_err)?, "shares")?,
                canary_ciphertext: r.try_get("canary_ciphertext").map_err(map_sqlite_err)?,
                canary_nonce: r.try_get("canary_nonce").map_err(map_sqlite_err)?,
                generation: from_i64_u32(
                    r.try_get("generation").map_err(map_sqlite_err)?,
                    "generation",
                )?,
                wrapped_rk: r.try_get("wrapped_rk").map_err(map_sqlite_err)?,
                wrapped_rk_nonce: r.try_get("wrapped_rk_nonce").map_err(map_sqlite_err)?,
                auto_seal_ciphertext: r
                    .try_get("auto_seal_ciphertext")
                    .map_err(map_sqlite_err)?,
                auto_seal_key_id: r.try_get("auto_seal_key_id").map_err(map_sqlite_err)?,
                auto_seal_mechanism: r.try_get("auto_seal_mechanism").map_err(map_sqlite_err)?,
                created_at: parse_ts(&r.try_get::<String, _>("created_at").map_err(map_sqlite_err)?)?,
            })
        })
        .transpose()
    }

    async fn save_seal_metadata(&self, metadata: &SealMetadata) -> Result<(), CoreError> {
        sqlx::query(
            "INSERT INTO seal_metadata \
             (id, seal_type, threshold, shares, canary_ciphertext, canary_nonce, \
              generation, wrapped_rk, wrapped_rk_nonce, \
              auto_seal_ciphertext, auto_seal_key_id, auto_seal_mechanism, created_at) \
             VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&metadata.seal_type)
        .bind(i64::from(metadata.threshold))
        .bind(i64::from(metadata.shares))
        .bind(&metadata.canary_ciphertext)
        .bind(&metadata.canary_nonce)
        .bind(i64::from(metadata.generation))
        .bind(metadata.wrapped_rk.as_deref())
        .bind(metadata.wrapped_rk_nonce.as_deref())
        .bind(metadata.auto_seal_ciphertext.as_deref())
        .bind(metadata.auto_seal_key_id.as_deref())
        .bind(metadata.auto_seal_mechanism.as_deref())
        .bind(format_ts(metadata.created_at))
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.kind() == ErrorKind::UniqueViolation {
                    return CoreError::AlreadyInitialized;
                }
            }
            map_sqlite_err(err)
        })?;
        Ok(())
    }

    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_sqlite_err)?;

        let row = sqlx::query("SELECT generation FROM seal_metadata WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlite_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Err(CoreError::Uninitialized);
        };
        let current_generation = from_i64_u32(
            row.try_get("generation").map_err(map_sqlite_err)?,
            "generation",
        )?;
        if current_generation != expected_generation {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Err(CoreError::Conflict(format!(
                "seal metadata generation mismatch: expected {expected_generation}, found {current_generation}"
            )));
        }

        let res = sqlx::query(
            "UPDATE seal_metadata SET \
                seal_type = ?, threshold = ?, shares = ?, canary_ciphertext = ?, \
                canary_nonce = ?, generation = ?, wrapped_rk = ?, wrapped_rk_nonce = ?, \
                auto_seal_ciphertext = ?, auto_seal_key_id = ?, auto_seal_mechanism = ?, \
                created_at = ? \
             WHERE id = 1 AND generation = ?",
        )
        .bind(&metadata.seal_type)
        .bind(i64::from(metadata.threshold))
        .bind(i64::from(metadata.shares))
        .bind(&metadata.canary_ciphertext)
        .bind(&metadata.canary_nonce)
        .bind(i64::from(metadata.generation))
        .bind(metadata.wrapped_rk.as_deref())
        .bind(metadata.wrapped_rk_nonce.as_deref())
        .bind(metadata.auto_seal_ciphertext.as_deref())
        .bind(metadata.auto_seal_key_id.as_deref())
        .bind(metadata.auto_seal_mechanism.as_deref())
        .bind(format_ts(metadata.created_at))
        .bind(i64::from(expected_generation))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        if res.rows_affected() != 1 {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Err(CoreError::Conflict(format!(
                "seal metadata generation mismatch: expected {expected_generation}"
            )));
        }

        tx.commit().await.map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError> {
        sqlx::query(
            "INSERT INTO namespaces (id, name, created_at, deleted_at) VALUES (?, ?, ?, ?)",
        )
        .bind(ns.id.to_string())
        .bind(&ns.name)
        .bind(format_ts(ns.created_at))
        .bind(ns.deleted_at.map(format_ts))
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError> {
        let row = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_namespace).transpose()
    }

    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError> {
        let row = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_namespace).transpose()
    }

    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_namespace).collect()
    }

    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError> {
        validate_create_key_spec(spec, initial_version)?;
        let params_json = serde_json::to_string(&spec.algorithm_params)
            .map_err(|e| CoreError::Internal(format!("serialize algorithm_params: {e}")))?;
        let interval_secs = spec
            .rotation_policy
            .interval_secs
            .map(|v| to_i64_u64(v, "rotation_interval_secs"))
            .transpose()?;
        let (state_str, delete_after) = key_state_to_parts(&spec.state);

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_sqlite_err)?;

        sqlx::query(
            "INSERT INTO key_specs \
             (id, namespace_id, name, algorithm, algorithm_params, allowed_ops, current_version, \
              min_decryption_version, require_aad, max_payload_bytes, auto_rotate, \
              rotation_interval_secs, next_rotation_at, state, delete_after, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(spec.id.to_string())
        .bind(spec.namespace_id.to_string())
        .bind(&spec.name)
        .bind(i64::from(spec.algorithm.as_u8()))
        .bind(params_json)
        .bind(i64::from(spec.allowed_ops.bits()))
        .bind(i64::from(spec.current_version))
        .bind(i64::from(spec.min_decryption_version))
        .bind(i64::from(spec.require_aad))
        .bind(i64::from(spec.max_payload_bytes))
        .bind(i64::from(spec.rotation_policy.auto_rotate))
        .bind(interval_secs)
        .bind(spec.rotation_policy.next_rotation_at.map(format_ts))
        .bind(state_str)
        .bind(delete_after.map(format_ts))
        .bind(format_ts(spec.created_at))
        .bind(format_ts(spec.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        sqlx::query(
            "INSERT INTO key_versions (key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(initial_version.key_spec_id.to_string())
        .bind(i64::from(initial_version.version))
        .bind(&initial_version.wrapped_dek)
        .bind(&initial_version.wrap_nonce)
        .bind(version_state_to_str(initial_version.state))
        .bind(format_ts(initial_version.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        tx.commit().await.map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn get_key_spec_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<KeySpec>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs WHERE namespace_id = ? AND name = ?",
        )
        .bind(namespace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_key_spec).transpose()
    }

    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_key_spec).transpose()
    }

    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs WHERE namespace_id = ? ORDER BY created_at ASC, id ASC",
        )
        .bind(namespace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_key_spec).collect()
    }

    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError> {
        let params_json = serde_json::to_string(&spec.algorithm_params)
            .map_err(|e| CoreError::Internal(format!("serialize algorithm_params: {e}")))?;
        let interval_secs = spec
            .rotation_policy
            .interval_secs
            .map(|v| to_i64_u64(v, "rotation_interval_secs"))
            .transpose()?;
        let (state_str, delete_after) = key_state_to_parts(&spec.state);

        let res = sqlx::query(
            "UPDATE key_specs SET \
                algorithm_params = ?, allowed_ops = ?, \
                min_decryption_version = ?, require_aad = ?, max_payload_bytes = ?, \
                auto_rotate = ?, rotation_interval_secs = ?, next_rotation_at = ?, \
                state = ?, delete_after = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(params_json)
        .bind(i64::from(spec.allowed_ops.bits()))
        .bind(i64::from(spec.min_decryption_version))
        .bind(i64::from(spec.require_aad))
        .bind(i64::from(spec.max_payload_bytes))
        .bind(i64::from(spec.rotation_policy.auto_rotate))
        .bind(interval_secs)
        .bind(spec.rotation_policy.next_rotation_at.map(format_ts))
        .bind(state_str)
        .bind(delete_after.map(format_ts))
        .bind(format_ts(spec.updated_at))
        .bind(spec.id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;

        if res.rows_affected() == 0 {
            return Err(CoreError::NotFound(format!("key spec {}", spec.id)));
        }
        Ok(())
    }

    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError> {
        let row = sqlx::query(
            "SELECT key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at \
             FROM key_versions WHERE key_spec_id = ? AND version = ?",
        )
        .bind(key_spec_id.to_string())
        .bind(i64::from(version))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_key_version).transpose()
    }

    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError> {
        let rows = sqlx::query(
            "SELECT key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at \
             FROM key_versions WHERE key_spec_id = ? ORDER BY version ASC",
        )
        .bind(key_spec_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_key_version).collect()
    }

    async fn list_due_rotations(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationCandidate>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, current_version, next_rotation_at \
             FROM key_specs \
             WHERE state = 'Active' AND auto_rotate = 1 \
               AND next_rotation_at IS NOT NULL AND next_rotation_at <= ? \
             ORDER BY next_rotation_at ASC, id ASC",
        )
        .bind(format_ts(now))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(RotationCandidate {
                    key_spec_id: parse_uuid(&r.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
                    namespace_id: parse_uuid(
                        &r.try_get::<String, _>("namespace_id")
                            .map_err(map_sqlite_err)?,
                    )?,
                    expected_version: from_i64_u32(
                        r.try_get("current_version").map_err(map_sqlite_err)?,
                        "current_version",
                    )?,
                    next_rotation_at: parse_ts(
                        &r.try_get::<String, _>("next_rotation_at")
                            .map_err(map_sqlite_err)?,
                    )?,
                })
            })
            .collect()
    }

    async fn try_rotate_key_spec(
        &self,
        key_spec_id: Uuid,
        expected_current_version: u32,
        require_due_at: Option<OffsetDateTime>,
        new_version: KeyVersion,
        next_rotation_at: Option<OffsetDateTime>,
    ) -> Result<Option<KeySpec>, CoreError> {
        validate_rotate_version(key_spec_id, expected_current_version, &new_version)?;
        let due_str = require_due_at.map(format_ts);
        let id_str = key_spec_id.to_string();

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_sqlite_err)?;

        let row = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs \
             WHERE id = ? AND current_version = ? \
               AND (? IS NULL OR (state = 'Active' AND auto_rotate = 1 AND next_rotation_at IS NOT NULL AND next_rotation_at <= ?))",
        )
        .bind(&id_str)
        .bind(i64::from(expected_current_version))
        .bind(&due_str)
        .bind(&due_str)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Ok(None);
        };
        let mut spec = decode_key_spec(row)?;

        sqlx::query(
            "UPDATE key_versions SET state = 'DecryptOnly' \
             WHERE key_spec_id = ? AND version = ? AND state = 'Active'",
        )
        .bind(&id_str)
        .bind(i64::from(expected_current_version))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        sqlx::query(
            "INSERT INTO key_versions (key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id_str)
        .bind(i64::from(new_version.version))
        .bind(&new_version.wrapped_dek)
        .bind(&new_version.wrap_nonce)
        .bind(version_state_to_str(new_version.state))
        .bind(format_ts(new_version.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        sqlx::query(
            "UPDATE key_specs SET current_version = ?, next_rotation_at = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(i64::from(new_version.version))
        .bind(next_rotation_at.map(format_ts))
        .bind(format_ts(new_version.created_at))
        .bind(&id_str)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        tx.commit().await.map_err(map_sqlite_err)?;

        spec.current_version = new_version.version;
        spec.rotation_policy.next_rotation_at = next_rotation_at;
        spec.updated_at = new_version.created_at;
        Ok(Some(spec))
    }

    async fn list_due_purges(&self, now: OffsetDateTime) -> Result<Vec<PurgeCandidate>, CoreError> {
        let rows = sqlx::query(
            "SELECT ks.id, ks.namespace_id, ks.name, ks.delete_after \
             FROM key_specs ks \
             WHERE ks.state = 'PendingDeletion' \
               AND ks.delete_after IS NOT NULL AND ks.delete_after <= ? \
               AND EXISTS ( \
                   SELECT 1 FROM key_versions kv \
                   WHERE kv.key_spec_id = ks.id AND kv.state != 'Destroyed' \
               ) \
             ORDER BY ks.delete_after ASC, ks.id ASC",
        )
        .bind(format_ts(now))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(PurgeCandidate {
                    key_spec_id: parse_uuid(&r.try_get::<String, _>("id").map_err(map_sqlite_err)?)?,
                    namespace_id: parse_uuid(
                        &r.try_get::<String, _>("namespace_id")
                            .map_err(map_sqlite_err)?,
                    )?,
                    name: r.try_get("name").map_err(map_sqlite_err)?,
                    delete_after: parse_ts(
                        &r.try_get::<String, _>("delete_after")
                            .map_err(map_sqlite_err)?,
                    )?,
                })
            })
            .collect()
    }

    async fn purge_key_spec(
        &self,
        key_spec_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let id_str = key_spec_id.to_string();
        let now_str = format_ts(now);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_sqlite_err)?;

        let eligible = sqlx::query(
            "SELECT id FROM key_specs \
             WHERE id = ? AND state = 'PendingDeletion' \
               AND delete_after IS NOT NULL AND delete_after <= ?",
        )
        .bind(&id_str)
        .bind(&now_str)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        if eligible.is_none() {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Ok(false);
        }

        let res = sqlx::query(
            "UPDATE key_versions SET wrapped_dek = X'', wrap_nonce = X'', state = 'Destroyed' \
             WHERE key_spec_id = ? \
               AND (state != 'Destroyed' OR length(wrapped_dek) > 0 OR length(wrap_nonce) > 0)",
        )
        .bind(&id_str)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Ok(false);
        }

        sqlx::query("UPDATE key_specs SET updated_at = ? WHERE id = ?")
            .bind(&now_str)
            .bind(&id_str)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlite_err)?;

        tx.commit().await.map_err(map_sqlite_err)?;
        Ok(true)
    }

    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE key_versions SET wrapped_dek = X'', wrap_nonce = X'', state = 'Destroyed' \
             WHERE key_spec_id = ? AND version < ? \
               AND (state != 'Destroyed' OR length(wrapped_dek) > 0 OR length(wrap_nonce) > 0)",
        )
        .bind(key_spec_id.to_string())
        .bind(i64::from(below_version))
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        Ok(res.rows_affected())
    }

    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let rules_json = serde_json::to_string(&policy.rules)
            .map_err(|e| CoreError::Internal(format!("serialize policy rules: {e}")))?;
        sqlx::query(
            "INSERT INTO policies (id, namespace_id, name, rules, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(policy.id.to_string())
        .bind(policy.namespace_id.to_string())
        .bind(&policy.name)
        .bind(rules_json)
        .bind(format_ts(policy.created_at))
        .bind(format_ts(policy.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let rules_json = serde_json::to_string(&policy.rules)
            .map_err(|e| CoreError::Internal(format!("serialize policy rules: {e}")))?;
        let res = sqlx::query(
            "UPDATE policies SET rules = ?, updated_at = ? WHERE id = ? AND namespace_id = ?",
        )
        .bind(rules_json)
        .bind(format_ts(policy.updated_at))
        .bind(policy.id.to_string())
        .bind(policy.namespace_id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        if res.rows_affected() == 0 {
            return Err(CoreError::NotFound(format!("policy {}", policy.id)));
        }
        Ok(())
    }

    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE namespace_id = ? AND name = ?",
        )
        .bind(namespace_id.to_string())
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_policy).transpose()
    }

    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_policy).transpose()
    }

    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE namespace_id = ? ORDER BY created_at ASC, id ASC",
        )
        .bind(namespace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_policy).collect()
    }

    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError> {
        let res = sqlx::query("DELETE FROM policies WHERE namespace_id = ? AND name = ?")
            .bind(namespace_id.to_string())
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(map_sqlite_err)?;
        if res.rows_affected() == 0 {
            return Err(CoreError::NotFound(format!("policy {name}")));
        }
        Ok(())
    }

    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_sqlite_err)?;
        let policy_row = sqlx::query("SELECT namespace_id FROM policies WHERE id = ?")
            .bind(binding.policy_id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlite_err)?;
        let Some(policy_row) = policy_row else {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Err(CoreError::NotFound(format!("policy {}", binding.policy_id)));
        };
        let policy_ns = parse_uuid(
            &policy_row
                .try_get::<String, _>("namespace_id")
                .map_err(map_sqlite_err)?,
        )?;
        if policy_ns != binding.namespace_id {
            tx.rollback().await.map_err(map_sqlite_err)?;
            return Err(CoreError::InvalidInput(
                "policy binding namespace does not match policy namespace".into(),
            ));
        }

        sqlx::query(
            "INSERT INTO policy_bindings (id, namespace_id, policy_id, subject_type, subject_id, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(binding.id.to_string())
        .bind(binding.namespace_id.to_string())
        .bind(binding.policy_id.to_string())
        .bind(subject_type_to_str(binding.subject_type))
        .bind(&binding.subject_id)
        .bind(format_ts(binding.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlite_err)?;

        tx.commit().await.map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        let res =
            sqlx::query("DELETE FROM policy_bindings WHERE namespace_id = ? AND id = ?")
                .bind(namespace_id.to_string())
                .bind(binding_id.to_string())
                .execute(&self.pool)
                .await
                .map_err(map_sqlite_err)?;
        if res.rows_affected() == 0 {
            return Err(CoreError::NotFound(format!("policy binding {binding_id}")));
        }
        Ok(())
    }

    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, policy_id, subject_type, subject_id, created_at \
             FROM policy_bindings WHERE policy_id = ? ORDER BY created_at ASC, id ASC",
        )
        .bind(policy_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_policy_binding).collect()
    }

    async fn list_policies_for_principal(
        &self,
        namespace_id: Uuid,
        subject_ids: &[String],
    ) -> Result<Vec<Policy>, CoreError> {
        if subject_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ns_str = namespace_id.to_string();
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT DISTINCT p.id, p.namespace_id, p.name, p.rules, p.created_at, p.updated_at \
             FROM policies p \
             INNER JOIN policy_bindings pb ON pb.policy_id = p.id \
             WHERE p.namespace_id = ",
        );
        qb.push_bind(&ns_str);
        qb.push(" AND pb.namespace_id = ");
        qb.push_bind(&ns_str);
        qb.push(" AND pb.subject_id IN (");
        let mut separated = qb.separated(", ");
        for subject in subject_ids {
            separated.push_bind(subject);
        }
        separated.push_unseparated(") ORDER BY p.created_at ASC, p.id ASC");

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_policy).collect()
    }

    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError> {
        let policy_ids_json = serde_json::to_string(&token.policy_ids)
            .map_err(|e| CoreError::Internal(format!("serialize token policy_ids: {e}")))?;
        sqlx::query(
            "INSERT INTO service_tokens \
             (id, namespace_id, name, token_hash, policy_ids, created_by, created_at, expires_at, revoked_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.namespace_id.to_string())
        .bind(&token.name)
        .bind(token.token_hash.as_slice())
        .bind(policy_ids_json)
        .bind(&token.created_by)
        .bind(format_ts(token.created_at))
        .bind(format_ts(token.expires_at))
        .bind(token.revoked_at.map(format_ts))
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, token_hash, policy_ids, created_by, \
                    created_at, expires_at, revoked_at \
             FROM service_tokens WHERE token_hash = ?",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_token_record).transpose()
    }

    async fn get_token_by_id(
        &self,
        namespace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, token_hash, policy_ids, created_by, \
                    created_at, expires_at, revoked_at \
             FROM service_tokens WHERE namespace_id = ? AND id = ?",
        )
        .bind(namespace_id.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        row.map(decode_token_record).transpose()
    }

    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            "UPDATE service_tokens SET revoked_at = ? \
             WHERE namespace_id = ? AND id = ? AND revoked_at IS NULL",
        )
        .bind(format_ts(revoked_at))
        .bind(namespace_id.to_string())
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_tokens(
        &self,
        namespace_id: Uuid,
    ) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, policy_ids, created_by, \
                    created_at, expires_at, revoked_at \
             FROM service_tokens WHERE namespace_id = ? ORDER BY created_at DESC, id DESC",
        )
        .bind(namespace_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlite_err)?;
        rows.into_iter().map(decode_token_metadata).collect()
    }

    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError> {
        Ok(Box::pin(stream::pending()))
    }
}
