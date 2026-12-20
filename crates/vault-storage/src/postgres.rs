use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use sqlx::error::ErrorKind;
use sqlx::postgres::{PgListener, PgPoolOptions, PgRow};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use vault_core::{
    AlgorithmParams, BoxStream, CipherAlgorithm, CoreError, InvalidationEvent, KeySpec,
    KeyUsageFlags, KeyVersion, Namespace, Policy, PolicyBinding, PolicyRule, PurgeCandidate,
    RotationCandidate, RotationPolicy, SealMetadata, ServiceTokenMetadata, ServiceTokenRecord,
    StorageBackend,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::{
    from_i64_u32, from_i64_u64, from_i64_u8, key_state_from_parts, key_state_to_parts,
    subject_type_from_str, subject_type_to_str, to_i64_u64, token_hash_from_bytes,
    validate_create_key_spec, validate_rotate_version, version_state_from_str,
    version_state_to_str, INVALIDATION_CHANNEL,
};

static POSTGRES_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const INVALIDATION_BUFFER: usize = 256;

/// Production multi-node HA PostgreSQL [`StorageBackend`] with `LISTEN/NOTIFY` invalidations.
#[derive(Debug, Clone)]
pub struct PostgresStorage {
    pool: PgPool,
}

impl PostgresStorage {
    /// Connects to PostgreSQL, runs embedded migrations, and returns a storage handle.
    ///
    /// Note: each active [`StorageBackend::subscribe_invalidations`] stream permanently
    /// holds one connection from the shared [`PgPool`]. Ensure `max_connections` exceeds
    /// the number of active subscribers (for example, `>= 2` for a single node with one
    /// invalidation listener) so regular queries and audit writes never starve.
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, CoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(database_url)
            .await
            .map_err(map_pg_err)?;

        POSTGRES_MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| CoreError::StorageError(format!("postgres migration failed: {e}")))?;

        Ok(Self { pool })
    }

    /// Exposes the underlying [`PgPool`] so `vault-audit`'s `PostgresAuditSink` shares it.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn map_pg_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        match db_err.kind() {
            ErrorKind::UniqueViolation => return CoreError::AlreadyExists(db_err.message().into()),
            ErrorKind::ForeignKeyViolation => return CoreError::NotFound(db_err.message().into()),
            _ => {}
        }
    }
    CoreError::StorageError(err.to_string())
}

async fn notify_invalidation(
    tx: &mut Transaction<'_, Postgres>,
    event: &InvalidationEvent,
) -> Result<(), CoreError> {
    let payload = serde_json::to_string(event)
        .map_err(|e| CoreError::Internal(format!("serialize invalidation event: {e}")))?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(INVALIDATION_CHANNEL)
        .bind(payload)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

fn decode_namespace(row: PgRow) -> Result<Namespace, CoreError> {
    Ok(Namespace {
        id: row.try_get("id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_pg_err)?,
    })
}

fn decode_key_spec(row: PgRow) -> Result<KeySpec, CoreError> {
    let algorithm_i16: i16 = row.try_get("algorithm").map_err(map_pg_err)?;
    let algorithm_id = from_i64_u8(i64::from(algorithm_i16), "algorithm")?;
    let algorithm_params: Json<AlgorithmParams> =
        row.try_get("algorithm_params").map_err(map_pg_err)?;
    let allowed_ops_i16: i16 = row.try_get("allowed_ops").map_err(map_pg_err)?;
    let allowed_ops_bits = from_i64_u8(i64::from(allowed_ops_i16), "allowed_ops")?;
    let allowed_ops = KeyUsageFlags::from_bits(allowed_ops_bits).ok_or_else(|| {
        CoreError::StorageError(format!("invalid allowed_ops bits: {allowed_ops_bits}"))
    })?;
    let interval_raw: Option<i64> = row.try_get("rotation_interval_secs").map_err(map_pg_err)?;
    let interval_secs = interval_raw
        .map(|v| from_i64_u64(v, "rotation_interval_secs"))
        .transpose()?;
    let state_str: String = row.try_get("state").map_err(map_pg_err)?;
    let delete_after: Option<OffsetDateTime> = row.try_get("delete_after").map_err(map_pg_err)?;

    Ok(KeySpec {
        id: row.try_get("id").map_err(map_pg_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        algorithm: CipherAlgorithm::from_u8(algorithm_id)?,
        algorithm_params: algorithm_params.0,
        allowed_ops,
        current_version: from_i64_u32(
            row.try_get("current_version").map_err(map_pg_err)?,
            "current_version",
        )?,
        min_decryption_version: from_i64_u32(
            row.try_get("min_decryption_version").map_err(map_pg_err)?,
            "min_decryption_version",
        )?,
        require_aad: row.try_get("require_aad").map_err(map_pg_err)?,
        max_payload_bytes: from_i64_u32(
            row.try_get("max_payload_bytes").map_err(map_pg_err)?,
            "max_payload_bytes",
        )?,
        rotation_policy: RotationPolicy {
            auto_rotate: row.try_get("auto_rotate").map_err(map_pg_err)?,
            interval_secs,
            next_rotation_at: row.try_get("next_rotation_at").map_err(map_pg_err)?,
        },
        state: key_state_from_parts(&state_str, delete_after)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn decode_key_version(row: PgRow) -> Result<KeyVersion, CoreError> {
    let state_str: String = row.try_get("state").map_err(map_pg_err)?;
    Ok(KeyVersion {
        key_spec_id: row.try_get("key_spec_id").map_err(map_pg_err)?,
        version: from_i64_u32(row.try_get("version").map_err(map_pg_err)?, "version")?,
        wrapped_dek: row.try_get("wrapped_dek").map_err(map_pg_err)?,
        wrap_nonce: row.try_get("wrap_nonce").map_err(map_pg_err)?,
        state: version_state_from_str(&state_str)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

fn decode_policy(row: PgRow) -> Result<Policy, CoreError> {
    let rules: Json<Vec<PolicyRule>> = row.try_get("rules").map_err(map_pg_err)?;
    Ok(Policy {
        id: row.try_get("id").map_err(map_pg_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        rules: rules.0,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn decode_policy_binding(row: PgRow) -> Result<PolicyBinding, CoreError> {
    let subject_type_raw: String = row.try_get("subject_type").map_err(map_pg_err)?;
    Ok(PolicyBinding {
        id: row.try_get("id").map_err(map_pg_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_err)?,
        policy_id: row.try_get("policy_id").map_err(map_pg_err)?,
        subject_type: subject_type_from_str(&subject_type_raw)?,
        subject_id: row.try_get("subject_id").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

fn decode_token_record(row: PgRow) -> Result<ServiceTokenRecord, CoreError> {
    let hash_bytes: Vec<u8> = row.try_get("token_hash").map_err(map_pg_err)?;
    let policy_ids: Json<Vec<Uuid>> = row.try_get("policy_ids").map_err(map_pg_err)?;
    Ok(ServiceTokenRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        token_hash: token_hash_from_bytes(&hash_bytes)?,
        policy_ids: policy_ids.0,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}

fn decode_token_metadata(row: PgRow) -> Result<ServiceTokenMetadata, CoreError> {
    let policy_ids: Json<Vec<Uuid>> = row.try_get("policy_ids").map_err(map_pg_err)?;
    Ok(ServiceTokenMetadata {
        id: row.try_get("id").map_err(map_pg_err)?,
        namespace_id: row.try_get("namespace_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        policy_ids: policy_ids.0,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}

async fn run_invalidation_listener(
    pool: PgPool,
    initial_listener: PgListener,
    tx: mpsc::Sender<InvalidationEvent>,
) {
    let mut backoff = INITIAL_BACKOFF;
    let mut current_listener = Some(initial_listener);

    while !tx.is_closed() {
        let mut listener = match current_listener.take() {
            Some(listener) => listener,
            None => {
                let connect_res = async {
                    let mut listener = PgListener::connect_with(&pool).await?;
                    listener.listen(INVALIDATION_CHANNEL).await?;
                    Ok::<PgListener, sqlx::Error>(listener)
                }
                .await;

                match connect_res {
                    Ok(listener) => {
                        backoff = INITIAL_BACKOFF;
                        if tx.send(InvalidationEvent::FullFlush).await.is_err() {
                            return;
                        }
                        listener
                    }
                    Err(sqlx::Error::PoolClosed) => {
                        tracing::debug!("postgres pool closed; stopping invalidation listener");
                        return;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "postgres invalidation listener connect failed; retrying");
                        tokio::select! {
                            _ = tx.closed() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                }
            }
        };

        loop {
            let next = tokio::select! {
                _ = tx.closed() => return,
                res = listener.try_recv() => res,
            };

            match next {
                Ok(Some(notification)) => {
                    let event = match serde_json::from_str::<InvalidationEvent>(
                        notification.payload(),
                    ) {
                        Ok(ev) => ev,
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "malformed postgres invalidation payload; triggering FullFlush"
                            );
                            InvalidationEvent::FullFlush
                        }
                    };
                    if tx.send(event).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    // With eager_reconnect enabled (sqlx default), PgListener already
                    // reconnected and re-LISTENed after losing the connection. Emit
                    // FullFlush immediately because notifications during the gap were lost.
                    tracing::warn!(
                        "postgres invalidation listener reconnected; triggering FullFlush"
                    );
                    if tx.send(InvalidationEvent::FullFlush).await.is_err() {
                        return;
                    }
                }
                Err(sqlx::Error::PoolClosed) => {
                    tracing::debug!("postgres pool closed; stopping invalidation listener");
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "postgres invalidation listener disconnected; reconnecting"
                    );
                    break;
                }
            }
        }
    }
}

#[async_trait]
impl StorageBackend for PostgresStorage {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError> {
        let row = sqlx::query(
            "SELECT seal_type, threshold, shares, canary_ciphertext, canary_nonce, \
                    generation, wrapped_rk, wrapped_rk_nonce, \
                    auto_seal_ciphertext, auto_seal_key_id, auto_seal_mechanism, created_at \
             FROM seal_metadata WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;

        row.map(|r| {
            let threshold_i16: i16 = r.try_get("threshold").map_err(map_pg_err)?;
            let shares_i16: i16 = r.try_get("shares").map_err(map_pg_err)?;
            Ok(SealMetadata {
                seal_type: r.try_get("seal_type").map_err(map_pg_err)?,
                threshold: from_i64_u8(i64::from(threshold_i16), "threshold")?,
                shares: from_i64_u8(i64::from(shares_i16), "shares")?,
                canary_ciphertext: r.try_get("canary_ciphertext").map_err(map_pg_err)?,
                canary_nonce: r.try_get("canary_nonce").map_err(map_pg_err)?,
                generation: from_i64_u32(
                    r.try_get("generation").map_err(map_pg_err)?,
                    "generation",
                )?,
                wrapped_rk: r.try_get("wrapped_rk").map_err(map_pg_err)?,
                wrapped_rk_nonce: r.try_get("wrapped_rk_nonce").map_err(map_pg_err)?,
                auto_seal_ciphertext: r
                    .try_get("auto_seal_ciphertext")
                    .map_err(map_pg_err)?,
                auto_seal_key_id: r.try_get("auto_seal_key_id").map_err(map_pg_err)?,
                auto_seal_mechanism: r.try_get("auto_seal_mechanism").map_err(map_pg_err)?,
                created_at: r.try_get("created_at").map_err(map_pg_err)?,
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
             VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&metadata.seal_type)
        .bind(i16::from(metadata.threshold))
        .bind(i16::from(metadata.shares))
        .bind(&metadata.canary_ciphertext)
        .bind(&metadata.canary_nonce)
        .bind(i64::from(metadata.generation))
        .bind(metadata.wrapped_rk.as_deref())
        .bind(metadata.wrapped_rk_nonce.as_deref())
        .bind(metadata.auto_seal_ciphertext.as_deref())
        .bind(metadata.auto_seal_key_id.as_deref())
        .bind(metadata.auto_seal_mechanism.as_deref())
        .bind(metadata.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.kind() == ErrorKind::UniqueViolation {
                    return CoreError::AlreadyInitialized;
                }
            }
            map_pg_err(err)
        })?;
        Ok(())
    }

    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let row = sqlx::query("SELECT generation FROM seal_metadata WHERE id = 1 FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::Uninitialized);
        };
        let current_generation = from_i64_u32(
            row.try_get("generation").map_err(map_pg_err)?,
            "generation",
        )?;
        if current_generation != expected_generation {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::Conflict(format!(
                "seal metadata generation mismatch: expected {expected_generation}, found {current_generation}"
            )));
        }

        let res = sqlx::query(
            "UPDATE seal_metadata SET \
                seal_type = $1, threshold = $2, shares = $3, canary_ciphertext = $4, \
                canary_nonce = $5, generation = $6, wrapped_rk = $7, wrapped_rk_nonce = $8, \
                auto_seal_ciphertext = $9, auto_seal_key_id = $10, auto_seal_mechanism = $11, \
                created_at = $12 \
             WHERE id = 1 AND generation = $13",
        )
        .bind(&metadata.seal_type)
        .bind(i16::from(metadata.threshold))
        .bind(i16::from(metadata.shares))
        .bind(&metadata.canary_ciphertext)
        .bind(&metadata.canary_nonce)
        .bind(i64::from(metadata.generation))
        .bind(metadata.wrapped_rk.as_deref())
        .bind(metadata.wrapped_rk_nonce.as_deref())
        .bind(metadata.auto_seal_ciphertext.as_deref())
        .bind(metadata.auto_seal_key_id.as_deref())
        .bind(metadata.auto_seal_mechanism.as_deref())
        .bind(metadata.created_at)
        .bind(i64::from(expected_generation))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() != 1 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::Conflict(format!(
                "seal metadata generation mismatch: expected {expected_generation}"
            )));
        }

        notify_invalidation(&mut tx, &InvalidationEvent::SealMetadataChanged).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query(
            "INSERT INTO namespaces (id, name, created_at, deleted_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(ns.id)
        .bind(&ns.name)
        .bind(ns.created_at)
        .bind(ns.deleted_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        notify_invalidation(
            &mut tx,
            &InvalidationEvent::NamespaceChanged {
                namespace_id: ns.id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError> {
        let row = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_namespace).transpose()
    }

    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError> {
        let row = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_namespace).transpose()
    }

    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, name, created_at, deleted_at FROM namespaces ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_namespace).collect()
    }

    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError> {
        validate_create_key_spec(spec, initial_version)?;
        let interval_secs = spec
            .rotation_policy
            .interval_secs
            .map(|v| to_i64_u64(v, "rotation_interval_secs"))
            .transpose()?;
        let (state_str, delete_after) = key_state_to_parts(&spec.state);

        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;

        sqlx::query(
            "INSERT INTO key_specs \
             (id, namespace_id, name, algorithm, algorithm_params, allowed_ops, current_version, \
              min_decryption_version, require_aad, max_payload_bytes, auto_rotate, \
              rotation_interval_secs, next_rotation_at, state, delete_after, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(spec.id)
        .bind(spec.namespace_id)
        .bind(&spec.name)
        .bind(i16::from(spec.algorithm.as_u8()))
        .bind(Json(&spec.algorithm_params))
        .bind(i16::from(spec.allowed_ops.bits()))
        .bind(i64::from(spec.current_version))
        .bind(i64::from(spec.min_decryption_version))
        .bind(spec.require_aad)
        .bind(i64::from(spec.max_payload_bytes))
        .bind(spec.rotation_policy.auto_rotate)
        .bind(interval_secs)
        .bind(spec.rotation_policy.next_rotation_at)
        .bind(state_str)
        .bind(delete_after)
        .bind(spec.created_at)
        .bind(spec.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        sqlx::query(
            "INSERT INTO key_versions (key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(initial_version.key_spec_id)
        .bind(i64::from(initial_version.version))
        .bind(&initial_version.wrapped_dek)
        .bind(&initial_version.wrap_nonce)
        .bind(version_state_to_str(initial_version.state))
        .bind(initial_version.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        notify_invalidation(
            &mut tx,
            &InvalidationEvent::KeySpecChanged {
                namespace_id: spec.namespace_id,
                key_spec_id: spec.id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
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
             FROM key_specs WHERE namespace_id = $1 AND name = $2",
        )
        .bind(namespace_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_key_spec).transpose()
    }

    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_key_spec).transpose()
    }

    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs WHERE namespace_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(namespace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_key_spec).collect()
    }

    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError> {
        let interval_secs = spec
            .rotation_policy
            .interval_secs
            .map(|v| to_i64_u64(v, "rotation_interval_secs"))
            .transpose()?;
        let (state_str, delete_after) = key_state_to_parts(&spec.state);

        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let row = sqlx::query(
            "UPDATE key_specs SET \
                algorithm_params = $1, allowed_ops = $2, \
                min_decryption_version = $3, require_aad = $4, max_payload_bytes = $5, \
                auto_rotate = $6, rotation_interval_secs = $7, next_rotation_at = $8, \
                state = $9, delete_after = $10, updated_at = $11 \
             WHERE id = $12 \
             RETURNING namespace_id",
        )
        .bind(Json(&spec.algorithm_params))
        .bind(i16::from(spec.allowed_ops.bits()))
        .bind(i64::from(spec.min_decryption_version))
        .bind(spec.require_aad)
        .bind(i64::from(spec.max_payload_bytes))
        .bind(spec.rotation_policy.auto_rotate)
        .bind(interval_secs)
        .bind(spec.rotation_policy.next_rotation_at)
        .bind(state_str)
        .bind(delete_after)
        .bind(spec.updated_at)
        .bind(spec.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::NotFound(format!("key spec {}", spec.id)));
        };
        let namespace_id: Uuid = row.try_get("namespace_id").map_err(map_pg_err)?;
        notify_invalidation(
            &mut tx,
            &InvalidationEvent::KeySpecChanged {
                namespace_id,
                key_spec_id: spec.id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError> {
        let row = sqlx::query(
            "SELECT key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at \
             FROM key_versions WHERE key_spec_id = $1 AND version = $2",
        )
        .bind(key_spec_id)
        .bind(i64::from(version))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_key_version).transpose()
    }

    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError> {
        let rows = sqlx::query(
            "SELECT key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at \
             FROM key_versions WHERE key_spec_id = $1 ORDER BY version ASC",
        )
        .bind(key_spec_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_key_version).collect()
    }

    async fn list_due_rotations(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationCandidate>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, current_version, next_rotation_at \
             FROM key_specs \
             WHERE state = 'Active' AND auto_rotate = TRUE \
               AND next_rotation_at IS NOT NULL AND next_rotation_at <= $1 \
             ORDER BY next_rotation_at ASC, id ASC",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(RotationCandidate {
                    key_spec_id: r.try_get("id").map_err(map_pg_err)?,
                    namespace_id: r.try_get("namespace_id").map_err(map_pg_err)?,
                    expected_version: from_i64_u32(
                        r.try_get("current_version").map_err(map_pg_err)?,
                        "current_version",
                    )?,
                    next_rotation_at: r.try_get("next_rotation_at").map_err(map_pg_err)?,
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

        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let row = sqlx::query(
            "SELECT id, namespace_id, name, algorithm, algorithm_params, allowed_ops, \
                    current_version, min_decryption_version, require_aad, max_payload_bytes, \
                    auto_rotate, rotation_interval_secs, next_rotation_at, state, delete_after, \
                    created_at, updated_at \
             FROM key_specs \
             WHERE id = $1 AND current_version = $2 \
               AND ($3::timestamptz IS NULL OR (state = 'Active' AND auto_rotate = TRUE AND next_rotation_at IS NOT NULL AND next_rotation_at <= $3)) \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(key_spec_id)
        .bind(i64::from(expected_current_version))
        .bind(require_due_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(None);
        };
        let mut spec = decode_key_spec(row)?;

        sqlx::query(
            "UPDATE key_versions SET state = 'DecryptOnly' \
             WHERE key_spec_id = $1 AND version = $2 AND state = 'Active'",
        )
        .bind(key_spec_id)
        .bind(i64::from(expected_current_version))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        sqlx::query(
            "INSERT INTO key_versions (key_spec_id, version, wrapped_dek, wrap_nonce, state, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(key_spec_id)
        .bind(i64::from(new_version.version))
        .bind(&new_version.wrapped_dek)
        .bind(&new_version.wrap_nonce)
        .bind(version_state_to_str(new_version.state))
        .bind(new_version.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        sqlx::query(
            "UPDATE key_specs SET current_version = $1, next_rotation_at = $2, updated_at = $3 \
             WHERE id = $4",
        )
        .bind(i64::from(new_version.version))
        .bind(next_rotation_at)
        .bind(new_version.created_at)
        .bind(key_spec_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        notify_invalidation(
            &mut tx,
            &InvalidationEvent::KeySpecChanged {
                namespace_id: spec.namespace_id,
                key_spec_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;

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
               AND ks.delete_after IS NOT NULL AND ks.delete_after <= $1 \
               AND EXISTS ( \
                   SELECT 1 FROM key_versions kv \
                   WHERE kv.key_spec_id = ks.id AND kv.state != 'Destroyed' \
               ) \
             ORDER BY ks.delete_after ASC, ks.id ASC",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(PurgeCandidate {
                    key_spec_id: r.try_get("id").map_err(map_pg_err)?,
                    namespace_id: r.try_get("namespace_id").map_err(map_pg_err)?,
                    name: r.try_get("name").map_err(map_pg_err)?,
                    delete_after: r.try_get("delete_after").map_err(map_pg_err)?,
                })
            })
            .collect()
    }

    async fn purge_key_spec(
        &self,
        key_spec_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let row = sqlx::query(
            "SELECT namespace_id FROM key_specs \
             WHERE id = $1 AND state = 'PendingDeletion' \
               AND delete_after IS NOT NULL AND delete_after <= $2 \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(key_spec_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(false);
        };
        let namespace_id: Uuid = row.try_get("namespace_id").map_err(map_pg_err)?;

        let res = sqlx::query(
            "UPDATE key_versions SET wrapped_dek = ''::bytea, wrap_nonce = ''::bytea, state = 'Destroyed' \
             WHERE key_spec_id = $1 \
               AND (state != 'Destroyed' OR octet_length(wrapped_dek) > 0 OR octet_length(wrap_nonce) > 0)",
        )
        .bind(key_spec_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(false);
        }

        sqlx::query("UPDATE key_specs SET updated_at = $1 WHERE id = $2")
            .bind(now)
            .bind(key_spec_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        notify_invalidation(
            &mut tx,
            &InvalidationEvent::KeySpecChanged {
                namespace_id,
                key_spec_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(true)
    }

    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let ns_row = sqlx::query("SELECT namespace_id FROM key_specs WHERE id = $1 FOR UPDATE")
            .bind(key_spec_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(ns_row) = ns_row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Ok(0);
        };
        let namespace_id: Uuid = ns_row.try_get("namespace_id").map_err(map_pg_err)?;

        let res = sqlx::query(
            "UPDATE key_versions SET wrapped_dek = ''::bytea, wrap_nonce = ''::bytea, state = 'Destroyed' \
             WHERE key_spec_id = $1 AND version < $2 \
               AND (state != 'Destroyed' OR octet_length(wrapped_dek) > 0 OR octet_length(wrap_nonce) > 0)",
        )
        .bind(key_spec_id)
        .bind(i64::from(below_version))
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let count = res.rows_affected();
        if count > 0 {
            notify_invalidation(
                &mut tx,
                &InvalidationEvent::KeySpecChanged {
                    namespace_id,
                    key_spec_id,
                },
            )
            .await?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(count)
    }

    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query(
            "INSERT INTO policies (id, namespace_id, name, rules, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(policy.id)
        .bind(policy.namespace_id)
        .bind(&policy.name)
        .bind(Json(&policy.rules))
        .bind(policy.created_at)
        .bind(policy.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        notify_invalidation(
            &mut tx,
            &InvalidationEvent::PolicyChanged {
                namespace_id: policy.namespace_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let res = sqlx::query(
            "UPDATE policies SET rules = $1, updated_at = $2 WHERE id = $3 AND namespace_id = $4",
        )
        .bind(Json(&policy.rules))
        .bind(policy.updated_at)
        .bind(policy.id)
        .bind(policy.namespace_id)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::NotFound(format!("policy {}", policy.id)));
        }
        notify_invalidation(
            &mut tx,
            &InvalidationEvent::PolicyChanged {
                namespace_id: policy.namespace_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE namespace_id = $1 AND name = $2",
        )
        .bind(namespace_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_policy).transpose()
    }

    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_policy).transpose()
    }

    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, rules, created_at, updated_at \
             FROM policies WHERE namespace_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(namespace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_policy).collect()
    }

    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let res = sqlx::query("DELETE FROM policies WHERE namespace_id = $1 AND name = $2")
            .bind(namespace_id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::NotFound(format!("policy {name}")));
        }
        notify_invalidation(&mut tx, &InvalidationEvent::PolicyChanged { namespace_id }).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let policy_row = sqlx::query("SELECT namespace_id FROM policies WHERE id = $1")
            .bind(binding.policy_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let Some(policy_row) = policy_row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::NotFound(format!("policy {}", binding.policy_id)));
        };
        let policy_ns: Uuid = policy_row.try_get("namespace_id").map_err(map_pg_err)?;
        if policy_ns != binding.namespace_id {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::InvalidInput(
                "policy binding namespace does not match policy namespace".into(),
            ));
        }

        sqlx::query(
            "INSERT INTO policy_bindings (id, namespace_id, policy_id, subject_type, subject_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(binding.id)
        .bind(binding.namespace_id)
        .bind(binding.policy_id)
        .bind(subject_type_to_str(binding.subject_type))
        .bind(&binding.subject_id)
        .bind(binding.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        notify_invalidation(
            &mut tx,
            &InvalidationEvent::PolicyChanged {
                namespace_id: binding.namespace_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        let res = sqlx::query("DELETE FROM policy_bindings WHERE namespace_id = $1 AND id = $2")
            .bind(namespace_id)
            .bind(binding_id)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(CoreError::NotFound(format!("policy binding {binding_id}")));
        }
        notify_invalidation(&mut tx, &InvalidationEvent::PolicyChanged { namespace_id }).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, policy_id, subject_type, subject_id, created_at \
             FROM policy_bindings WHERE policy_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(policy_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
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
        let rows = sqlx::query(
            "SELECT DISTINCT p.id, p.namespace_id, p.name, p.rules, p.created_at, p.updated_at \
             FROM policies p \
             INNER JOIN policy_bindings pb ON pb.policy_id = p.id \
             WHERE p.namespace_id = $1 \
               AND pb.namespace_id = $1 \
               AND pb.subject_id = ANY($2) \
             ORDER BY p.created_at ASC, p.id ASC",
        )
        .bind(namespace_id)
        .bind(subject_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_policy).collect()
    }

    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError> {
        sqlx::query(
            "INSERT INTO service_tokens \
             (id, namespace_id, name, token_hash, policy_ids, created_by, created_at, expires_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(token.id)
        .bind(token.namespace_id)
        .bind(&token.name)
        .bind(token.token_hash.as_slice())
        .bind(Json(&token.policy_ids))
        .bind(&token.created_by)
        .bind(token.created_at)
        .bind(token.expires_at)
        .bind(token.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        let row = sqlx::query(
            "SELECT id, namespace_id, name, token_hash, policy_ids, created_by, \
                    created_at, expires_at, revoked_at \
             FROM service_tokens WHERE token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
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
             FROM service_tokens WHERE namespace_id = $1 AND id = $2",
        )
        .bind(namespace_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.map(decode_token_record).transpose()
    }

    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            "UPDATE service_tokens SET revoked_at = $1 \
             WHERE namespace_id = $2 AND id = $3 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(namespace_id)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_tokens(
        &self,
        namespace_id: Uuid,
    ) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        let rows = sqlx::query(
            "SELECT id, namespace_id, name, policy_ids, created_by, \
                    created_at, expires_at, revoked_at \
             FROM service_tokens WHERE namespace_id = $1 ORDER BY created_at DESC, id DESC",
        )
        .bind(namespace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.into_iter().map(decode_token_metadata).collect()
    }

    /// Subscribes to cache invalidation notifications after eagerly establishing
    /// the initial `LISTEN` connection so mutations committed after this call returns
    /// are not missed and initial connection errors surface immediately.
    ///
    /// Note: each active subscriber permanently holds one connection from the shared
    /// [`PgPool`], so `max_connections` should exceed the number of active subscribers
    /// (for example, `>= 2` for a single node with one invalidation listener).
    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError> {
        let max_connections = self.pool.options().get_max_connections();
        if max_connections < 2 {
            tracing::warn!(
                max_connections,
                "postgres pool max_connections < 2; invalidation listener will consume the only connection"
            );
        }
        let mut listener = PgListener::connect_with(&self.pool)
            .await
            .map_err(map_pg_err)?;
        listener
            .listen(INVALIDATION_CHANNEL)
            .await
            .map_err(map_pg_err)?;

        let (tx, rx) = mpsc::channel(INVALIDATION_BUFFER);
        let pool = self.pool.clone();
        tokio::spawn(run_invalidation_listener(pool, listener, tx));
        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    async fn notify_seal_metadata_changed(&self) -> Result<(), CoreError> {
        let payload = serde_json::to_string(&InvalidationEvent::SealMetadataChanged)
            .map_err(|e| CoreError::Internal(format!("serialize invalidation event: {e}")))?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(INVALIDATION_CHANNEL)
            .bind(payload)
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }
}
