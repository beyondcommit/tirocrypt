//! Background rotation and pending-deletion purge scheduler.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use time::Duration;
use rand_core::{OsRng, RngCore};
use vault_core::{
    AuditOutcome, Clock, CoreError, KeyState, KeyVersion, Seal, SealState, SecretBytes,
    StorageBackend, VersionState,
};
use vault_crypto::{derive_namespace_kek, wrap_dek, DEK_LEN};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit_chain::{AuditChainCoordinator, AuditEventDraft};
use crate::cache::KeyCache;
use crate::metrics::VaultMetrics;

/// Coordinates automatic DEK version rotation and expired `PendingDeletion` purges.
#[derive(Clone)]
pub struct RotationScheduler {
    storage: Arc<dyn StorageBackend>,
    seal: Arc<dyn Seal>,
    cache: Arc<KeyCache>,
    audit_chain: Arc<AuditChainCoordinator>,
    clock: Arc<dyn Clock>,
    metrics: Option<Arc<VaultMetrics>>,
    poll_interval: StdDuration,
}

impl RotationScheduler {
    /// Creates a new scheduler polling every `poll_secs` seconds when spawned.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        seal: Arc<dyn Seal>,
        cache: Arc<KeyCache>,
        audit_chain: Arc<AuditChainCoordinator>,
        clock: Arc<dyn Clock>,
        poll_secs: u64,
    ) -> Self {
        Self {
            storage,
            seal,
            cache,
            audit_chain,
            clock,
            metrics: None,
            poll_interval: StdDuration::from_secs(poll_secs.max(1)),
        }
    }

    /// Attaches a [`VaultMetrics`] registry for rotation outcome counters.
    pub fn with_metrics(mut self, metrics: Arc<VaultMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Runs a single automatic-rotation sweep and returns how many keys rotated.
    ///
    /// Returns `Ok(0)` while the node is `Sealed` or `Uninitialized`.
    pub async fn tick_once(&self) -> Result<usize, CoreError> {
        match self.tick_once_inner().await {
            Ok(rotated) => Ok(rotated),
            Err(err) => {
                if let Some(m) = &self.metrics {
                    m.record_rotation(false);
                }
                Err(err)
            }
        }
    }

    async fn tick_once_inner(&self) -> Result<usize, CoreError> {
        let cache_epoch = self.cache.epoch();
        let root_key = match self.seal.root_key().await {
            Ok(rk) => rk,
            Err(CoreError::Sealed | CoreError::Uninitialized) => return Ok(0),
            Err(err) => return Err(err),
        };

        let now = self.clock.now();
        let candidates = self.storage.list_due_rotations(now).await?;
        let mut rotated = 0usize;

        for candidate in candidates {
            let Some(spec) = self.storage.get_key_spec_by_id(candidate.key_spec_id).await? else {
                continue;
            };
            if spec.state != KeyState::Active || !spec.rotation_policy.auto_rotate {
                continue;
            }
            if spec
                .rotation_policy
                .next_rotation_at
                .is_none_or(|next| next > now)
            {
                continue;
            }
            let Some(interval_secs) = spec
                .rotation_policy
                .interval_secs
                .filter(|&secs| secs > 0)
            else {
                continue;
            };
            let interval_i64 = i64::try_from(interval_secs).map_err(|_| {
                CoreError::InvalidInput("rotation interval exceeds signed 64-bit range".into())
            })?;
            let interval_delta = interval_i64.checked_mul(1_000).map(Duration::milliseconds).ok_or_else(|| {
                CoreError::InvalidInput(
                    "rotation interval exceeds representable duration range".into(),
                )
            })?;
            let next_rotation_at = Some(
                now.checked_add(interval_delta)
                    .ok_or_else(|| CoreError::InvalidInput("next_rotation_at overflow".into()))?,
            );
            let Some(new_version_num) = candidate.expected_version.checked_add(1) else {
                continue;
            };

            let ns_kek = match self.cache.get_ns_kek(spec.namespace_id) {
                Some(kek) => kek,
                None => {
                    let kek = derive_namespace_kek(&root_key, spec.namespace_id)?;
                    self.cache
                        .insert_ns_kek_if_epoch(spec.namespace_id, kek.clone(), cache_epoch);
                    kek
                }
            };
            let mut raw_dek = Zeroizing::new([0u8; DEK_LEN]);
            OsRng.fill_bytes(raw_dek.as_mut());
            let dek = SecretBytes::from_slice(raw_dek.as_slice());
            let (wrapped_dek, wrap_nonce) = wrap_dek(
                &ns_kek,
                spec.namespace_id,
                spec.id,
                new_version_num,
                spec.algorithm,
                &dek,
            )?;

            let new_version = KeyVersion {
                key_spec_id: spec.id,
                version: new_version_num,
                wrapped_dek,
                wrap_nonce,
                state: VersionState::Active,
                created_at: now,
            };

            if let Some(updated_spec) = self
                .storage
                .try_rotate_key_spec(
                    spec.id,
                    candidate.expected_version,
                    Some(now),
                    new_version,
                    next_rotation_at,
                )
                .await?
            {
                self.cache
                    .invalidate_key_spec(updated_spec.namespace_id, updated_spec.id);
                self.audit_chain
                    .record(AuditEventDraft {
                        request_id: Uuid::now_v7().to_string(),
                        namespace_id: Some(updated_spec.namespace_id),
                        principal_id: Some("system:scheduler".into()),
                        auth_method: None,
                        action: "key.auto_rotate".into(),
                        resource_key_spec: Some(updated_spec.name),
                        resource_key_version: Some(updated_spec.current_version),
                        outcome: AuditOutcome::Success,
                        error_code: None,
                        aad_sha256: None,
                        client_addr: None,
                    })
                    .await?;
                if let Some(m) = &self.metrics {
                    m.record_rotation(true);
                }
                rotated += 1;
            }
        }

        Ok(rotated)
    }

    /// Runs a single purge sweep over `PendingDeletion` keys past their grace period.
    ///
    /// Returns `Ok(0)` while the node is `Sealed` or `Uninitialized`.
    pub async fn run_purges_once(&self) -> Result<usize, CoreError> {
        if self.seal.state().await != SealState::Unsealed {
            return Ok(0);
        }
        let now = self.clock.now();
        let candidates = self.storage.list_due_purges(now).await?;
        let mut purged_count = 0usize;

        for candidate in candidates {
            if self
                .storage
                .purge_key_spec(candidate.key_spec_id, now)
                .await?
            {
                self.cache
                    .invalidate_key_spec(candidate.namespace_id, candidate.key_spec_id);
                self.audit_chain
                    .record(AuditEventDraft {
                        request_id: Uuid::now_v7().to_string(),
                        namespace_id: Some(candidate.namespace_id),
                        principal_id: Some("system:scheduler".into()),
                        auth_method: None,
                        action: "key.purge".into(),
                        resource_key_spec: Some(candidate.name),
                        resource_key_version: None,
                        outcome: AuditOutcome::Success,
                        error_code: None,
                        aad_sha256: None,
                        client_addr: None,
                    })
                    .await?;
                purged_count += 1;
            }
        }

        Ok(purged_count)
    }

    /// Spawns a periodic loop executing rotation and purge sweeps until `shutdown` fires.
    pub fn spawn(self, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if *shutdown.borrow() {
                            break;
                        }
                        if let Err(err) = self.tick_once().await {
                            tracing::error!(error = %err, "scheduled key rotation sweep failed");
                        }
                        if let Err(err) = self.run_purges_once().await {
                            tracing::error!(error = %err, "scheduled key purge sweep failed");
                        }
                    }
                }
            }
        })
    }
}
