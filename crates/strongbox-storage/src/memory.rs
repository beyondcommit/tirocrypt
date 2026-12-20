use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::stream;
use strongbox_core::{
    BoxStream, CoreError, InvalidationEvent, KeySpec, KeyState, KeyVersion, Namespace, Policy,
    PolicyBinding, PurgeCandidate, RotationCandidate, SealMetadata, ServiceTokenMetadata,
    ServiceTokenRecord, StorageBackend, VersionState,
};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::{validate_create_key_spec, validate_rotate_version};

#[derive(Debug, Default)]
struct MemoryState {
    seal_metadata: Option<SealMetadata>,
    namespaces: HashMap<Uuid, Namespace>,
    namespace_names: HashMap<String, Uuid>,
    key_specs: HashMap<Uuid, KeySpec>,
    key_spec_names: HashMap<(Uuid, String), Uuid>,
    key_versions: HashMap<(Uuid, u32), KeyVersion>,
    policies: HashMap<Uuid, Policy>,
    policy_names: HashMap<(Uuid, String), Uuid>,
    policy_bindings: HashMap<Uuid, PolicyBinding>,
    tokens: HashMap<Uuid, ServiceTokenRecord>,
    token_hashes: HashMap<[u8; 32], Uuid>,
}

/// Ephemeral in-memory [`StorageBackend`] implementation for unit tests and dev mode.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStorage {
    state: Arc<RwLock<MemoryState>>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl StorageBackend for InMemoryStorage {
    async fn get_seal_metadata(&self) -> Result<Option<SealMetadata>, CoreError> {
        Ok(self.state.read().await.seal_metadata.clone())
    }

    async fn save_seal_metadata(&self, metadata: &SealMetadata) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        if guard.seal_metadata.is_some() {
            return Err(CoreError::AlreadyInitialized);
        }
        guard.seal_metadata = Some(metadata.clone());
        Ok(())
    }

    async fn update_seal_metadata(
        &self,
        expected_generation: u32,
        metadata: &SealMetadata,
    ) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        let Some(existing) = guard.seal_metadata.as_ref() else {
            return Err(CoreError::Uninitialized);
        };
        if existing.generation != expected_generation {
            return Err(CoreError::Conflict(format!(
                "seal metadata generation mismatch: expected {expected_generation}, found {}",
                existing.generation
            )));
        }
        guard.seal_metadata = Some(metadata.clone());
        Ok(())
    }

    async fn create_namespace(&self, ns: &Namespace) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        if guard.namespaces.contains_key(&ns.id) {
            return Err(CoreError::AlreadyExists(format!("namespace id {}", ns.id)));
        }
        if guard.namespace_names.contains_key(&ns.name) {
            return Err(CoreError::AlreadyExists(format!("namespace {}", ns.name)));
        }
        guard.namespace_names.insert(ns.name.clone(), ns.id);
        guard.namespaces.insert(ns.id, ns.clone());
        Ok(())
    }

    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>, CoreError> {
        let guard = self.state.read().await;
        Ok(guard
            .namespace_names
            .get(name)
            .and_then(|id| guard.namespaces.get(id))
            .cloned())
    }

    async fn get_namespace_by_id(&self, id: Uuid) -> Result<Option<Namespace>, CoreError> {
        Ok(self.state.read().await.namespaces.get(&id).cloned())
    }

    async fn list_namespaces(&self) -> Result<Vec<Namespace>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<Namespace> = guard.namespaces.values().cloned().collect();
        items.sort_by_key(|ns| (ns.created_at, ns.id));
        Ok(items)
    }

    async fn create_key_spec(
        &self,
        spec: &KeySpec,
        initial_version: &KeyVersion,
    ) -> Result<(), CoreError> {
        validate_create_key_spec(spec, initial_version)?;
        let mut guard = self.state.write().await;
        if !guard.namespaces.contains_key(&spec.namespace_id) {
            return Err(CoreError::NotFound(format!(
                "namespace {}",
                spec.namespace_id
            )));
        }
        if guard.key_specs.contains_key(&spec.id) {
            return Err(CoreError::AlreadyExists(format!("key spec id {}", spec.id)));
        }
        let name_key = (spec.namespace_id, spec.name.clone());
        if guard.key_spec_names.contains_key(&name_key) {
            return Err(CoreError::AlreadyExists(format!("key spec {}", spec.name)));
        }
        guard.key_spec_names.insert(name_key, spec.id);
        guard.key_specs.insert(spec.id, spec.clone());
        guard
            .key_versions
            .insert((spec.id, initial_version.version), initial_version.clone());
        Ok(())
    }

    async fn get_key_spec_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<KeySpec>, CoreError> {
        let guard = self.state.read().await;
        Ok(guard
            .key_spec_names
            .get(&(namespace_id, name.to_string()))
            .and_then(|id| guard.key_specs.get(id))
            .cloned())
    }

    async fn get_key_spec_by_id(&self, id: Uuid) -> Result<Option<KeySpec>, CoreError> {
        Ok(self.state.read().await.key_specs.get(&id).cloned())
    }

    async fn list_key_specs(&self, namespace_id: Uuid) -> Result<Vec<KeySpec>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<KeySpec> = guard
            .key_specs
            .values()
            .filter(|s| s.namespace_id == namespace_id)
            .cloned()
            .collect();
        items.sort_by_key(|s| (s.created_at, s.id));
        Ok(items)
    }

    async fn update_key_spec(&self, spec: &KeySpec) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        let Some(existing) = guard.key_specs.get_mut(&spec.id) else {
            return Err(CoreError::NotFound(format!("key spec {}", spec.id)));
        };
        existing.algorithm_params = spec.algorithm_params.clone();
        existing.allowed_ops = spec.allowed_ops;
        existing.min_decryption_version = spec.min_decryption_version;
        existing.require_aad = spec.require_aad;
        existing.max_payload_bytes = spec.max_payload_bytes;
        existing.rotation_policy = spec.rotation_policy.clone();
        existing.state = spec.state.clone();
        existing.updated_at = spec.updated_at;
        Ok(())
    }

    async fn get_key_version(
        &self,
        key_spec_id: Uuid,
        version: u32,
    ) -> Result<Option<KeyVersion>, CoreError> {
        Ok(self
            .state
            .read()
            .await
            .key_versions
            .get(&(key_spec_id, version))
            .cloned())
    }

    async fn list_key_versions(&self, key_spec_id: Uuid) -> Result<Vec<KeyVersion>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<KeyVersion> = guard
            .key_versions
            .iter()
            .filter(|((id, _), _)| *id == key_spec_id)
            .map(|(_, v)| v.clone())
            .collect();
        items.sort_by_key(|v| v.version);
        Ok(items)
    }

    async fn list_due_rotations(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<RotationCandidate>, CoreError> {
        let guard = self.state.read().await;
        let mut due: Vec<RotationCandidate> = guard
            .key_specs
            .values()
            .filter_map(|s| {
                if s.state != KeyState::Active || !s.rotation_policy.auto_rotate {
                    return None;
                }
                let next_rotation_at = s.rotation_policy.next_rotation_at?;
                if next_rotation_at <= now {
                    Some(RotationCandidate {
                        key_spec_id: s.id,
                        namespace_id: s.namespace_id,
                        expected_version: s.current_version,
                        next_rotation_at,
                    })
                } else {
                    None
                }
            })
            .collect();
        due.sort_by_key(|c| (c.next_rotation_at, c.key_spec_id));
        Ok(due)
    }

    async fn try_rotate_key_spec(
        &self,
        key_spec_id: Uuid,
        expected_current_version: u32,
        require_due_at: Option<DateTime<Utc>>,
        new_version: KeyVersion,
        next_rotation_at: Option<DateTime<Utc>>,
    ) -> Result<Option<KeySpec>, CoreError> {
        validate_rotate_version(key_spec_id, expected_current_version, &new_version)?;
        let mut guard = self.state.write().await;

        let eligible = match guard.key_specs.get(&key_spec_id) {
            Some(spec) if spec.current_version == expected_current_version => {
                match require_due_at {
                    None => true,
                    Some(due_at) => {
                        spec.state == KeyState::Active
                            && spec.rotation_policy.auto_rotate
                            && spec
                                .rotation_policy
                                .next_rotation_at
                                .is_some_and(|next| next <= due_at)
                    }
                }
            }
            _ => false,
        };
        if !eligible {
            return Ok(None);
        }

        let version_key = (key_spec_id, new_version.version);
        if guard.key_versions.contains_key(&version_key) {
            return Err(CoreError::Conflict(format!(
                "key version {} already exists for {}",
                new_version.version, key_spec_id
            )));
        }

        if let Some(prev) = guard
            .key_versions
            .get_mut(&(key_spec_id, expected_current_version))
        {
            if prev.state == VersionState::Active {
                prev.state = VersionState::DecryptOnly;
            }
        }
        let updated_at = new_version.created_at;
        let new_ver_num = new_version.version;
        guard.key_versions.insert(version_key, new_version);

        let spec = guard
            .key_specs
            .get_mut(&key_spec_id)
            .expect("verified present");
        spec.current_version = new_ver_num;
        spec.rotation_policy.next_rotation_at = next_rotation_at;
        spec.updated_at = updated_at;
        Ok(Some(spec.clone()))
    }

    async fn list_due_purges(&self, now: DateTime<Utc>) -> Result<Vec<PurgeCandidate>, CoreError> {
        let guard = self.state.read().await;
        let mut due: Vec<PurgeCandidate> = guard
            .key_specs
            .values()
            .filter_map(|s| {
                let KeyState::PendingDeletion { delete_after } = s.state else {
                    return None;
                };
                if delete_after > now {
                    return None;
                }
                let has_unpurged = guard
                    .key_versions
                    .iter()
                    .any(|((id, _), v)| *id == s.id && v.state != VersionState::Destroyed);
                has_unpurged.then(|| PurgeCandidate {
                    key_spec_id: s.id,
                    namespace_id: s.namespace_id,
                    name: s.name.clone(),
                    delete_after,
                })
            })
            .collect();
        due.sort_by_key(|c| (c.delete_after, c.key_spec_id));
        Ok(due)
    }

    async fn purge_key_spec(
        &self,
        key_spec_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, CoreError> {
        let mut guard = self.state.write().await;
        let eligible = matches!(
            guard.key_specs.get(&key_spec_id).map(|s| &s.state),
            Some(KeyState::PendingDeletion { delete_after }) if *delete_after <= now
        );
        if !eligible {
            return Ok(false);
        }
        let mut purged = false;
        for ((id, _), version) in guard.key_versions.iter_mut() {
            if *id == key_spec_id
                && (version.state != VersionState::Destroyed
                    || !version.wrapped_dek.is_empty()
                    || !version.wrap_nonce.is_empty())
            {
                version.wrapped_dek.clear();
                version.wrap_nonce.clear();
                version.state = VersionState::Destroyed;
                purged = true;
            }
        }
        if purged {
            if let Some(spec) = guard.key_specs.get_mut(&key_spec_id) {
                spec.updated_at = now;
            }
        }
        Ok(purged)
    }

    async fn purge_old_versions(
        &self,
        key_spec_id: Uuid,
        below_version: u32,
    ) -> Result<u64, CoreError> {
        let mut guard = self.state.write().await;
        let mut count = 0u64;
        for ((id, ver), version) in guard.key_versions.iter_mut() {
            if *id == key_spec_id
                && *ver < below_version
                && (version.state != VersionState::Destroyed
                    || !version.wrapped_dek.is_empty()
                    || !version.wrap_nonce.is_empty())
            {
                version.wrapped_dek.clear();
                version.wrap_nonce.clear();
                version.state = VersionState::Destroyed;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn create_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        if !guard.namespaces.contains_key(&policy.namespace_id) {
            return Err(CoreError::NotFound(format!(
                "namespace {}",
                policy.namespace_id
            )));
        }
        if guard.policies.contains_key(&policy.id) {
            return Err(CoreError::AlreadyExists(format!("policy id {}", policy.id)));
        }
        let name_key = (policy.namespace_id, policy.name.clone());
        if guard.policy_names.contains_key(&name_key) {
            return Err(CoreError::AlreadyExists(format!("policy {}", policy.name)));
        }
        guard.policy_names.insert(name_key, policy.id);
        guard.policies.insert(policy.id, policy.clone());
        Ok(())
    }

    async fn update_policy(&self, policy: &Policy) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        let Some(existing) = guard
            .policies
            .get_mut(&policy.id)
            .filter(|p| p.namespace_id == policy.namespace_id)
        else {
            return Err(CoreError::NotFound(format!("policy {}", policy.id)));
        };
        existing.rules = policy.rules.clone();
        existing.updated_at = policy.updated_at;
        Ok(())
    }

    async fn get_policy_by_name(
        &self,
        namespace_id: Uuid,
        name: &str,
    ) -> Result<Option<Policy>, CoreError> {
        let guard = self.state.read().await;
        Ok(guard
            .policy_names
            .get(&(namespace_id, name.to_string()))
            .and_then(|id| guard.policies.get(id))
            .cloned())
    }

    async fn get_policy_by_id(&self, id: Uuid) -> Result<Option<Policy>, CoreError> {
        Ok(self.state.read().await.policies.get(&id).cloned())
    }

    async fn list_policies(&self, namespace_id: Uuid) -> Result<Vec<Policy>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<Policy> = guard
            .policies
            .values()
            .filter(|p| p.namespace_id == namespace_id)
            .cloned()
            .collect();
        items.sort_by_key(|p| (p.created_at, p.id));
        Ok(items)
    }

    async fn delete_policy(&self, namespace_id: Uuid, name: &str) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        let Some(policy_id) = guard.policy_names.remove(&(namespace_id, name.to_string())) else {
            return Err(CoreError::NotFound(format!("policy {name}")));
        };
        guard.policies.remove(&policy_id);
        guard
            .policy_bindings
            .retain(|_, binding| binding.policy_id != policy_id);
        Ok(())
    }

    async fn create_policy_binding(&self, binding: &PolicyBinding) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        if !guard.namespaces.contains_key(&binding.namespace_id) {
            return Err(CoreError::NotFound(format!(
                "namespace {}",
                binding.namespace_id
            )));
        }
        let Some(policy) = guard.policies.get(&binding.policy_id) else {
            return Err(CoreError::NotFound(format!("policy {}", binding.policy_id)));
        };
        if policy.namespace_id != binding.namespace_id {
            return Err(CoreError::InvalidInput(
                "policy binding namespace does not match policy namespace".into(),
            ));
        }
        if guard.policy_bindings.contains_key(&binding.id) {
            return Err(CoreError::AlreadyExists(format!(
                "policy binding id {}",
                binding.id
            )));
        }
        let duplicate = guard.policy_bindings.values().any(|b| {
            b.namespace_id == binding.namespace_id
                && b.policy_id == binding.policy_id
                && b.subject_type == binding.subject_type
                && b.subject_id == binding.subject_id
        });
        if duplicate {
            return Err(CoreError::AlreadyExists(
                "policy binding already exists".into(),
            ));
        }
        guard.policy_bindings.insert(binding.id, binding.clone());
        Ok(())
    }

    async fn delete_policy_binding(
        &self,
        namespace_id: Uuid,
        binding_id: Uuid,
    ) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        let matches = guard
            .policy_bindings
            .get(&binding_id)
            .is_some_and(|b| b.namespace_id == namespace_id);
        if !matches {
            return Err(CoreError::NotFound(format!("policy binding {binding_id}")));
        }
        guard.policy_bindings.remove(&binding_id);
        Ok(())
    }

    async fn list_bindings_for_policy(
        &self,
        policy_id: Uuid,
    ) -> Result<Vec<PolicyBinding>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<PolicyBinding> = guard
            .policy_bindings
            .values()
            .filter(|b| b.policy_id == policy_id)
            .cloned()
            .collect();
        items.sort_by_key(|b| (b.created_at, b.id));
        Ok(items)
    }

    async fn list_policies_for_principal(
        &self,
        namespace_id: Uuid,
        subject_ids: &[String],
    ) -> Result<Vec<Policy>, CoreError> {
        if subject_ids.is_empty() {
            return Ok(Vec::new());
        }
        let subjects: HashSet<&str> = subject_ids.iter().map(String::as_str).collect();
        let guard = self.state.read().await;
        let mut policy_ids = HashSet::new();
        for binding in guard.policy_bindings.values() {
            if binding.namespace_id == namespace_id && subjects.contains(binding.subject_id.as_str())
            {
                policy_ids.insert(binding.policy_id);
            }
        }
        let mut items: Vec<Policy> = policy_ids
            .into_iter()
            .filter_map(|id| guard.policies.get(&id))
            .filter(|p| p.namespace_id == namespace_id)
            .cloned()
            .collect();
        items.sort_by_key(|p| (p.created_at, p.id));
        Ok(items)
    }

    async fn create_token(&self, token: &ServiceTokenRecord) -> Result<(), CoreError> {
        let mut guard = self.state.write().await;
        if !guard.namespaces.contains_key(&token.namespace_id) {
            return Err(CoreError::NotFound(format!(
                "namespace {}",
                token.namespace_id
            )));
        }
        if guard.tokens.contains_key(&token.id) {
            return Err(CoreError::AlreadyExists(format!("token id {}", token.id)));
        }
        if guard.token_hashes.contains_key(&token.token_hash) {
            return Err(CoreError::AlreadyExists("service token hash".into()));
        }
        guard.token_hashes.insert(token.token_hash, token.id);
        guard.tokens.insert(token.id, token.clone());
        Ok(())
    }

    async fn get_token_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        let guard = self.state.read().await;
        Ok(guard
            .token_hashes
            .get(hash)
            .and_then(|id| guard.tokens.get(id))
            .cloned())
    }

    async fn get_token_by_id(
        &self,
        namespace_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ServiceTokenRecord>, CoreError> {
        let guard = self.state.read().await;
        Ok(guard
            .tokens
            .get(&id)
            .filter(|t| t.namespace_id == namespace_id)
            .cloned())
    }

    async fn revoke_token(
        &self,
        namespace_id: Uuid,
        id: Uuid,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, CoreError> {
        let mut guard = self.state.write().await;
        let Some(token) = guard
            .tokens
            .get_mut(&id)
            .filter(|t| t.namespace_id == namespace_id && t.revoked_at.is_none())
        else {
            return Ok(false);
        };
        token.revoked_at = Some(revoked_at);
        Ok(true)
    }

    async fn list_tokens(
        &self,
        namespace_id: Uuid,
    ) -> Result<Vec<ServiceTokenMetadata>, CoreError> {
        let guard = self.state.read().await;
        let mut items: Vec<ServiceTokenMetadata> = guard
            .tokens
            .values()
            .filter(|t| t.namespace_id == namespace_id)
            .map(ServiceTokenMetadata::from)
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        Ok(items)
    }

    async fn subscribe_invalidations(
        &self,
    ) -> Result<BoxStream<'static, InvalidationEvent>, CoreError> {
        Ok(Box::pin(stream::pending()))
    }
}
