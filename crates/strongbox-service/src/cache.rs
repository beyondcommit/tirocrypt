//! Bounded TTL cache for metadata and zeroizable unwrapped key material.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use strongbox_core::{Clock, KeySpec, Namespace, Policy, SecretBytes};
use uuid::Uuid;

use crate::metrics::VaultMetrics;

#[derive(Clone)]
struct CacheEntry<T> {
    value: T,
    inserted_at: DateTime<Utc>,
}

#[derive(Default)]
struct CacheState {
    epoch: u64,
    namespaces_by_name: HashMap<String, CacheEntry<Namespace>>,
    namespaces_by_id: HashMap<Uuid, CacheEntry<Namespace>>,
    key_specs_by_name: HashMap<(Uuid, String), CacheEntry<KeySpec>>,
    key_specs_by_id: HashMap<Uuid, CacheEntry<KeySpec>>,
    policies_by_id: HashMap<Uuid, CacheEntry<Policy>>,
    policies_for_subject: HashMap<(Uuid, Vec<String>), CacheEntry<Vec<Policy>>>,
    ns_keks: HashMap<Uuid, CacheEntry<SecretBytes>>,
    deks: HashMap<(Uuid, u32), CacheEntry<SecretBytes>>,
    token_hash_key: Option<SecretBytes>,
}

impl CacheState {
    fn total_entries(&self) -> usize {
        self.namespaces_by_name.len()
            + self.namespaces_by_id.len()
            + self.key_specs_by_name.len()
            + self.key_specs_by_id.len()
            + self.policies_by_id.len()
            + self.policies_for_subject.len()
            + self.ns_keks.len()
            + self.deks.len()
    }

    fn is_empty(&self) -> bool {
        self.total_entries() == 0 && self.token_hash_key.is_none()
    }

    fn prune_expired(&mut self, now: DateTime<Utc>, ttl: Duration) {
        self.namespaces_by_name
            .retain(|_, e| now - e.inserted_at < ttl);
        self.namespaces_by_id
            .retain(|_, e| now - e.inserted_at < ttl);
        self.key_specs_by_name
            .retain(|_, e| now - e.inserted_at < ttl);
        self.key_specs_by_id
            .retain(|_, e| now - e.inserted_at < ttl);
        self.policies_by_id.retain(|_, e| now - e.inserted_at < ttl);
        self.policies_for_subject
            .retain(|_, e| now - e.inserted_at < ttl);
        self.ns_keks.retain(|_, e| now - e.inserted_at < ttl);
        self.deks.retain(|_, e| now - e.inserted_at < ttl);
    }

    fn evict_oldest(&mut self) {
        #[derive(Clone, Copy)]
        enum Bucket {
            NsName,
            NsId,
            SpecName,
            SpecId,
            PolicyId,
            PolicySubj,
            NsKek,
            Dek,
        }

        let mut oldest: Option<(DateTime<Utc>, Bucket)> = None;
        let mut consider = |ts: DateTime<Utc>, bucket: Bucket| {
            if oldest.is_none_or(|(best_ts, _)| ts < best_ts) {
                oldest = Some((ts, bucket));
            }
        };

        if let Some(e) = self.namespaces_by_name.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::NsName);
        }
        if let Some(e) = self.namespaces_by_id.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::NsId);
        }
        if let Some(e) = self.key_specs_by_name.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::SpecName);
        }
        if let Some(e) = self.key_specs_by_id.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::SpecId);
        }
        if let Some(e) = self.policies_by_id.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::PolicyId);
        }
        if let Some(e) = self
            .policies_for_subject
            .values()
            .min_by_key(|e| e.inserted_at)
        {
            consider(e.inserted_at, Bucket::PolicySubj);
        }
        if let Some(e) = self.ns_keks.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::NsKek);
        }
        if let Some(e) = self.deks.values().min_by_key(|e| e.inserted_at) {
            consider(e.inserted_at, Bucket::Dek);
        }

        let Some((_, bucket)) = oldest else {
            return;
        };
        match bucket {
            Bucket::NsName => {
                if let Some(k) = self
                    .namespaces_by_name
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| k.clone())
                {
                    self.namespaces_by_name.remove(&k);
                }
            }
            Bucket::NsId => {
                if let Some(k) = self
                    .namespaces_by_id
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| *k)
                {
                    self.namespaces_by_id.remove(&k);
                }
            }
            Bucket::SpecName => {
                if let Some(k) = self
                    .key_specs_by_name
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| k.clone())
                {
                    self.key_specs_by_name.remove(&k);
                }
            }
            Bucket::SpecId => {
                if let Some(k) = self
                    .key_specs_by_id
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| *k)
                {
                    self.key_specs_by_id.remove(&k);
                }
            }
            Bucket::PolicyId => {
                if let Some(k) = self
                    .policies_by_id
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| *k)
                {
                    self.policies_by_id.remove(&k);
                }
            }
            Bucket::PolicySubj => {
                if let Some(k) = self
                    .policies_for_subject
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| k.clone())
                {
                    self.policies_for_subject.remove(&k);
                }
            }
            Bucket::NsKek => {
                if let Some(k) = self
                    .ns_keks
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| *k)
                {
                    self.ns_keks.remove(&k);
                }
            }
            Bucket::Dek => {
                if let Some(k) = self
                    .deks
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| *k)
                {
                    self.deks.remove(&k);
                }
            }
        }
    }

    fn ensure_capacity(&mut self, now: DateTime<Utc>, ttl: Duration, max_entries: usize) {
        if self.total_entries() < max_entries {
            return;
        }
        self.prune_expired(now, ttl);
        while self.total_entries() >= max_entries && max_entries > 0 {
            self.evict_oldest();
        }
    }
}

/// Thread-safe bounded TTL cache for metadata and zeroizable key material.
///
/// Every cached secret (`NS_KEK`, `DEK_v`, and `token_hash_key`) is stored as
/// [`SecretBytes`] and automatically zeroized on eviction, invalidation, or
/// [`Self::clear_and_zeroize`].
pub struct KeyCache {
    ttl: Duration,
    max_entries: usize,
    clock: Arc<dyn Clock>,
    metrics: Option<Arc<VaultMetrics>>,
    state: RwLock<CacheState>,
}

impl KeyCache {
    /// Creates a new bounded TTL cache driven by `clock`.
    pub fn new(ttl_secs: u64, max_entries: usize, clock: Arc<dyn Clock>) -> Self {
        Self::new_inner(ttl_secs, max_entries, clock, None)
    }

    /// Creates a new bounded TTL cache wired to `metrics` for hit/miss counters.
    pub fn with_metrics(
        ttl_secs: u64,
        max_entries: usize,
        clock: Arc<dyn Clock>,
        metrics: Arc<VaultMetrics>,
    ) -> Self {
        Self::new_inner(ttl_secs, max_entries, clock, Some(metrics))
    }

    fn new_inner(
        ttl_secs: u64,
        max_entries: usize,
        clock: Arc<dyn Clock>,
        metrics: Option<Arc<VaultMetrics>>,
    ) -> Self {
        let max_ttl_secs = i64::from(i32::MAX);
        let clamped_secs = i64::try_from(ttl_secs)
            .unwrap_or(max_ttl_secs)
            .min(max_ttl_secs);
        let ttl =
            chrono::TimeDelta::try_seconds(clamped_secs).unwrap_or_else(chrono::TimeDelta::zero);
        Self {
            ttl,
            max_entries,
            clock,
            metrics,
            state: RwLock::new(CacheState::default()),
        }
    }

    fn record_hit(&self) {
        if let Some(m) = &self.metrics {
            m.record_cache_hit();
        }
    }

    fn record_miss(&self) {
        if let Some(m) = &self.metrics {
            m.record_cache_miss();
        }
    }

    fn is_fresh(&self, inserted_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        now - inserted_at < self.ttl
    }

    /// Returns `true` when no metadata entries or derived keys are cached.
    pub fn is_empty(&self) -> bool {
        self.state.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// Returns the monotonic epoch counter incremented by [`Self::clear_and_zeroize`].
    pub fn epoch(&self) -> u64 {
        self.state.read().unwrap_or_else(|e| e.into_inner()).epoch
    }

    /// Looks up a cached [`Namespace`] by name.
    pub fn get_namespace_by_name(&self, name: &str) -> Option<Namespace> {
        let now = self.clock.now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.namespaces_by_name.get(name) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.namespaces_by_name.remove(name);
        self.record_miss();
        None
    }

    /// Looks up a cached [`Namespace`] by ID.
    pub fn get_namespace_by_id(&self, id: Uuid) -> Option<Namespace> {
        let now = self.clock.now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.namespaces_by_id.get(&id) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.namespaces_by_id.remove(&id);
        self.record_miss();
        None
    }

    /// Caches a [`Namespace`] indexed by both name and ID.
    pub fn insert_namespace(&self, ns: Namespace) {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return;
        }
        let now = self.clock.now();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.namespaces_by_name.contains_key(&ns.name) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.namespaces_by_name.insert(
            ns.name.clone(),
            CacheEntry {
                value: ns.clone(),
                inserted_at: now,
            },
        );
        if !guard.namespaces_by_id.contains_key(&ns.id) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.namespaces_by_id.insert(
            ns.id,
            CacheEntry {
                value: ns,
                inserted_at: now,
            },
        );
    }

    /// Looks up a cached [`KeySpec`] by `(namespace_id, name)`.
    pub fn get_key_spec_by_name(&self, namespace_id: Uuid, name: &str) -> Option<KeySpec> {
        let now = self.clock.now();
        let key = (namespace_id, name.to_string());
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.key_specs_by_name.get(&key) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.key_specs_by_name.remove(&key);
        self.record_miss();
        None
    }

    /// Looks up a cached [`KeySpec`] by ID.
    pub fn get_key_spec_by_id(&self, id: Uuid) -> Option<KeySpec> {
        let now = self.clock.now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.key_specs_by_id.get(&id) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.key_specs_by_id.remove(&id);
        self.record_miss();
        None
    }

    /// Caches a [`KeySpec`] indexed by both `(namespace_id, name)` and ID.
    pub fn insert_key_spec(&self, spec: KeySpec) {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return;
        }
        let now = self.clock.now();
        let name_key = (spec.namespace_id, spec.name.clone());
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.key_specs_by_name.contains_key(&name_key) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.key_specs_by_name.insert(
            name_key,
            CacheEntry {
                value: spec.clone(),
                inserted_at: now,
            },
        );
        if !guard.key_specs_by_id.contains_key(&spec.id) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.key_specs_by_id.insert(
            spec.id,
            CacheEntry {
                value: spec,
                inserted_at: now,
            },
        );
    }

    /// Looks up a cached [`Policy`] by ID.
    pub fn get_policy_by_id(&self, id: Uuid) -> Option<Policy> {
        let now = self.clock.now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.policies_by_id.get(&id) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.policies_by_id.remove(&id);
        self.record_miss();
        None
    }

    /// Caches a [`Policy`] by ID.
    pub fn insert_policy(&self, policy: Policy) {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return;
        }
        let now = self.clock.now();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.policies_by_id.contains_key(&policy.id) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.policies_by_id.insert(
            policy.id,
            CacheEntry {
                value: policy,
                inserted_at: now,
            },
        );
    }

    /// Looks up cached bound policies for a normalized sorted subject list in `namespace_id`.
    pub fn get_policies_for_subjects(
        &self,
        namespace_id: Uuid,
        normalized_subjects: &[String],
    ) -> Option<Vec<Policy>> {
        let now = self.clock.now();
        let key = (namespace_id, normalized_subjects.to_vec());
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.policies_for_subject.get(&key) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.policies_for_subject.remove(&key);
        self.record_miss();
        None
    }

    /// Caches bound policies for a normalized sorted subject list in `namespace_id`.
    pub fn insert_policies_for_subjects(
        &self,
        namespace_id: Uuid,
        normalized_subjects: Vec<String>,
        policies: Vec<Policy>,
    ) {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return;
        }
        let now = self.clock.now();
        let key = (namespace_id, normalized_subjects);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !guard.policies_for_subject.contains_key(&key) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.policies_for_subject.insert(
            key,
            CacheEntry {
                value: policies,
                inserted_at: now,
            },
        );
    }

    /// Looks up a cached namespace KEK (`NS_KEK`).
    pub fn get_ns_kek(&self, namespace_id: Uuid) -> Option<SecretBytes> {
        let now = self.clock.now();
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.ns_keks.get(&namespace_id) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.ns_keks.remove(&namespace_id);
        self.record_miss();
        None
    }

    /// Caches a namespace KEK (`NS_KEK`).
    pub fn insert_ns_kek(&self, namespace_id: Uuid, kek: SecretBytes) {
        self.insert_ns_kek_inner(namespace_id, kek, None);
    }

    /// Caches a namespace KEK only if the cache epoch still equals `expected_epoch`.
    pub fn insert_ns_kek_if_epoch(
        &self,
        namespace_id: Uuid,
        kek: SecretBytes,
        expected_epoch: u64,
    ) -> bool {
        self.insert_ns_kek_inner(namespace_id, kek, Some(expected_epoch))
    }

    fn insert_ns_kek_inner(
        &self,
        namespace_id: Uuid,
        kek: SecretBytes,
        expected_epoch: Option<u64>,
    ) -> bool {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return false;
        }
        let now = self.clock.now();
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if expected_epoch.is_some_and(|epoch| guard.epoch != epoch) {
            return false;
        }
        if !guard.ns_keks.contains_key(&namespace_id) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.ns_keks.insert(
            namespace_id,
            CacheEntry {
                value: kek,
                inserted_at: now,
            },
        );
        true
    }

    /// Looks up a cached unwrapped DEK for `(key_spec_id, version)`.
    pub fn get_dek(&self, key_spec_id: Uuid, version: u32) -> Option<SecretBytes> {
        let now = self.clock.now();
        let key = (key_spec_id, version);
        {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.deks.get(&key) else {
                self.record_miss();
                return None;
            };
            if self.is_fresh(entry.inserted_at, now) {
                self.record_hit();
                return Some(entry.value.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.deks.remove(&key);
        self.record_miss();
        None
    }

    /// Caches an unwrapped DEK for `(key_spec_id, version)`.
    pub fn insert_dek(&self, key_spec_id: Uuid, version: u32, dek: SecretBytes) {
        self.insert_dek_inner(key_spec_id, version, dek, None);
    }

    /// Caches an unwrapped DEK only if the cache epoch still equals `expected_epoch`.
    pub fn insert_dek_if_epoch(
        &self,
        key_spec_id: Uuid,
        version: u32,
        dek: SecretBytes,
        expected_epoch: u64,
    ) -> bool {
        self.insert_dek_inner(key_spec_id, version, dek, Some(expected_epoch))
    }

    fn insert_dek_inner(
        &self,
        key_spec_id: Uuid,
        version: u32,
        dek: SecretBytes,
        expected_epoch: Option<u64>,
    ) -> bool {
        if self.max_entries == 0 || self.ttl <= Duration::zero() {
            return false;
        }
        let now = self.clock.now();
        let key = (key_spec_id, version);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if expected_epoch.is_some_and(|epoch| guard.epoch != epoch) {
            return false;
        }
        if !guard.deks.contains_key(&key) {
            guard.ensure_capacity(now, self.ttl, self.max_entries);
        }
        guard.deks.insert(
            key,
            CacheEntry {
                value: dek,
                inserted_at: now,
            },
        );
        true
    }

    /// Returns the cached derived `TokenHashKey`, if present.
    pub fn get_token_hash_key(&self) -> Option<SecretBytes> {
        let value = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .token_hash_key
            .clone();
        if value.is_some() {
            self.record_hit();
        } else {
            self.record_miss();
        }
        value
    }

    /// Stores the derived `TokenHashKey` until [`Self::clear_and_zeroize`].
    pub fn set_token_hash_key(&self, key: SecretBytes) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.token_hash_key = Some(key);
    }

    /// Stores the derived `TokenHashKey` only if the cache epoch still equals `expected_epoch`.
    pub fn set_token_hash_key_if_epoch(&self, key: SecretBytes, expected_epoch: u64) -> bool {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if guard.epoch != expected_epoch {
            return false;
        }
        guard.token_hash_key = Some(key);
        true
    }

    /// Evicts a key spec and all cached unwrapped DEK versions belonging to it.
    pub fn invalidate_key_spec(&self, namespace_id: Uuid, key_spec_id: Uuid) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.key_specs_by_id.remove(&key_spec_id);
        guard
            .key_specs_by_name
            .retain(|(ns, _), entry| !(*ns == namespace_id && entry.value.id == key_spec_id));
        guard.deks.retain(|(id, _), _| *id != key_spec_id);
    }

    /// Evicts all cached policies and subject-policy bindings for `namespace_id`.
    pub fn invalidate_namespace_policies(&self, namespace_id: Uuid) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard
            .policies_by_id
            .retain(|_, entry| entry.value.namespace_id != namespace_id);
        guard
            .policies_for_subject
            .retain(|(ns, _), _| *ns != namespace_id);
    }

    /// Evicts a namespace along with its cached KEK, key specs, DEKs, and policies.
    pub fn invalidate_namespace(&self, namespace_id: Uuid) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.namespaces_by_id.remove(&namespace_id);
        guard
            .namespaces_by_name
            .retain(|_, entry| entry.value.id != namespace_id);
        guard.ns_keks.remove(&namespace_id);

        let mut removed_specs = Vec::new();
        guard.key_specs_by_id.retain(|id, entry| {
            if entry.value.namespace_id == namespace_id {
                removed_specs.push(*id);
                false
            } else {
                true
            }
        });
        guard
            .key_specs_by_name
            .retain(|(ns, _), _| *ns != namespace_id);
        guard
            .deks
            .retain(|(spec_id, _), _| !removed_specs.contains(spec_id));
        guard
            .policies_by_id
            .retain(|_, entry| entry.value.namespace_id != namespace_id);
        guard
            .policies_for_subject
            .retain(|(ns, _), _| *ns != namespace_id);
    }

    /// Clears every entry, bumps the epoch, and drops/zeroizes all cached key material.
    pub fn clear_and_zeroize(&self) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.namespaces_by_name.clear();
        guard.namespaces_by_name.shrink_to_fit();
        guard.namespaces_by_id.clear();
        guard.namespaces_by_id.shrink_to_fit();
        guard.key_specs_by_name.clear();
        guard.key_specs_by_name.shrink_to_fit();
        guard.key_specs_by_id.clear();
        guard.key_specs_by_id.shrink_to_fit();
        guard.policies_by_id.clear();
        guard.policies_by_id.shrink_to_fit();
        guard.policies_for_subject.clear();
        guard.policies_for_subject.shrink_to_fit();
        guard.ns_keks.clear();
        guard.ns_keks.shrink_to_fit();
        guard.deks.clear();
        guard.deks.shrink_to_fit();
        guard.token_hash_key = None;
    }
}
