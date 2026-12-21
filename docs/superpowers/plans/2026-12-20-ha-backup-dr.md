# TiroCrypt High Availability, Vault/Node Loss & Encrypted Backup/Restore Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete active-active PostgreSQL high availability (cross-node `seal_metadata` sync + peer auto-join, multi-replica Helm chart with K8s native PKCS#11 sidecar), encrypted backup/restore runbook, automated 3-node Postgres HA/DR CI suite, and Minikube Kubernetes KMS v2 vault-loss recovery verification.

**Architecture:** `vault-core` adds `InvalidationEvent::SealMetadataChanged`, `Seal::sync_metadata`, and default no-op `StorageBackend::notify_seal_metadata_changed`. `vault-crypto` implements phase-aware `sync_metadata_any_phase` on `ShamirSeal` (delegated from `AutoSeal`), enforcing generation monotonicity and verifying the live `RK` canary when `Unsealed`. `vault-storage` emits `SealMetadataChanged` inside `PostgresStorage::update_seal_metadata` and in `notify_seal_metadata_changed()` (called from `VaultService::init()` only after bootstrap rows and `sys.init` persist). `vault-service` syncs on subscribe, `SealMetadataChanged`, and `FullFlush`, spawning a deduplicated, bounded, shutdown- and `manual_seal_count`-cancellable auto-join task strictly on `Uninitialized → Sealed`. Helm adds backward-compatible PostgreSQL HA + `http_kms` / native-sidecar `pkcs11_uds`. Two Python stdlib scripts verify live 3-node Postgres HA + encrypted backup/restore (CI job `ha-backup-dr`) and Minikube KMS v2 vault-loss recovery (`--vault-loss`).

**Tech Stack:** Existing 10 workspace crates (zero new crates in the 9 core crates, `cryptoki` isolated solely to `crates/vault-pkcs11`, `time::OffsetDateTime`), Helm v3 (K8s ≥ 1.29 for `pkcs11_uds` native sidecar), PostgreSQL 16 (`pg_dump`/`pg_restore`), SQLite (`VACUUM INTO`), OpenSSL + Python stdlib HMAC-SHA256 Encrypt-then-MAC, GitHub Actions CI.

**Spec:** [docs/superpowers/specs/2026-12-20-ha-backup-dr-design.md](../specs/2026-12-20-ha-backup-dr-design.md)

## Status (2026-12-20)

All 5 tasks are complete, reviewed, and approved on `feat/ha-backup-dr` (merged to `main`). PostgreSQL HA itself (replication, failover, Patroni) is out of scope and handled by cloud-managed PostgreSQL.

| Task | Commits | Verification |
| --- | --- | --- |
| 1 — Cross-node seal metadata sync core | `9687ece`, `c21f07b` | `vault-core`/`vault-crypto`/`vault-storage` tests + live Docker Postgres 16 contract tests (7/7) |
| 2 — `VaultService` auto-join & retry latch | `db802bf`, `29a62cc` | `vault-service` (56/56), `vault-server` (23/23), clippy clean |
| 3 — Multi-replica Postgres HA Helm chart | `ba0a13b`, `3b19a15` | 19/19 `alpine/helm:3.16` `lint`/`template` cases |
| 4 — Backup/restore runbook, 3-node HA/DR suite & CI job | `fd78dbc`, `3b19a15` | Docker Postgres 16 `PASS: postgres-ha-dr (nodes=5, signed_events=67)` and `PASS: sqlite-backup-dr (nodes=1, signed_events=8)` |
| 5 — Minikube KMS v2 `--vault-loss` & final review | `eb35009`, `3b19a15` | `py_compile` + unit/interop self-tests passed; live Minikube `--vault-loss` skipped locally (`minikube`/`kubectl` not installed) |

---

## Global Constraints

1. **Zero new external crates** in the 9 core crates (`crates/vault-{core,crypto,storage,audit,auth,service,api,server,cli}/Cargo.toml`); `cryptoki` remains strictly isolated to `crates/vault-pkcs11/Cargo.toml` (enforced by CI's per-manifest guard).
2. **`#![forbid(unsafe_code)]`** across all 10 workspace crates.
3. **`time::OffsetDateTime`** everywhere (never `chrono`).
4. **Strict crate boundaries:** `vault-core` has zero crypto/DB/HTTP/gRPC deps; `vault-crypto` has zero async runtime/DB/network deps; `vault-service` has zero `sqlx`/`axum`/`tonic` deps.
5. **Backward compatibility:** Single-node SQLite Helm defaults (`replicas: 1`, `storage.backend: "sqlite"`) and default `scripts/check-kms-etcd.py` keep working unchanged; older nodes receiving unknown `InvalidationEvent::SealMetadataChanged` JSON already fall back to `InvalidationEvent::FullFlush` (`crates/vault-storage/src/postgres.rs:274`).
6. **Secret hygiene:** Never put DB passwords, HSM PINs, KMS bearer tokens, or Shamir recovery shares in Helm ConfigMaps, container args, logs, errors, metrics, audit `details`, or backup archives.
7. **No crypto/API changes:** Keep ciphertext framing, KDF domains, `vault.proto`, REST endpoints, and Admin Portal UI unchanged.

## Review Focus

1. **Emergency `seal()` stays `Sealed`:** Calling `POST /v1/sys/seal` followed by `SealMetadataChanged` or `FullFlush` (or during an active peer auto-join retry sleep) must never auto-unseal the node — pinned in Task 2.
2. **Foreign/corrupt `SealMetadata` while `Unsealed`:** Higher-generation metadata whose canary fails `verify_canary` against the live `RK` must return an error and leave live `RK` and current metadata untouched — pinned in Task 1.
3. **Boot-time `init()` race:** A sibling node booting `Uninitialized` while `node-0` finishes `init()` before the sibling registers `LISTEN` must still auto-join via the initial post-subscribe sync and retry transient wrapper failures without blocking `LISTEN/NOTIFY` — pinned in Task 2.
4. **Helm HA guards & native sidecar wiring:** Chart must reject `replicas > 1` with `sqlite`, reject missing Postgres secret or invalid `seal` fields, omit PVCs for stateless Postgres HA (`audit.jsonFile.enabled: false`), and run `tirocrypt-pkcs11` as an `initContainers` native sidecar (`restartPolicy: Always` + socket `startupProbe`) with `mechanism` and `previousKeyIds` wired to both containers — pinned in Task 3.
5. **Tampered encrypted backup rejection:** Flipping a byte in an encrypted backup archive must fail authenticated Encrypt-then-MAC verification before decryption/restore, and the raw archive must contain no plaintext SQL/JSON markers — pinned in Task 4 (and reused in Task 5).

---

### Task 1: Cross-Node Seal Metadata Sync Core (`vault-core`, `vault-crypto`, `vault-storage`)

**Files:**
- Modify: `crates/vault-core/src/types.rs:693-706`
- Modify: `crates/vault-core/src/ports.rs:106-128`, `268-271`
- Modify: `crates/vault-crypto/src/seal.rs:322-355`, `535-647`
- Modify: `crates/vault-crypto/src/auto_seal.rs` (`impl Seal for AutoSeal`)
- Modify: `crates/vault-storage/src/postgres.rs:382-443`, `1260-1281`
- Test: `crates/vault-crypto/tests/auto_seal_tests.rs`, `crates/vault-storage/tests/contract.rs`

**Interfaces:**
- Produces:
  - `InvalidationEvent::SealMetadataChanged` (unit variant on `vault_core::InvalidationEvent`)
  - `async fn Seal::sync_metadata(&self, _metadata: SealMetadata) -> Result<SealState, CoreError>` (default returns `Ok(self.state().await)`)
  - `async fn StorageBackend::notify_seal_metadata_changed(&self) -> Result<(), CoreError>` (default returns `Ok(())`)
  - `ShamirSeal::sync_metadata_any_phase(&self, metadata: SealMetadata) -> Result<SealState, CoreError>` (called by both `ShamirSeal::sync_metadata` and `AutoSeal::sync_metadata`)

- [x] **Step 1: Write failing tests**
  - In `crates/vault-crypto/tests/auto_seal_tests.rs`:
    - `sync_metadata_uninitialized_transitions_to_sealed_and_returns_uninitialized`
    - `sync_metadata_sealed_updates_monotonic_clears_shares_and_rejects_regression`
    - `sync_metadata_unsealed_idempotent_same_gen_and_rejects_same_gen_diff`
    - `sync_metadata_unsealed_higher_gen_verifies_canary_and_preserves_rk` (verifies `seal.root_key()` still decrypts pre-rekey data and metadata generation advances)
    - `sync_metadata_unsealed_rejects_foreign_canary_leaving_rk_and_metadata_unchanged` *(Review Focus #2)*
  - In `crates/vault-storage/tests/contract.rs` (inside Postgres contract test `if configured`):
    - Verify `update_seal_metadata` emits `InvalidationEvent::SealMetadataChanged`, `notify_seal_metadata_changed()` emits `InvalidationEvent::SealMetadataChanged`, and `save_seal_metadata` does **not** emit before bootstrap rows finish.
- [x] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --locked -p vault-crypto --test auto_seal_tests`
  - Expected: compile error (`sync_metadata` / `SealMetadataChanged` missing).
- [x] **Step 3: Implement `vault-core`, `vault-crypto`, and `vault-storage` changes**
  - Add `InvalidationEvent::SealMetadataChanged` in `crates/vault-core/src/types.rs`.
  - Add default `Seal::sync_metadata` and `StorageBackend::notify_seal_metadata_changed` in `crates/vault-core/src/ports.rs`.
  - Implement `ShamirSeal::sync_metadata_any_phase` in `crates/vault-crypto/src/seal.rs`: validate invariants with `validate_metadata_invariants(&metadata, true)?`; `Uninitialized` → `Sealed` (bump `epoch`, return `Ok(SealState::Uninitialized)`); `Sealed` → reject regression, clear `pending_shares` + replace + bump `epoch` on change (return `Ok(SealState::Sealed)`); `Unsealed` → reject regression, idempotent if same gen & equal, `Conflict` if same gen & differs, for higher gen call `Self::verify_canary(root_key, &metadata)?` before replacing metadata & bumping `epoch` (never replacing `root_key`; return `Ok(SealState::Unsealed)`). Wire `Seal::sync_metadata` on `ShamirSeal` and `AutoSeal`.
  - In `crates/vault-storage/src/postgres.rs`: emit `notify_invalidation(&mut tx, &InvalidationEvent::SealMetadataChanged).await?` in `update_seal_metadata` right before `tx.commit()` (after `rows_affected() == 1`); do **not** emit in `save_seal_metadata`. Implement `notify_seal_metadata_changed(&self)` using `SELECT pg_notify($1, $2)` with serialized `InvalidationEvent::SealMetadataChanged` on `brand::INVALIDATION_CHANNEL`.
  - Ensure `vault-service/src/service.rs`'s `match maybe_event` handles `InvalidationEvent::SealMetadataChanged` minimally so workspace compiles cleanly (full handling lands in Task 2).
- [x] **Step 4: Verify & commit**
  - Run: `cargo test --locked -p vault-core -p vault-crypto -p vault-storage && cargo clippy --locked --workspace --all-targets -- -D warnings`
  - Commit (`BypassSandbox: true` for `git commit`): `feat(core,crypto,storage): add SealMetadataChanged and phase-aware sync_metadata`

---

### Task 2: `VaultService` Auto-Join, Retry Latch & `vault-server` Wiring (`vault-service`, `vault-server`)

**Files:**
- Modify: `crates/vault-service/src/config.rs:11-103`
- Modify: `crates/vault-service/src/service.rs` (`VaultService`, `init`, `start_background_tasks`, `perform_fail_safe_seal`, new `sync_seal_metadata_from_storage`)
- Modify: `crates/vault-server/src/config.rs:925-965` (wiring `ServiceConfig`)
- Modify: `crates/vault-server/src/server.rs:586-652`, `790-810`
- Test: `crates/vault-service/tests/service_tests.rs`, `crates/vault-server/src/server.rs`

**Interfaces:**
- Consumes: `InvalidationEvent::SealMetadataChanged`, `Seal::sync_metadata`, `StorageBackend::notify_seal_metadata_changed` (from Task 1).
- Produces:
  - `ServiceConfig::{auto_unseal_startup_retries: u32, auto_unseal_retry_delay_secs: u64}` (defaults `3` and `2`; validated `<= 20` and `<= 3600`)
  - `pub fn VaultService::manual_seal_count(&self) -> u64`
  - `pub async fn VaultService::sync_seal_metadata_from_storage(&self) -> Result<(), CoreError>`

- [x] **Step 1: Write failing tests**
  - In `crates/vault-service/tests/service_tests.rs`:
    - `init_notifies_seal_metadata_changed_only_after_bootstrap_rows` (asserts `notify_seal_metadata_changed` fires after `create_namespace`, `create_policy`, `create_token`, and `sys.init`).
    - `sync_seal_metadata_uninitialized_auto_joins_and_retries_without_blocking_listener` (peer starts `Uninitialized` with flaky wrapper returning `SealUnavailable` once then `Ok`; asserts peer reaches `Unsealed` and subsequent `KeySpecChanged` events are still processed while retry sleeps) *(Review Focus #3)*.
    - `sync_seal_metadata_after_manual_seal_stays_sealed` (emergency `seal()` then `SealMetadataChanged` and `FullFlush` events; asserts node stays `Sealed`) *(Review Focus #1)*.
    - `manual_seal_cancels_in_flight_auto_join_retry_task` (wrapper fails first attempt, operator triggers `seal()` during retry sleep, wrapper recovers on attempt 2; asserts node stays `Sealed` and wrapper is not called again) *(Review Focus #1)*.
    - `sync_seal_metadata_on_initial_subscribe_closes_boot_init_race` (metadata already in storage before `start_background_tasks()` subscribes; asserts peer transitions and auto-unseals immediately).
    - `sync_seal_metadata_updates_unsealed_peer_after_rekey_and_migrate` (peer stays `Unsealed`, `seal_status()` reflects new generation and `seal_type`).
    - `sync_seal_metadata_config_shamir_mismatch_logs_and_stays_sealed` (no crash loop, `seal_status().auto_unseal_enabled == true`, state stays `Sealed`).
    - `service_config_validates_auto_unseal_retry_bounds` (`retries = 21` and `delay = 3601` rejected).
- [x] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --locked -p vault-service --test service_tests sync_seal_metadata`
  - Expected: compile/test failure.
- [x] **Step 3: Implement `ServiceConfig`, `VaultService`, and `vault-server` wiring**
  - Add `auto_unseal_startup_retries` (default `3`, max `20`) and `auto_unseal_retry_delay_secs` (default `2`, max `3600`) to `ServiceConfig` with constants `DEFAULT_AUTO_UNSEAL_STARTUP_RETRIES`, `MAX_AUTO_UNSEAL_STARTUP_RETRIES`, `DEFAULT_AUTO_UNSEAL_RETRY_DELAY_SECS`, `MAX_AUTO_UNSEAL_RETRY_DELAY_SECS`.
  - On `VaultService`: add `manual_seal_count: Arc<AtomicU64>` and `auto_join_in_flight: Arc<AtomicBool>`. Increment `manual_seal_count` (`Ordering::Release`) inside `perform_fail_safe_seal()` when `action == "sys.seal"`. Expose `pub fn manual_seal_count(&self) -> u64` (`Ordering::Acquire`).
  - In `VaultService::init()`: right after `sys.init` persists (before post-init `auto_unseal`), call `if let Err(err) = self.storage.notify_seal_metadata_changed().await { tracing::warn!(error = %err, "failed to notify peers of initial seal metadata"); }`.
  - Implement `sync_seal_metadata_from_storage(&self)`: fetch `get_seal_metadata()`, return `Ok(())` if `None`; call `self.seal.sync_metadata(meta).await?`; if `previous == SealState::Uninitialized && self.seal.auto_unseal_enabled()`, attempt CAS `auto_join_in_flight` (`false -> true`) and spawn a bounded retry task (using an RAII guard to clear `auto_join_in_flight`) capturing `snapshot_manual_seal = self.manual_seal_count()`. Each iteration checks `!*shutdown_rx.borrow()`, `self.manual_seal_count() == snapshot_manual_seal`, and `self.seal.state().await == SealState::Sealed`, races `self.auto_unseal()` and retry sleep against `shutdown_rx.changed()`. Do not retry non-transient `InvalidInput`/`Conflict` mismatch errors; log warning and stay `Sealed`.
  - In `start_background_tasks()`: run `sync_seal_metadata_from_storage().await` (logging errors, never exiting the loop) right after `subscribe_invalidations()` succeeds, on `InvalidationEvent::SealMetadataChanged`, and on `InvalidationEvent::FullFlush`.
  - In `crates/vault-server/src/config.rs`: forward `self.seal.startup_retries` and `self.seal.startup_retry_delay_secs` into `ServiceConfig`.
  - In `crates/vault-server/src/server.rs`: snapshot `manual_seal_count = service.manual_seal_count()` at the start of `attempt_startup_auto_unseal` and abort immediately if it changes (closing the narrow startup-retry manual-seal race too). Add a targeted unit test in `server.rs`.
- [x] **Step 4: Verify & commit**
  - Run: `cargo test --locked -p vault-service && cargo test --locked -p vault-server` (`BypassSandbox: true` for loopback tests in `vault-server`) and `cargo clippy --locked --workspace --all-targets -- -D warnings`.
  - Commit (`BypassSandbox: true`): `feat(service,server): sync seal metadata across nodes with bounded auto-join`

---

### Task 3: Multi-Replica PostgreSQL HA Helm Chart (`deploy/helm/tirocrypt/`)

**Files:**
- Create: `deploy/helm/tirocrypt/templates/_helpers.tpl`
- Create: `deploy/helm/tirocrypt/templates/pdb.yaml`
- Modify: `deploy/helm/tirocrypt/values.yaml`
- Modify: `deploy/helm/tirocrypt/templates/vault.yaml`
- Modify: `deploy/helm/tirocrypt/README.md`

**Interfaces:**
- Consumes: `TIROCRYPT_NODE_ID`, `TIROCRYPT_STORAGE_DATABASE_URL`, `audit.postgres.enabled`, `[seal.http_kms]`, `[seal.pkcs11_uds]`, `tirocrypt-pkcs11` CLI flags (`--socket`, `--library`, `--slot-id`/`--token-label`, `--pin-file`, `--key-label`, `--previous-key-label`, `--mechanism`).
- Produces: Backward-compatible Helm chart supporting default single-node SQLite (`replicas: 1`) and multi-replica PostgreSQL HA (`replicas >= 2`, `http_kms` or K8s native sidecar `pkcs11_uds`).

- [x] **Step 1: Define chart values & validation helpers**
  - In `values.yaml`: keep existing defaults (`image`, `imagePullSecrets`, `tlsSecret`, `trustedProxies`, `storage.size`, `storage.className`, `resources`) and add:
    - `replicas: 1`
    - `antiAffinity: soft` (`soft | hard | none`)
    - `pdb: { enabled: null, minAvailable: 1, maxUnavailable: null }` (`enabled: null` auto-enables when `replicas > 1`)
    - `storage.backend: sqlite` (`sqlite | postgres`), `storage.postgres: { databaseUrlSecret: { name: "", key: "database-url" }, maxConnections: 16 }`
    - `audit: { postgres: { enabled: null }, jsonFile: { enabled: null, path: "/data/audit.jsonl", fsync: true }, stdout: { enabled: false } }` (`null` defaults: Postgres audit `true` when `postgres`, JSON file `true` when `sqlite` and `false` when `postgres`)
    - `seal`: `{ type: shamir, startupRetries: 3, startupRetryDelaySecs: 2, httpKms: { profile: generic, endpoint: "", keyId: "", previousKeyIds: [], mount: transit, vaultNamespace: "", timeoutSecs: 10, tokenSecret: { name: "", key: "token" }, caCertSecret: { name: "", key: "ca.crt" }, clientTlsSecret: { name: "" } }, pkcs11: { image: { repository: ghcr.io/beyondcommit/tirocrypt-pkcs11, tag: "", digest: "" }, libraryPath: "", slotId: null, tokenLabel: "", keyLabel: "", previousKeyIds: [], mechanism: aes-gcm, timeoutSecs: 10, pinSecret: { name: "", key: "pin" }, resources: {}, extraEnv: [], extraVolumeMounts: [], extraVolumes: [], tmpEmptyDir: false } }`
  - In `_helpers.tpl`: define image resolution helper, validation guards using `fail` (reject `replicas > 1` with `sqlite`; reject missing Postgres secret; reject invalid `seal.type`, missing `httpKms.endpoint`/`keyId`/`tokenSecret.name`; reject missing `pkcs11` `image` tag/digest, `libraryPath`, `keyLabel`, `pinSecret.name`, invalid `mechanism`, or both/neither of `slotId`/`tokenLabel`).
- [x] **Step 2: Update `templates/vault.yaml` and create `templates/pdb.yaml`**
  - Keep `StatefulSet` for both SQLite and Postgres HA (stable pod names `<release>-vault-0/1/2` preserve per-node Ed25519 `node_id` audit chains).
  - Inject `TIROCRYPT_NODE_ID` via `fieldRef: metadata.name`.
  - In Postgres mode: inject `TIROCRYPT_STORAGE_DATABASE_URL` via `secretKeyRef` (never in ConfigMap!), enable `audit.postgres.enabled` per resolved default, omit `volumeClaimTemplates` when neither `sqlite` nor `audit.jsonFile.enabled`.
  - Add `podAntiAffinity` (`soft` / `hard` / `none`) on `kubernetes.io/hostname` and `PodDisruptionBudget` in `templates/pdb.yaml` (rendered when enabled or `replicas > 1`).
  - Wire `[seal.http_kms]` ConfigMap + read-only Secret mounts (`0440`, no inline tokens!) and `[seal.pkcs11_uds]` Kubernetes **native sidecar** (`initContainers` with `restartPolicy: Always`, `startupProbe` executing `test -S /run/tirocrypt-pkcs11/sock/pkcs11.sock`, shared `emptyDir` at `/run/tirocrypt-pkcs11`, `fsGroup: 10001`, `--socket /run/tirocrypt-pkcs11/sock/pkcs11.sock`, `--mechanism`, repeatable `--previous-key-label`, `--pin-file`, optional `extraEnv` / `extraVolumeMounts` / `extraVolumes` / `/tmp` `emptyDir`, `readOnlyRootFilesystem: true`, `runAsUser: 10001`, `drop: ["ALL"]`).
  - Update `checksum/config` to hash the full rendered `vault.toml`.
  - Update `deploy/helm/tirocrypt/README.md` with HA Postgres + `http_kms` / `pkcs11_uds` (noting K8s ≥ 1.29 for native sidecar, no `kubeVersion` restriction in `Chart.yaml`), upgrade, and DR instructions.
- [x] **Step 3: Validate with `helm lint` + `helm template` matrix** *(Review Focus #4)*
  - Run `helm` via `alpine/helm:3.16` in Docker (`BypassSandbox: true`, since `helm` is not on host PATH):
    1. Default SQLite (`replicas: 1`): passes `lint` and renders PVC + `TIROCRYPT_NODE_ID` + `json_file` audit.
    2. Invalid SQLite + `replicas: 2`: **fails** with clear error.
    3. Invalid Postgres missing `databaseUrlSecret.name`: **fails**.
    4. Invalid `pkcs11_uds` with both `slotId` and `tokenLabel`: **fails**.
    5. Postgres HA (`replicas: 3`, `audit.jsonFile.enabled: false`): renders `PodDisruptionBudget`, soft anti-affinity, `TIROCRYPT_STORAGE_DATABASE_URL` `secretKeyRef`, **zero** `volumeClaimTemplates`, no DB URL in ConfigMap.
    6. Postgres HA + `http_kms`: renders `[seal.http_kms]` with `token_file`, zero inline token in ConfigMap, Secret mount `0440`.
    7. Postgres HA + `pkcs11_uds` (`previousKeyIds: ["old-k1"]`, `mechanism: aes-key-wrap-pad`, `tmpEmptyDir: true`): renders `initContainers` native sidecar with `restartPolicy: Always`, `startupProbe`, `--mechanism aes-key-wrap-pad`, `--previous-key-label old-k1`, `previous_key_ids = ["old-k1"]` in `vault.toml`, and `/tmp` `emptyDir`.
- [x] **Step 4: Commit**
  - Commit (`BypassSandbox: true`): `feat(helm): add multi-replica Postgres HA, PDB, anti-affinity, and auto-unseal`

---

### Task 4: Encrypted Backup/Restore Runbook, 3-Node Postgres HA/DR Suite & CI Job (`scripts/check-ha-backup.py`, `.github/workflows/ci.yml`, `docs/guide.md`, `CHANGELOG.md`, `agent.md`)

**Files:**
- Create: `scripts/check-ha-backup.py` (executable)
- Modify: `.github/workflows/ci.yml` (add `ha-backup-dr` job with `postgres:16` service + `postgresql-client`)
- Modify: `docs/guide.md` (add `Backup, Restore & High Availability` runbook)
- Modify: `CHANGELOG.md` (add Unreleased HA/DR entry)
- Modify: `agent.md` (mention `SealMetadataChanged`, HA Helm mode, `check-ha-backup.py`)
- Modify: `docs/superpowers/plans/2026-12-20-pre-pilot-hardening.md:52-53` (tick Auto-Unseal at `c9d9403` and HA/DR once verified)

**Interfaces:**
- Consumes: `tirocryptd`, `tirocrypt-cli`, PostgreSQL 16 (`pg_dump`/`pg_restore`/`psql`), `openssl`, Python 3 stdlib (`sqlite3`, `hmac`, `hashlib`, `http.server`).
- Produces: Reusable authenticated Encrypt-then-MAC archive helper (in `scripts/check-ha-backup.py`), full 3-node HA + DR CI gate (`ha-backup-dr`), and operator backup/restore runbook.

- [x] **Step 1: Implement `scripts/check-ha-backup.py`**
  - CLI args: `--tirocryptd`, `--tirocrypt-cli`, `--postgres-url` (base admin URL, creates/drops disposable DBs per run), `--mode all|postgres|sqlite`.
  - Authenticated Encrypt-then-MAC helper using `openssl enc -aes-256-ctr` + HKDF-like split keys + `hmac.new(..., sha256)` over `header || iv || ciphertext` (`hmac.compare_digest` before decrypting), rejecting tampered bytes immediately *(Review Focus #5)*.
  - Loopback Python stdlib `http_kms` (`generic` profile) mock server (random bearer token in `token_file`, active `key_id` + `previous_key_ids`, `allow_insecure_http = true`, configurable outage toggle).
  - **Postgres 3-node HA + DR flow:**
    1. Start `node-0`, `node-1`, `node-2` (distinct ports, `TIROCRYPT_NODE_ID=node-{0,1,2}`, `storage.backend=postgres`, `audit.postgres.enabled=true`, `enable_scheduler=true`, `seal.type=http_kms`, `rate_limit.unseal_burst=100`).
    2. Assert all 3 boot `Uninitialized`; `POST /v1/sys/init` (2-of-3) on `node-0` → poll until `node-1` and `node-2` automatically transition `Uninitialized → Sealed → Unsealed` without restart!
    3. Cross-node `LISTEN/NOTIFY`: create namespace + AEAD key + FF1 key + policy + scoped token and encrypt on `node-0`; decrypt on `node-1` & `node-2`; rotate AEAD key on `node-1` → assert `node-2` encrypts at v2 immediately; update policy / disable key / revoke token on `node-0` → assert `node-1` & `node-2` reject immediately.
    4. Multi-node scheduler contention: create auto-rotating key (with short `min_rotation_interval_secs = 2`, `scheduler_poll_secs = 1`); wait for rotation → assert `current_version == 2` (exactly 1 new version, no duplicates).
    5. Cross-node `rekey` on `node-0` (new 2-of-3 shares) and `migrate` (`auto -> shamir -> auto`) on `node-1` → assert `node-2` `GET /v1/sys/seal-status` updates `generation` and `seal_type` live without restart; assert emergency `POST /v1/sys/seal` on `node-2` stays `Sealed` across another `rekey` / `SealMetadataChanged`, then recover `node-2` via `POST /v1/sys/unseal/auto`.
    6. **Live node loss & replacement:** `SIGKILL` `node-1` while running encrypt/decrypt requests against `node-0` and `node-2`; boot replacement `node-3` → auto-unseals automatically and decrypts pre-kill AEAD + FF1 ciphertexts.
    7. **Encrypted backup & total DR:** `pg_dump -Fc` → Encrypt-then-MAC archive → verify raw archive contains no plaintext markers (`seal_metadata`, `key_specs`, `sys.init`) AND flipped byte fails verification → stop all nodes → `DROP DATABASE` + `CREATE DATABASE` fresh DB → decrypt & `pg_restore` → boot `node-dr` → verify **auto-unseal** decrypts AEAD + FF1 ciphertexts → `seal` + **offline Shamir recovery** (using post-rekey shares with `http_kms` mock stopped) also decrypts → export Postgres audit events for all nodes (`node-0`, `node-1`, `node-2`, `node-3`) to JSONL and run `tirocrypt-cli audit verify` confirming valid multi-node Ed25519 chains!
  - **SQLite online encrypted backup & DR flow:**
    - Disposable `tirocryptd` on SQLite + Shamir 2-of-3 + `audit.jsonl`: init, create AEAD + FF1 ciphertexts, take online `VACUUM INTO` snapshot (Python stdlib `sqlite3`) + copy `audit.jsonl` (post-`SIGHUP` or flushed), encrypt + MAC, verify tamper rejection & absence of plaintext markers, delete original DB + audit file, decrypt & restore, boot fresh `tirocryptd`, unseal with 2-of-3 shares, verify AEAD + FF1 decrypt continuity and `tirocrypt-cli audit verify`.
- [x] **Step 2: Add `ha-backup-dr` CI job & update docs**
  - Add `ha-backup-dr` job in `.github/workflows/ci.yml` (`services: postgres:16`, install `postgresql-client`, build `tirocryptd` & `tirocrypt-cli`, run `python3 scripts/check-ha-backup.py`). Keep existing jobs and dep guard unchanged.
  - Add `Backup, Restore & High Availability` section to `docs/guide.md` covering what lives in DB vs. out-of-band, Postgres logical (`pg_dump -Fc`) & physical/PITR (`pg_basebackup` / CloudNativePG / RDS), SQLite online `VACUUM INTO` (warning never to raw-`cp` live WAL), authenticated encryption guidance, strict separation of Shamir recovery shares, `previous_key_ids` wrap-key retention rule, and post-restore verification checklist.
  - Update `CHANGELOG.md`, `agent.md`, and tick completed Auto-Unseal line in `docs/superpowers/plans/2026-12-20-pre-pilot-hardening.md`.
- [x] **Step 3: Run `scripts/check-ha-backup.py` live against Docker `postgres:16`**
  - Verify `python3 -m py_compile scripts/check-ha-backup.py`.
  - Run inside a temporary Docker network with `postgres:16` + built `tirocryptd`/`tirocrypt-cli` + `postgresql-client` (`BypassSandbox: true`), verifying `PASS: postgres-ha-dr` and `PASS: sqlite-backup-dr`! Clean up disposable containers/network afterward.
- [x] **Step 4: Commit**
  - Commit (`BypassSandbox: true`): `feat(ha,dr): add 3-node Postgres HA/backup suite, CI job, and runbook`

---

### Task 5: Minikube Kubernetes KMS v2 Vault-Loss & Encrypted Restore + Final Review (`scripts/check-kms-etcd.py`, `deploy/helm/tirocrypt/README.md`)

**Files:**
- Modify: `scripts/check-kms-etcd.py` (add `--vault-loss` flag; default behavior unchanged)
- Modify: `deploy/helm/tirocrypt/README.md` (document `--vault-loss` & update HA/DR notes)
- Modify: `docs/superpowers/plans/2026-12-20-pre-pilot-hardening.md` (tick HA/DR line if verified)

**Interfaces:**
- Consumes: `tirocryptd`, `tirocrypt-kms`, `tirocrypt-cli` (from `tirocrypt:kms-lab` or freshly built image), `scripts/check-kms-etcd.py`.
- Produces: `--vault-loss` mode proving Kubernetes Secret recovery after total backing-vault + SQLite DB + audit-log destruction and encrypted backup restoration.

- [x] **Step 1: Extend `scripts/check-kms-etcd.py` with `--vault-loss` (keeping default mode unchanged)**
  - Parse `--vault-loss` via `argparse` (default `False` so `python3 scripts/check-kms-etcd.py` stays byte-compatible in flow).
  - In `--vault-loss` mode:
    - Run backing vault on SQLite (`/opt/tiro-test/vault.db`), Shamir **2-of-3**, and `audit.jsonl`.
    - Create synthetic Kubernetes Secret and confirm raw etcd record has `k8s:enc:kms:v2:tirocrypt:` prefix and no plaintext/base64 leak.
    - Take online SQLite backup (`VACUUM INTO`) + `audit.jsonl` copy inside the node, encrypt with authenticated Encrypt-then-MAC (reusing the same `openssl` + HMAC-SHA256 logic, checking tamper rejection!), and verify archive has no plaintext markers.
    - **Destroy vault & DB:** kill `tirocryptd`, delete `/opt/tiro-test/vault.db*` and `/opt/tiro-test/audit`, and replace `kube-apiserver` to drop its seed cache. Assert cold Secret read **fails** while vault is lost.
    - **Restore & recover:** verify MAC + decrypt archive, restore DB + `audit.jsonl`, restart `tirocryptd`, unseal with 2-of-3 Shamir shares, verify Kubernetes Secret read returns exact original bytes, confirm a fresh `decrypt` audit event was appended, and verify the restored audit chain passes `tirocrypt-cli audit verify`.
- [x] **Step 2: Update `deploy/helm/tirocrypt/README.md` and run static checks**
  - Run `python3 -m py_compile scripts/check-kms-etcd.py` and quick inline Python self-test for `encrypt_backup`/`decrypt_backup` (tamper rejection) and `configure()`.
  - If `minikube` and `kubectl` are installed on PATH, run `python3 scripts/check-kms-etcd.py --vault-loss`; otherwise record clearly in the task report that live Minikube execution was skipped due to missing `minikube`/`kubectl` on this host.
- [x] **Step 3: Commit**
  - Commit (`BypassSandbox: true`): `feat(kms): add --vault-loss encrypted backup/restore test to check-kms-etcd`
- [x] **Step 4: Final Whole-Branch Review & Fresh Verification**
  - Run whole-branch review (`main..HEAD`, `research`, `pro`) + at most one fix wave + scoped re-review if warranted.
  - Run fresh verification: `cargo test --locked --workspace` (incl. loopback tests), `cargo clippy --locked --workspace --all-targets -- -D warnings`, CI Python dependency guard, `scripts/check-openapi.py` (or stdlib fallback), `helm lint` matrix (Docker `alpine/helm`), and `scripts/check-ha-backup.py` (if touched in fix wave).
  - Clean up temporary images/SDD workspace and present the `finishing-a-development-branch` menu.
