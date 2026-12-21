# TiroCrypt High Availability, Vault/Node Loss & Encrypted Backup/Restore Design

**Date:** 2026-12-20
**Status:** Ready for Approval (builder-reviewed)
**Branch:** `main` (post-`c9d9403`, CI & Security workflows passing)
**Prior Spec:** [2026-12-20-auto-unseal-design.md](2026-12-20-auto-unseal-design.md)
**Roadmap:** [2026-12-20-pre-pilot-hardening.md](../plans/2026-12-20-pre-pilot-hardening.md)

---

## 1. Intent & Why

TiroCrypt already ships active-active building blocks (PostgreSQL storage with `LISTEN/NOTIFY` cache invalidation, CAS-guarded scheduled key rotation and purge, per-node Ed25519 audit chains, and pluggable Auto-Unseal via `http_kms` and isolated `pkcs11_uds`). Before cutting a tagged v0.1 release, three real gaps block enterprise HA and disaster-recovery readiness:

1. **Cross-node seal metadata drift:** `PostgresStorage::save_seal_metadata` and `update_seal_metadata` do not notify peer replicas over `LISTEN/NOTIFY`. Replicas that booted `Uninitialized` stay `Uninitialized` after replica-0 runs `init`, and `Unsealed` peers keep stale `seal_status` generation/type after `rekey` or `migrate_seal` until restart.
2. **Single-node-only Helm chart:** [deploy/helm/tirocrypt/templates/vault.yaml](../../../deploy/helm/tirocrypt/templates/vault.yaml) hardcodes `replicas: 1`, SQLite, and default `node_id = "node-1"` — there is no PostgreSQL HA mode, pod-unique `TIROCRYPT_NODE_ID`, `PodDisruptionBudget`, anti-affinity, or `[seal]` auto-unseal wiring.
3. **Unverified node loss, vault loss & backup/restore:** No automated test or runbook yet proves live node loss, multi-node scheduler contention, encrypted backup restoration to a clean database, multi-node audit-chain continuity after restore, or Kubernetes KMS v2 recovery after total vault + DB loss.

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- Keep TiroCrypt **active-active** on PostgreSQL with zero leader election.
- Synchronize `seal_metadata` across PostgreSQL replicas via `LISTEN/NOTIFY` (`InvalidationEvent::SealMetadataChanged`) and `FullFlush` reconnects, including automatic `Uninitialized → Sealed → auto_unseal` join for auto-unseal replicas without overwriting emergency `Sealed` state or live `RK`.
- Upgrade `deploy/helm/tirocrypt` to support multi-replica PostgreSQL HA, Secret-backed DB credentials, Downward API `TIROCRYPT_NODE_ID`, `PodDisruptionBudget`, anti-affinity, and `[seal]` (`shamir`, `http_kms`, `pkcs11_uds` sidecar), while staying **100% backward-compatible** with the default single-node SQLite installation.
- Document and verify **encrypted backup & restore** using standard DB snapshots (`pg_dump` / `pg_basebackup` for Postgres, online `VACUUM INTO` / `.backup` for SQLite) wrapped in standard authenticated encryption (OpenSSL / KMS / encrypted object storage) with Shamir recovery shares kept strictly out-of-band.
- Automate HA, node-loss, encrypted backup/restore (CI job `ha-backup-dr` + `scripts/check-ha-backup.py`), and Kubernetes KMS v2 vault-loss recovery (`scripts/check-kms-etcd.py --vault-loss`).

### Non-Goals
- No custom TiroCrypt-specific backup API or proprietary archive format (`sys/backup` / `sys/restore`). Enterprises already operate CloudNativePG, Barman, RDS snapshots, Velero, and KMS-encrypted object stores.
- No active-standby Raft or Postgres advisory-lock leader election.
- No PostgreSQL HA clustering itself (streaming replication, primary failover, Patroni, etc.) — PostgreSQL HA is out of scope and delegated to cloud-managed PostgreSQL (AWS RDS Multi-AZ, Google Cloud SQL HA, Azure Database for PostgreSQL Flexible Server, etc.).
- No cross-region multi-primary database replication design.
- No changes to cryptographic envelope framing, KDF domains, `vault.proto`, REST endpoints, or Admin Portal UI.

### Anti-Goals (Failure Modes Even If Tests Pass)
- Never allow a `SealMetadataChanged` notification to undo an operator's emergency `POST /v1/sys/seal` (auto-unseal on sync triggers **only** on `Uninitialized → Sealed`).
- Never replace an `Unsealed` node's live `RK` or accept metadata whose canary fails to verify against the live `RK`.
- Never place DB passwords, HSM PINs, KMS bearer tokens, or Shamir recovery shares inside Helm ConfigMaps, container args, or backup archives.
- Never add any new external Cargo crates to the 9 existing core crates (keep all 10 crates `#![forbid(unsafe_code)]`, `time::OffsetDateTime`, and `cryptoki` isolated solely to `crates/vault-pkcs11`).

## 3. Constraints
- **Zero new external crates** in the 9 core crates; `cryptoki` remains strictly isolated to `crates/vault-pkcs11`.
- **`#![forbid(unsafe_code)]`** across all 10 workspace crates.
- **`time::OffsetDateTime`** everywhere (never `chrono`).
- **Existing env vars:** `TIROCRYPT_DATABASE_URL` (or `TIROCRYPT_STORAGE_DATABASE_URL`), `TIROCRYPT_NODE_ID`, `TIROCRYPT_AUDIT_POSTGRES_ENABLED` (shares `storage.database_url` — there is no separate Postgres audit URL), and `TIROCRYPT_SEAL_*`.
- **Rolling-upgrade compatibility:** Older nodes receiving an unrecognized `InvalidationEvent` JSON variant already fall back to `InvalidationEvent::FullFlush` (`crates/vault-storage/src/postgres.rs:274`).

## 4. Approaches Considered

| Approach | Summary | Trade-off |
| --- | --- | --- |
| **A (Chosen)** | Active-active `SealMetadataChanged` sync + multi-replica PostgreSQL Helm chart + encrypted backup/restore runbook + automated 3-node Postgres HA/DR CI suite + Minikube KMS v2 `--vault-loss` check | Broadest coverage; closes every HA/DR gap listed in `deploy/helm/tirocrypt/README.md` before the v0.1 release dry-run |
| **B** | `SealMetadataChanged` sync + runbook + 3-node Postgres HA/DR CI suite only (defer Helm HA and K8s KMS vault-loss) | Faster to merge, but leaves Kubernetes users without a multi-replica Helm chart or verified vault-loss recovery |
| **C (Ruled out)** | Active-standby leader election via PostgreSQL advisory locks | Contradicts existing active-active architecture (per-node audit chains, CAS rotation/purge/rekey, `LISTEN/NOTIFY`); adds failover pauses and request forwarding for no benefit |

**Selected:** **Approach A** (with standard DB snapshots wrapped in authenticated encryption per user choice `#1`).

---

## 5. Component Design

### Component 1: Cross-Node Seal Metadata Sync (`vault-core`, `vault-crypto`, `vault-storage`, `vault-service`)

1. **`crates/vault-core/src/types.rs`:**
   - Append `SealMetadataChanged` (unit variant) to `InvalidationEvent`.
2. **`crates/vault-storage/src/postgres.rs`:**
   - In `update_seal_metadata` (`:382`), emit `notify_invalidation(&mut tx, &InvalidationEvent::SealMetadataChanged).await?` right before `tx.commit()` (`:440`) after confirming `res.rows_affected() == 1`.
   - **Engineering Call (builder check #2):** Do **not** emit `SealMetadataChanged` inside `save_seal_metadata` (`:349`), because `VaultService::init()` inserts `seal_metadata` *before* creating the `default` namespace, `system-admin` policy, `bootstrap` token, and `sys.init` audit event. Instead, add a default no-op `StorageBackend::notify_seal_metadata_changed(&self) -> Result<(), CoreError>` (implemented in `PostgresStorage` as `NOTIFY` `SealMetadataChanged`) and invoke it from `VaultService::init()` right after `sys.init` persists. This keeps `save_seal_metadata`'s contract unchanged across all 3 storage backends while preventing auto-unseal peers from marking themselves Ready on a half-initialized database.
   - Note: `init()` also runs a post-`sys.init` `FullFlush`-safe check; peers that happen to observe `seal_metadata` earlier via a concurrent reconnect simply stay safe because `init()` fails fast and logs clearly, and in normal operation peers join only after bootstrap rows exist.
3. **`crates/vault-core/src/ports.rs`:**
   - Add default method to `Seal`:
     ```rust
     /// Synchronizes persisted seal metadata into this node regardless of seal phase.
     ///
     /// Returns the previous [`SealState`] before the update (so callers can distinguish
     /// an `Uninitialized -> Sealed` transition from updates while already `Sealed`/`Unsealed`).
     async fn sync_metadata(&self, _metadata: SealMetadata) -> Result<SealState, CoreError> {
         Ok(self.state().await)
     }
     ```
4. **`crates/vault-crypto/src/seal.rs` & `auto_seal.rs`:**
   - Implement `sync_metadata_any_phase(&self, metadata: SealMetadata) -> Result<SealState, CoreError>` on `ShamirSeal` (delegated from `ShamirSeal::sync_metadata` and `AutoSeal::sync_metadata`):
     - Always call `validate_metadata_invariants(&metadata, true)?` before mutating state.
     - **`SealPhase::Uninitialized`:** Transition to `SealPhase::Sealed { metadata, pending_shares: BTreeMap::new() }`, bump `guard.epoch`, return `Ok(SealState::Uninitialized)`.
     - **`SealPhase::Sealed`:** Reject `metadata.generation < current.generation` with `CoreError::Conflict`. If `*current != metadata`, clear `pending_shares`, replace `*current = metadata`, bump `guard.epoch`. Return `Ok(SealState::Sealed)`.
     - **`SealPhase::Unsealed`:**
       - If `metadata.generation < current.generation`: return `Err(CoreError::Conflict("cannot sync stale seal metadata generation"))`.
       - If `metadata.generation == current.generation`: return `Ok(SealState::Unsealed)` when `*current == metadata`, else `Err(CoreError::Conflict("seal metadata differs at same generation"))`.
       - If `metadata.generation > current.generation`: verify `Self::verify_canary(root_key, &metadata)?` against the node's **existing live `root_key`** (never replacing `root_key` and failing closed on foreign/corrupt metadata), replace `*current = metadata`, bump `guard.epoch`, and return `Ok(SealState::Unsealed)`.
   - Keep `reload_metadata` intact for `auto_unseal()`'s sealed-only reload path.
   - Note on `rekey_update` / `migrate_seal` after a peer updates metadata: peer replicas stay synchronized via `SealMetadataChanged` (updating `seal_status().generation` and `seal_type` live). If a concurrent `rekey` or `migrate` loses the DB CAS race, it already fails cleanly with `CoreError::Conflict` without mutating in-memory state.
5. **`crates/vault-service/src/service.rs`:**
   - **Engineering Call (builder check #3):** Add `auto_unseal_startup_retries: u32` (default `3`), `auto_unseal_retry_delay_secs: u64` (default `2`) to `ServiceConfig` (wired from `SealConfig` in `vault-server/src/config.rs`), and a monotonic `manual_seal_count: AtomicU64` bumped on `perform_fail_safe_seal()` (emergency `POST /v1/sys/seal`).
   - Add `pub async fn sync_seal_metadata_from_storage(&self) -> Result<(), CoreError>`:
     - Fetch `let Some(meta) = self.storage.get_seal_metadata().await? else { return Ok(()); };`.
     - Call `let previous = self.seal.sync_metadata(meta).await?;`.
     - Only when `previous == SealState::Uninitialized && self.seal.auto_unseal_enabled()`: spawn a bounded, shutdown-cancellable auto-join task (never blocking the `LISTEN/NOTIFY` loop!) that captures `manual_seal_count` and attempts `self.auto_unseal().await` up to `1 + auto_unseal_startup_retries` times with `auto_unseal_retry_delay_secs` delay — stopping immediately if `manual_seal_count` changes, `shutdown_rx` fires, or `seal.state() != SealState::Sealed`. On exhaustion or non-retryable mismatch (e.g., `config = shamir` with persisted `seal_type = http_kms`), log a warning and stay `Sealed`.
     - Deduplicate in-flight auto-join tasks via an `AtomicBool` flag so duplicate `SealMetadataChanged` / `FullFlush` events during retry cannot pile up concurrent loops.
   - Call `sync_seal_metadata_from_storage().await` inside `start_background_tasks()` (`:832`) on:
     - Initial listener startup right after `subscribe_invalidations()` succeeds (closing the boot race where `node-0` finishes `init` between `node-1`'s boot-time `get_seal_metadata()` and `LISTEN` registration)
     - `InvalidationEvent::SealMetadataChanged`
     - `InvalidationEvent::FullFlush` (covers listener reconnect after network partition!)
   - Guard against `seal_status()` returning stale `Uninitialized` if `sync_seal_metadata_from_storage` runs concurrently with a local `init()` — `sync_metadata` takes `ShamirSeal`'s write lock, so whichever wins first transitions `Uninitialized → Sealed` (or `init` persists + transitions), and the loser sees `Sealed`/`Unsealed` safely.

### Component 2: Multi-Replica HA Helm Chart (`deploy/helm/tirocrypt/`)

1. **Defaults remain single-node SQLite** (`replicas: 1`, `storage.backend: "sqlite"`) so existing installs and `scripts/check-minikube.py` keep working with zero changes.
2. **Chart validation guards (`fail` in templates):**
   - Fail if `replicas > 1` and `storage.backend != "postgres"`.
   - Fail if `storage.backend == "postgres"` and `storage.postgres.databaseUrlSecret.name` / `.key` is missing.
   - Fail if `seal.type == "http_kms"` and `seal.httpKms.endpoint` or `keyId` is missing.
   - Fail if `seal.type == "pkcs11_uds"` and `seal.pkcs11.image` (tag/digest), `libraryPath`, `keyLabel`, or `pinSecret` is missing (or both/neither of `slotId` / `tokenLabel` are set).
3. **StatefulSet (used for both SQLite & Postgres HA):**
   - Stable pod identities `<release>-vault-0`, `<release>-vault-1`, ... preserve per-node Ed25519 `node_id` audit chains across pod restarts.
   - Inject `TIROCRYPT_NODE_ID` from `fieldRef: metadata.name` (`env`).
   - Postgres mode:
     - Inject `TIROCRYPT_STORAGE_DATABASE_URL` from `secretKeyRef` (`storage.postgres.databaseUrlSecret`).
     - Set `audit.postgres.enabled` (defaults to `true` when `postgres`, `false` when `sqlite`; shares `storage.database_url`).
     - Set `audit.jsonFile.enabled` (defaults to `true` when `sqlite`, `false` when `postgres`).
     - Omit `volumeClaimTemplates` when neither `sqlite` nor `audit.jsonFile.enabled` is active (stateless Postgres HA pods!).
   - Seal wiring (`[seal]` section in `vault.toml` ConfigMap — **no secrets in ConfigMap**):
     - `shamir`: default manual unseal.
     - `http_kms`: renders `[seal.http_kms]` (`profile`, `endpoint`, `key_id`, `previous_key_ids`, `mount`, `vault_namespace`, `timeout_secs`, `token_file`, optional `ca_cert_path`, `client_cert_path`, `client_key_path`); mounts Secret volumes read-only at `0440`.
     - `pkcs11_uds`: **Engineering Call (builder check #1):** Run `tirocrypt-pkcs11` as a **Kubernetes native sidecar** (`initContainers` with `restartPolicy: Always`, K8s ≥ 1.29, documented in `README.md` without restricting `Chart.yaml` `kubeVersion` for default SQLite users) with a `startupProbe` checking socket readiness (`test -S /run/tirocrypt-pkcs11/sock/pkcs11.sock`), eliminating the pod-restart race against `tirocryptd`'s ~6s default startup auto-unseal window. Render `[seal.pkcs11_uds]` pointing at `/run/tirocrypt-pkcs11/sock/pkcs11.sock`, mount shared `emptyDir` at `/run/tirocrypt-pkcs11` (`fsGroup: 10001`), and expose:
       - `seal.pkcs11.mechanism` (`aes-gcm` | `aes-key-wrap-pad`, default `aes-gcm`)
       - `seal.pkcs11.previousKeyIds` (passed to both `vault.toml` `previous_key_ids` and helper repeatable `--previous-key-label` flags for wrap-key rotation)
       - Secret-backed PIN file (`--pin-file`), vendor `.so` volume mount, and optional `extraEnv` / `extraVolumeMounts` / `extraVolumes` (plus optional writable `/tmp` `emptyDir`) under `readOnlyRootFilesystem: true`, `runAsUser: 10001`, `drop: ["ALL"]`.
   - **HA Resilience:**
     - `PodDisruptionBudget` (`templates/pdb.yaml`): opt-in / enabled automatically when `replicas > 1` (default `minAvailable: 1` or configurable `pdb.minAvailable` / `pdb.maxUnavailable`).
     - `podAntiAffinity`: configurable `"soft"` (default when `replicas > 1`), `"hard"`, or `"none"` via `kubernetes.io/hostname`.
     - `checksum/config` annotation keeps rolling restarts deterministic when ConfigMap changes.
   - Update `deploy/helm/tirocrypt/README.md` with HA Postgres + Auto-Unseal examples, rolling upgrade instructions, and DR notes.

### Component 3: Encrypted Backup/Restore Runbook & Verification Harnesses

1. **Runbook (`docs/guide.md` — new `Backup, Restore & High Availability` section):**
   - **What is in the DB vs. outside it:** Wrapped DEKs, `NS_KEK` derivation inputs, `seal_metadata` (wrapped `RK` + canary + auto-seal blob), namespaces, policies, tokens (hashed), and Postgres audit rows live in the DB; **plaintext `RK`, Shamir recovery shares, KMS tokens, and HSM PINs never live in the DB**.
   - **PostgreSQL backup:** Logical (`pg_dump -Fc`) and physical/PITR (`pg_basebackup` / CloudNativePG / RDS automated snapshots) commands.
   - **SQLite backup:** Online consistent snapshot (`VACUUM INTO '/path/backup.db'` or `sqlite3 vault.db ".backup '/path/backup.db'"`) — never raw `cp` of a live WAL-mode database without stopping writes! Plus copying `audit.jsonl` atomically (or draining via `SIGHUP`).
   - **Authenticated encryption wrapper:** Example `openssl` / KMS envelope encryption (or `age` / encrypted object storage). **Strict separation rule:** never store Shamir recovery shares alongside backup archives or backup decryption keys.
   - **Wrap-key retention rule:** Keep retired KMS/HSM wrapping key IDs in `previous_key_ids` until all retained backups whose `seal_metadata` references those key IDs have aged out.
   - **Post-restore verification checklist:** Restore to isolated DB → start node (with `TIROCRYPT_NODE_ID` matching or fresh node) → auto-unseal (or Shamir recovery if KMS/HSM unreachable) → verify canary/test decrypt → run `tirocrypt-cli audit verify` for every `node_id` chain → verify `seal_status` generation & `rekey` state.

2. **Automated 3-Node Postgres HA + Node-Loss + Encrypted Backup/Restore Suite (`scripts/check-ha-backup.py`):**
   - Runs against a disposable PostgreSQL 16 instance (in CI `ha-backup-dr` job via `services: postgres:16`, or locally via Docker Postgres 16) plus a loopback mock `http_kms` (`generic` profile) server in pure Python stdlib (zero new dependencies).
   - Launches 3 `tirocryptd` nodes (`node-0`, `node-1`, `node-2`) with `storage.backend = "postgres"`, `audit.postgres.enabled = true`, `enable_scheduler = true`, `seal.type = "http_kms"`.
   - Verifies end-to-end:
     1. **Auto-join after `init`:** Boot all 3 nodes `Uninitialized`; `init` on `node-0` → assert `node-1` and `node-2` receive `SealMetadataChanged`, transition `Uninitialized → Sealed`, and automatically reach `Unsealed` without restart.
     2. **Active-active cross-node `LISTEN/NOTIFY`:** Create namespace/key/policy/token + encrypt AEAD & FF1 on `node-0`; decrypt on `node-1` & `node-2`; rotate key on `node-1` → `node-2` encrypts at v2 immediately; update policy / disable key / revoke token on `node-0` → `node-1` & `node-2` reject immediately.
     3. **Multi-node scheduler contention:** Create an auto-rotating key with short interval; wait for all 3 nodes' schedulers to sweep → verify `current_version == 2` (exactly one rotation, no duplicates, valid audit event).
     4. **Cross-node `rekey` & `migrate_seal`:** Run quorum `rekey` on `node-0` and `migrate` (`auto -> shamir -> auto`) on `node-1`; assert `node-2`'s `GET /v1/sys/seal-status` updates generation & `seal_type` live without restart; assert emergency `POST /v1/sys/seal` on `node-2` stays `Sealed` (is NOT auto-unsealed by `SealMetadataChanged`!).
     5. **Live node loss & replacement:** `SIGKILL` `node-1` while continuing encrypt/decrypt traffic on `node-0` and `node-2`; start replacement `node-3` → auto-unseals automatically and decrypts pre-kill AEAD + FF1 ciphertexts.
     6. **Encrypted Postgres backup & full disaster recovery:** Take `pg_dump -Fc`, encrypt with OpenSSL (AES-256-GCM or authenticated PBKDF2/key via Python stdlib/openssl CLI — note: OpenSSL CLI `enc` is unauthenticated unless wrapped with HMAC or AEAD, so use OpenSSL `cms`/Python HMAC-SHA256 encrypt-then-MAC over the archive so the script demonstrates genuine authenticated encryption without unapproved deps!), assert archive contains no plaintext markers, **stop all nodes and drop/create a fresh database**, verify MAC + decrypt + `pg_restore`, boot fresh `node-dr`, verify **both** auto-unseal and offline Shamir recovery unseal, decrypt pre-disaster AEAD + FF1 ciphertexts, and verify multi-node Ed25519 audit chains across `node-0`, `node-1`, `node-2`, `node-3` (via Postgres audit query / `tirocrypt-cli audit verify`).
     7. **Encrypted SQLite online backup & restore:** Quick disposable SQLite instance: create AEAD + FF1 ciphertexts, take online `VACUUM INTO` snapshot (using Python stdlib `sqlite3`) + `audit.jsonl`, encrypt + MAC, delete originals, verify MAC + decrypt + restore, restart `tirocryptd`, Shamir unseal, verify decrypt continuity and `tirocrypt-cli audit verify`.
   - Wire into `.github/workflows/ci.yml` as job `ha-backup-dr` (builds `tirocryptd` & `tirocrypt-cli`, starts `postgres:16` service, runs `python3 scripts/check-ha-backup.py`).

3. **Minikube Kubernetes KMS v2 Vault-Loss & Encrypted Restore (`scripts/check-kms-etcd.py --vault-loss`):**
   - Preserve default `python3 scripts/check-kms-etcd.py` behavior unchanged.
   - Add `--vault-loss` mode:
     - Runs backing vault on SQLite (Shamir 2-of-3) + `audit.jsonl` inside the disposable node.
     - Creates a synthetic Kubernetes Secret and verifies `k8s:enc:kms:v2:tirocrypt:` prefix in etcd.
     - Takes an online SQLite backup (`VACUUM INTO`) + `audit.jsonl` snapshot and encrypts with authenticated Encrypt-then-MAC to an out-of-band backup path.
     - **Destroys** the vault process, its SQLite DB, and its audit file (plus replaces `kube-apiserver` to drop the seed cache) → confirms cold Secret read fails while the vault is lost!
     - Decrypts & restores the DB + `audit.jsonl` from the encrypted backup, restarts `tirocryptd`, unseals with 2-of-3 Shamir shares, verifies `kube-apiserver` recovers the exact Secret bytes and records a fresh `decrypt` audit event, and verifies the restored audit chain via `tirocrypt-cli audit verify`.

## 6. Open Engineering Choices Left to the Builder
- Exact Helm template file layout (`templates/vault.yaml`, `templates/pdb.yaml`, optional `templates/_helpers.tpl`) and `helm lint` / `helm template` checks.
- Exact authenticated-encryption helper inside `scripts/check-ha-backup.py` and `scripts/check-kms-etcd.py` (standard `openssl` + HMAC-SHA256 Encrypt-then-MAC in Python stdlib — zero extra pip/system dependencies).
- Whether to share a tiny helper for `tirocrypt-cli audit verify` invocation against Postgres-exported JSONL vs. checking signatures directly in `check-ha-backup.py`.

## 7. Verification Plan
- Unit & integration tests in `vault-core`, `vault-crypto` (`sync_metadata` across all 3 phases + canary mismatch + generation regression + idempotency), `vault-storage` (`PostgresStorage` emits `SealMetadataChanged`), and `vault-service` (`sync_seal_metadata_from_storage` auto-join on `Uninitialized → Sealed`, never unsealing manually `Sealed` node, `FullFlush` reconnect refresh).
- `helm lint` + `helm template` matrix tests (default SQLite, invalid `replicas: 2` + SQLite rejected, Postgres HA `replicas: 3`, Postgres HA + `http_kms`, Postgres HA + `pkcs11_uds` sidecar).
- Local Docker run of `scripts/check-ha-backup.py` against real `postgres:16` + `tirocryptd` + `tirocrypt-cli` (and verify CI `ha-backup-dr` syntax).
- Local Minikube run of `python3 scripts/check-kms-etcd.py --vault-loss` (verifying full vault loss + encrypted backup restore + Secret recovery).
- Existing checks remain green: `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, hardened CI dependency guard, `scripts/check-openapi.py`.
