# Strongbox Pre-Pilot Enterprise Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden Strongbox Core for enterprise pilot adoption under the MIT License with **zero new external Cargo dependencies**, adding cryptographically invalidating Shamir `rekey` (`SK_gen` wrapping `RK`), complete forensic audit logging + `SIGHUP` reopen, pure-Rust Prometheus `/metrics`, TLS cert hot-reload, per-IP/unseal rate limiting, K8s `/live` & `/ready` probes, Day-2 Admin Portal-ready APIs, Docker packaging, and GitHub Actions CI with live PostgreSQL 16.

**Architecture:** Extends the existing 9-crate hexagonal workspace in place without adding any external crates. Operational utilities (`VaultMetrics`, `ReloadableCertResolver`, `RateLimiter`) are implemented in pure Rust on top of existing `std`, `tokio`, `rustls`, `axum`, and `tonic` pillars. Database schema changes are strictly additive via `0002_pre_pilot_hardening.sql`.

**Tech Stack:** Existing workspace crates only (MIT License, `aes-gcm`/`chacha20poly1305` with `features = ["zeroize"]`, SQLite + PostgreSQL `sqlx` migrations, `axum`, `tonic`, `rustls`, Docker, GitHub Actions).

**Spec:** `docs/superpowers/specs/2026-12-20-pre-pilot-hardening-design.md`

## Progress through 2026-12-20

All five original implementation tasks landed on `main`. The latest verified
code revision is `f8e9d8e`. The project became TiroCrypt in `f0046e3`.
The task descriptions retain their Strongbox names. See the
[repository guide](../../../agent.md) for current paths and commands.

| Task | Delivered | Commits |
| --- | --- | --- |
| 1 | MIT licensing, AEAD zeroization, generation-bound Shamir rekey and audit details | `7a01964` |
| 2 | SQLite and PostgreSQL migration 0002, generation checks, policy updates and audit file reopening | `af07533`, `9060307` |
| 3 | Quorum rekey, metrics, administrative operations and batch failure auditing | `4fa9402`, `451bff6`, `dbf9e33` |
| 4 | TLS reload, rate limits, probes, metrics and REST/gRPC parity | `04f9289`, `b14a0d5` |
| 5 | Daemon and CLI changes, Docker packaging and PostgreSQL CI | `12e01d8`, `b14a0d5` |

Checked steps reflect committed work and equivalent workspace checks.
Historical test-first steps remain unchecked where the initial failing
run cannot be verified. The full manual CLI smoke sequence in Task 5
has no recorded result here.

### Subsequent milestones

- [x] Admin Portal with key management, policies, audit verification and optional Playground (`4497dfa`, `b59efbc`, `699d8b0`).
- [x] Trusted proxies, authenticated self lookup, development mode, OpenAPI, Helm and release/security workflows (`b87c991`, `bc05125`, `acf7ff6`).
- [x] Replace chrono with time, preserve historical audit signatures and update toolchain pins (`eb65582`, `d4d1297`).
- [x] Experimental AES-256 FF1 across REST, gRPC, CLI and Portal. Tested NIST examples 7–9 and decimal, PAN, SSN, IBAN and custom formats (`1468439`).
- [x] Local macOS Minikube tests for Helm persistence, quorum unseal and the KMS v2 plugin (`97cc2b2`, `8b39aba`).
- [x] Kubernetes Secret encryption in etcd and recovery after key rotation and API server replacement (`f8e9d8e`).

### Verification and remaining work

Recorded local results include 140 Rust tests with PostgreSQL 16, Clippy
with warnings denied, 77 Portal tests, the Portal build and 46 REST operations
checked against OpenAPI. On Minikube v1.37.0 the raw Secret record had the
TiroCrypt KMS v2 prefix and contained neither plaintext nor its base64 encoding.
A replacement API server recovered the exact value and produced a fresh
vault decrypt audit event. The vault stayed running throughout the test.
See the [reproduction instructions](../../../deploy/helm/tirocrypt/README.md).

- [x] Next milestone — PKCS#11 auto-unseal with SoftHSM, an HTTP/KMS seal wrapper and Shamir recovery (`c9d9403`).
- [ ] Validate encrypted backup restoration, vault/node loss and high availability (`9687ece..3b19a15`: cross-node seal sync, external cloud-managed Postgres HA Helm chart, 3-node Postgres HA/DR and SQLite encrypted backup/restore verified via `scripts/check-ha-backup.py`; live Minikube KMS v2 `--vault-loss` scripted in `scripts/check-kms-etcd.py` and pending local Minikube run; PostgreSQL HA itself is out of scope and handled by cloud-managed PostgreSQL).
  - 2026-12-20 resume: HA suite passes locally with PG16-matched client tools; CI on `583494f` failed in `ha-backup-dr` because the runner's PG17+ `pg_dump` is incompatible with the PG16 service (`transaction_timeout` / archive header). Fixed by pinning `postgresql-client-16` in CI (`1da4a0b`).
  - 2026-12-21 host gate closed: Minikube v1.39.0 installed (brew) and `python3 scripts/check-kms-etcd.py --vault-loss` passed on this host — etcd KMS v2 prefix verified with no plaintext/base64 marker, encrypted backup tamper-rejected, cold Secret read failed during vault+DB loss, and Secret recovery with fresh decrypt audit event + valid audit chain after restore.
- [ ] Obtain independent FF1 review before production use. *(external gate — no code change can close this)*
- [x] Exercise a tagged release end to end and verify signed artifacts, provenance and SBOMs. Confirm repository protections and private vulnerability reporting before public launch.
  - 2026-12-20 resume: local dry-run green (release tarballs for `tirocrypt` + `tirocrypt-pkcs11` built, checksummed, smoke-tested; both Docker images build). GitHub checks: repository is private on a plan without branch protection/rulesets (403) and private vulnerability reporting returns 404 — both need a plan upgrade or public launch decision. Real `v0.1.0` tag pending green CI on the fix commit.
  - 2026-12-21: `v0.1.0` released from `a5bcc35` (tag moved once before publish to fix Syft `dir:` SBOM scan + plan-gated attestations). All release jobs green; assets downloaded and `SHA256SUMS` verified locally (4 tarballs + Helm chart + 4 SPDX files), SPDX 2.3 parsed, Helm chart contents checked. GHCR image jobs (incl. cosign sign) green; direct registry verification is credential-gated here (`read:packages` scope / private packages). GitHub artifact attestations remain unavailable on the current private plan (steps best-effort; cosign + BuildKit provenance ship). Branch protection/rulesets (403) and private vuln reporting (404) still need a plan upgrade or public launch.
- [ ] Build Rust, Go, TypeScript and Python SDKs with local DEK caching and a Vault/OpenBao Transit compatibility layer.
  - 2026-12-20 resume: design approved in `docs/superpowers/specs/2026-12-20-sdk-transit-design.md`; Rust reference SDK (`crates/vault-sdk`) delivered with DEK cache (TTL + bounded eviction, zeroized) and live `--dev` smoke. Go/TypeScript/Python SDKs and the server-side Transit shim remain.
  - 2026-12-21 continuation: Go (`sdks/go`), TypeScript (`sdks/typescript`), and Python (`sdks/python`) SDKs delivered with the same `tcsdk:v1:` envelope (cross-checked Go→Python) and DEK caches; Vault/OpenBao Transit shim delivered (`/v1/transit/*`, `vault:v1:` prefix translation, `[transit_compat]` config, OpenAPI 55 ops, e2e covered).
- [ ] Add S3 WORM and RFC 3161 audit anchoring, Portal evidence bundles, hybrid ML-KEM wrapping and comparative benchmarks. *(not started)*
  - 2026-12-21 continuation: evidence bundles delivered (`tirocrypt-cli audit bundle`, verified JSON bundle with SHA-256 + chain report); local benchmark harness delivered (`scripts/check-benchmarks.py`, ~1.35k encrypt / ~1.89k decrypt ops/sec on dev hardware, 50 iters). S3 WORM, RFC 3161, and hybrid ML-KEM remain gated on external infra/dependency decisions (ML-KEM needs a new crypto crate, which breaks the zero-new-deps budget and needs an explicit exception).
  - 2026-12-21 enterprise slice: RFC 3161 anchoring delivered (`audit timestamp` DER TimeStampReq, OpenSSL-parsed, mock-TSA submit tested; live TSA submission is operator-run) and S3 WORM anchoring delivered (`audit anchor-s3` SigV4 PUT with COMPLIANCE Object Lock, AWS documented-vector unit test + mock-S3 test; live bucket is operator-run). Comparative benchmarks delivered (TiroCrypt ~2.0k/1.9k vs Vault 1.19 Transit ~1.65k/1.77k enc/dec ops/sec, same host, 50 iters, dev modes). Hybrid ML-KEM deferred by decision record `docs/superpowers/specs/2026-12-21-ml-kem-decision.md` (needs dependency exception).

## Global Constraints

- **License:** Apache-2.0 (`LICENSE` file at repo root + `license = "Apache-2.0"` in `Cargo.toml`). Relicensed from MIT on 2026-12-21; historical task text below retains the original MIT wording.
- **ZERO new external Cargo crates:** Do NOT add any new crate to `[workspace.dependencies]` or any crate's `[dependencies]`/`[dev-dependencies]`/`[build-dependencies]`. Only enable `features = ["zeroize"]` on existing `aes-gcm = "0.10"` and `chacha20poly1305 = "0.10"` in root `Cargo.toml`.
- **`#![forbid(unsafe_code)]`** stays enforced across every crate in the workspace.
- **Strict crate boundaries:** `strongbox-core` has zero crypto/DB/HTTP/gRPC deps; `strongbox-crypto` has zero async runtime/DB/network deps; `strongbox-service` has zero `sqlx`/`axum`/`tonic` deps.
- **Backward compatibility:** Additive SQL migration `0002_pre_pilot_hardening.sql` (SQLite + Postgres); `SealMetadata` supports legacy `wrapped_rk = None` rows; `CanonicalAuditEvent` omits `details` when `None` (`#[serde(skip_serializing_if = "Option::is_none")]`) so v0.1 JSONL audit logs still verify identically.
- **Secret hygiene:** Never log or emit plaintext, ciphertext, raw AAD, keys, shares, `wrapped_rk`, `canary_ciphertext`, or raw tokens in `AuditEvent.details`, Prometheus labels, error responses, or logs.

## Review Focus

1. Old Shamir shares MUST cryptographically fail to unseal after `rekey` (even if replayed with the new `SealMetadata`), while `T'` new shares unseal cleanly and decrypt pre-rekey ciphertexts (pinned in Task 1 & Task 3).
2. Legacy v0.1 `SealMetadata` (`wrapped_rk: None`) and v0.1 JSONL `AuditEvent`s (without `details` field) MUST still unseal and verify cleanly (pinned in Task 1 & Task 2).
3. Failed `rekey` persistence (stale generation CAS returning `CoreError::Conflict`) MUST NOT mutate `ShamirSeal`'s in-memory metadata or invalidate existing shares (pinned in Task 1, Task 2, & Task 3).
4. Corrupt or partially written TLS cert/key files during hot-reload MUST keep serving the last known-good `CertifiedKey` and increment `strongbox_tls_reloads_total{outcome="error"}` (pinned in Task 4).
5. `git diff main -- Cargo.toml` MUST show **zero new external crates** (only `license = "MIT"` and `features = ["zeroize"]` on `aes-gcm` & `chacha20poly1305`) (pinned in Task 1 & Task 5).

---

### Task 1: MIT License, `zeroize` Features, `strongbox-core` & `strongbox-crypto` (`SK_gen` `rekey`, `AuditEvent.details`)

**Files:**
- Modify: `Cargo.toml` (`license = "MIT"`, `aes-gcm` + `chacha20poly1305` `features = ["zeroize"]` ONLY)
- Create: `LICENSE` (MIT text, 2026 Strongbox Contributors)
- Create: `SECURITY.md`
- Modify: `crates/strongbox-core/src/error.rs` (add `CoreError::RateLimited { retry_after_secs: u64 }`)
- Modify: `crates/strongbox-core/src/types.rs` (`SealMetadata`: `generation`, `wrapped_rk`, `wrapped_rk_nonce`; `AuditEvent`: `details`; `KeyVersionMetadata`, `Pagination`, `Page<T>`, `RekeyStatus`)
- Modify: `crates/strongbox-core/src/ports.rs` (`Seal`: `progress`, `metadata`, `prepare_rekey`, `commit_rekey_metadata`; `AuditSink`: `reopen`)
- Modify: `crates/strongbox-crypto/src/wrap.rs` (`wrap_root_key`, `unwrap_root_key` with AAD `"strongbox:v1:wrap-rk" || generation_be`)
- Modify: `crates/strongbox-crypto/src/seal.rs` (two-layer `SK_gen` init/unseal, legacy `wrapped_rk: None` fallback, `progress`, `metadata`, `prepare_rekey`, `commit_rekey_metadata`)
- Modify: `crates/strongbox-crypto/src/audit_signer.rs` (optional `details` with `skip_serializing_if = "Option::is_none"`)
- Modify: `crates/strongbox-crypto/tests/crypto_integration.rs` (and any exhaustive struct literals in downstream crates so `cargo test --workspace` stays green!)

**Interfaces:**
- Produces:
  - `CoreError::RateLimited { retry_after_secs: u64 }`
  - `SealMetadata` fields: `generation: u32` (`#[serde(default = "default_generation")]` returning `1`), `wrapped_rk: Option<Vec<u8>>` (`#[serde(default)]`), `wrapped_rk_nonce: Option<Vec<u8>>` (`#[serde(default)]`)
  - `AuditEvent.details: Option<serde_json::Value>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`)
  - `KeyVersionMetadata { version: u32, state: VersionState, created_at: DateTime<Utc> }`
  - `Pagination { offset: u64, limit: u64 }` (`DEFAULT_PAGE_LIMIT = 100`, `MAX_PAGE_LIMIT = 500`, `Pagination::normalized(&self)`)
  - `Page<T> { items: Vec<T>, total: u64, next_offset: Option<u64> }`
  - `RekeyStatus { active: bool, progress: u8, required_threshold: u8, new_shares: u8, new_threshold: u8, generation: u32 }`
  - `Seal` trait default methods: `fn progress(&self) -> u8 { 0 }`, `fn metadata(&self) -> Option<SealMetadata> { None }`, `async fn prepare_rekey(&self, _current_shares: &[SecretBytes], _new_config: SealInitConfig) -> Result<SealInitOutput, CoreError>`, `async fn commit_rekey_metadata(&self, _metadata: SealMetadata) -> Result<(), CoreError>`
  - `AuditSink` default method: `async fn reopen(&self) -> Result<(), CoreError> { Ok(()) }`
  - `wrap::wrap_root_key(seal_key: &SecretBytes, generation: u32, root_key: &SecretBytes) -> Result<(Vec<u8>, Vec<u8>), CoreError>`
  - `wrap::unwrap_root_key(seal_key: &SecretBytes, generation: u32, wrapped_rk: &[u8], nonce: &[u8]) -> Result<SecretBytes, CoreError>`

- [x] **Step 1:** Update `Cargo.toml` (`license = "MIT"`, add `features = ["zeroize"]` to `aes-gcm` & `chacha20poly1305` — verify `aes-gcm` 0.10 & `chacha20poly1305` 0.10 support `zeroize` feature!), create `LICENSE` and `SECURITY.md`.
- [ ] **Step 2:** Write failing tests covering: `wrap_root_key` round-trip & generation AAD transplant failure; `ShamirSeal` two-layer `SK_gen` init/unseal, legacy `wrapped_rk: None` fallback, `rekey` proving **old shares fail** and **new shares unseal** *(Review Focus #1 & #2)*, and `prepare_rekey` NOT mutating in-memory metadata until `commit_rekey_metadata` *(Review Focus #3)*; `CanonicalAuditEvent` verifying legacy v0.1 JSON without `details` *(Review Focus #2)* and failing on tampered `details`.
- [ ] **Step 3:** Run `cargo test -p strongbox-crypto` to verify RED.
- [x] **Step 4:** Implement changes in `strongbox-core`, `strongbox-crypto`, and update any struct literals in downstream crates (`strongbox-storage`, `strongbox-audit`, `strongbox-service`, `strongbox-api`, `strongbox-cli`) to compile cleanly with new fields (`generation: 1`, `wrapped_rk: None`, `wrapped_rk_nonce: None`, `details: None`, `CoreError::RateLimited` match arm).
- [x] **Step 5:** Run `cargo test --workspace --exclude strongbox-api && cargo test -p strongbox-api --lib && cargo clippy --workspace --all-targets -- -D warnings`.
- [x] **Step 6:** Commit (`feat(crypto,core): MIT license, AEAD zeroize, SK_gen rekey, and AuditEvent.details`).

---

### Task 2: Storage Migration `0002_pre_pilot_hardening.sql` & `strongbox-audit` (`details_json` + `reopen`)

**Files:**
- Modify: `crates/strongbox-core/src/ports.rs` (add `StorageBackend::update_seal_metadata` & `StorageBackend::update_policy`)
- Create: `crates/strongbox-storage/migrations/sqlite/0002_pre_pilot_hardening.sql`
- Create: `crates/strongbox-storage/migrations/postgres/0002_pre_pilot_hardening.sql`
- Modify: `crates/strongbox-storage/src/{memory,sqlite,postgres}.rs`
- Modify: `crates/strongbox-storage/tests/contract.rs`
- Modify: `crates/strongbox-audit/src/{json_file,postgres,composite}.rs`
- Modify: `crates/strongbox-audit/tests/audit_tests.rs`

**Interfaces:**
- Consumes: Task 1 types (`SealMetadata`, `AuditEvent.details`, `Policy`).
- Produces:
  - `StorageBackend::update_seal_metadata(&self, expected_generation: u32, metadata: &SealMetadata) -> Result<(), CoreError>` (optimistic CAS returning `CoreError::Conflict` on stale generation, `CoreError::Uninitialized` if no row).
  - `StorageBackend::update_policy(&self, policy: &Policy) -> Result<(), CoreError>` (in-place update of `rules` and `updated_at`; Postgres emits `NOTIFY strongbox_invalidation` `PolicyChanged`).
  - `JsonFileAuditSink::reopen(&self)` & `CompositeAuditSink::reopen(&self)`.

- [ ] **Step 1:** Write failing contract tests in `contract.rs` (`update_seal_metadata` CAS success/stale-conflict + `wrapped_rk` round-trip, `update_policy` in-place update preserving bindings) and `audit_tests.rs` (`json_file_sink_reopen_across_rename` simulating `logrotate` + verifying signed chain continues seamlessly with `details` round-trip).
- [ ] **Step 2:** Run `cargo test -p strongbox-storage -p strongbox-audit` to verify RED.
- [x] **Step 3:** Add `0002_pre_pilot_hardening.sql` (SQLite + Postgres) adding `generation` (INTEGER/BIGINT NOT NULL DEFAULT 1), `wrapped_rk` (BLOB/BYTEA NULL), `wrapped_rk_nonce` (BLOB/BYTEA NULL) to `seal_metadata`, and `details_json` (TEXT/JSONB NULL) to `audit_events`. Implement `StorageBackend` updates (also updating `save_seal_metadata` & `get_seal_metadata` to persist/read new columns!) and `strongbox-audit` updates.
- [x] **Step 4:** Run `cargo test -p strongbox-storage -p strongbox-audit && cargo clippy -p strongbox-storage -p strongbox-audit --all-targets -- -D warnings`.
- [x] **Step 5:** Commit (`feat(storage,audit): add 0002 migration, rekey CAS, update_policy, details_json, and SIGHUP reopen`).

---

### Task 3: `strongbox-service` — `VaultMetrics`, Quorum `rekey`, Forensic Audit & Day-2 APIs

**Files:**
- Create: `crates/strongbox-service/src/metrics.rs` (pure-Rust `VaultMetrics`, Prometheus text `0.0.4`, fixed histogram buckets, zero secret/high-cardinality labels)
- Modify: `crates/strongbox-service/src/lib.rs`
- Modify: `crates/strongbox-service/src/audit_chain.rs` (`record_with_details`, `reopen_sinks`)
- Modify: `crates/strongbox-service/src/cache.rs` (cache hit/miss counter hooks via `Arc<VaultMetrics>`)
- Modify: `crates/strongbox-service/src/scheduler.rs` (rotation counter hooks via `Arc<VaultMetrics>`)
- Modify: `crates/strongbox-service/src/service.rs`
- Modify: `crates/strongbox-service/tests/service_tests.rs`

**Interfaces:**
- Consumes: Task 1 & Task 2 ports/types.
- Produces:
  - `VaultMetrics`: `new() -> Self`, `record_request(op, outcome, duration_secs)`, `record_auth_failure(method)`, `record_cache_hit()`, `record_cache_miss()`, `record_rotation(ok)`, `record_rate_limited(tier)`, `record_tls_reload(ok)`, `render_prometheus(&self, seal_state: SealState) -> String`.
  - `VaultService`: `metrics(&self) -> Arc<VaultMetrics>`, `reopen_audit_sinks(&self) -> Result<(), CoreError>`, `record_auth_failure(&self, method_hint: Option<AuthMethod>, request_id: String, client_addr: Option<String>, error_code: &str) -> Result<(), CoreError>`.
  - `RekeyInitRequest { new_shares: u8, new_threshold: u8 }`, `RekeyInitResponse { nonce: String, status: RekeyStatus }`, `RekeyUpdateRequest { nonce: String, share: SecretBytes }`, `RekeyUpdateResponse { complete: bool, status: RekeyStatus, shares: Option<Vec<SecretBytes>> }`.
  - `VaultService::rekey_init`, `rekey_status`, `rekey_cancel`, `rekey_update` (clears session on `seal()`, zeroizes shares on complete/cancel/mismatch, only commits `seal.commit_rekey_metadata` AFTER `storage.update_seal_metadata` succeeds!).
  - `SealStatusResponse` adds `progress: u8` and `generation: u32`.
  - `VaultService::update_policy(ctx, namespace, name, rules) -> Result<Policy, CoreError>` (enforces `PolicyAdmin` + `SystemAdmin` escalation guard, invalidates cache, emits `policy.update` audit event).
  - `VaultService::list_policy_bindings(ctx, namespace, name) -> Result<Vec<PolicyBinding>, CoreError>` (`PolicyAdmin`).
  - `VaultService::list_key_versions(ctx, namespace, name) -> Result<Vec<KeyVersionMetadata>, CoreError>` (`KeyRead`, never wrapped key bytes).
  - `VaultService::list_namespaces_paged`, `list_key_specs_paged`, `list_policies_paged`, `list_tokens_paged` (taking `Pagination` -> `Page<T>`, while keeping unpaged helpers if cleaner or updating callers cleanly in Task 4).
  - Forensic audit: failed crypto ops (`encrypt`/`decrypt`/`rewrap`/`batch_*`/`generate_data_key`/`decrypt_data_key`) emit `AuditEvent` with `outcome = Error/Denied`, `error_code`, `namespace_id`, `resource_key_spec`, `resource_key_version`, `aad_sha256` (still fail-closed on sink failure!); safe `details` on `token.create` (`target_token_id`, `policy_ids`, `ttl_secs`) and `sys.rekey_complete` (`generation`, `shares`, `threshold`).

- [ ] **Step 1:** Write failing tests in `service_tests.rs` for: full `rekey` lifecycle (init -> partial -> duplicate -> wrong nonce -> cancel -> complete -> **old shares rejected after seal, new shares unseal** *(Review Focus #1)*), stale generation CAS leaving `ShamirSeal` metadata unchanged *(Review Focus #3)*, failed-crypto audit emission, `token.create` safe `details` (no raw token), `update_policy` escalation guard, `list_policy_bindings`, `list_key_versions` (no wrapped DEK), pagination boundaries, and `VaultMetrics::render_prometheus`.
- [ ] **Step 2:** Run `cargo test -p strongbox-service` to verify RED.
- [x] **Step 3:** Implement `metrics.rs` and update `audit_chain.rs`, `cache.rs`, `scheduler.rs`, `service.rs`, `lib.rs`.
- [x] **Step 4:** Run `cargo test -p strongbox-service && cargo clippy -p strongbox-service --all-targets -- -D warnings`.
- [x] **Step 5:** Commit (`feat(service): add VaultMetrics, quorum Shamir rekey, forensic audit, and Day-2 APIs`).

---

### Task 4: `strongbox-api` — Pure-Rust TLS Hot-Reload, Rate Limiter, K8s Health, `/metrics`, Structured Extractors & Dual REST/gRPC Parity

**Files:**
- Create: `crates/strongbox-api/src/rate_limit.rs` (pure-Rust bounded per-IP token bucket, general + strict unseal/rekey/init tier, oldest-entry eviction cap)
- Modify: `crates/strongbox-api/src/lib.rs`
- Modify: `crates/strongbox-api/src/error.rs` (`CoreError::RateLimited` -> HTTP `429` + `Retry-After` / gRPC `RESOURCE_EXHAUSTED`)
- Modify: `crates/strongbox-api/src/tls.rs` (`ReloadableCertResolver`, `build_reloadable_server_config`)
- Modify: `crates/strongbox-api/src/rest.rs` (`ApiJson<T>`, `ApiPath<T>`, `/v1/sys/health/live`, `/v1/sys/health/ready`, `/metrics`, `/v1/sys/rekey/{init,update,status}`, `DELETE /v1/sys/rekey`, `PUT .../policies/{name}`, `GET .../policies/{name}/bindings`, `GET .../keys/{key}/versions`, `?offset=&limit=` on `list_*`, `record_auth_failure`, rate limiter, `SealMetadataBody` adding `generation`, `SealStatusBody` adding `progress`/`generation`)
- Modify: `proto/strongbox/v1/strongbox.proto` & `crates/strongbox-api/src/grpc.rs` (matching RPCs, pagination, `progress`/`generation`, `record_auth_failure`, rate limiting)
- Modify: `crates/strongbox-api/tests/e2e.rs`

**Interfaces:**
- Consumes: Task 3 `VaultService` + `VaultMetrics`.
- Produces:
  - `RateLimitConfig { enabled: bool, requests_per_sec: u32, burst: u32, unseal_requests_per_sec: u32, unseal_burst: u32, max_tracked_ips: usize }`, `RateTier` (`General`, `Unseal`), `RateLimiter::new(cfg) -> Self`, `check(&self, ip: IpAddr, tier: RateTier) -> Result<(), u64>`.
  - `ReloadableCertResolver::load(cert_path, key_path, metrics: Option<Arc<VaultMetrics>>) -> Result<Self, CoreError>`, `reload(&self) -> Result<bool, CoreError>` (checks error rollback: keeps previous valid `CertifiedKey` on error and increments `strongbox_tls_reloads_total{outcome="error"}`!).
  - `build_reloadable_server_config(cfg: &TlsConfig, resolver: Arc<ReloadableCertResolver>) -> Result<rustls::ServerConfig, CoreError>`.
  - `RestConfig` gains `metrics_enabled: bool` and `rate_limit: RateLimitConfig`.

- [ ] **Step 1:** Write failing unit tests in `rate_limit.rs` (burst exhaustion, refill, strict unseal tier, bounded eviction) and `tls.rs` (corrupt reload preserves previous valid cert *(Review Focus #4)* — generate minimal valid DER/PEM or test reload error path directly without adding `rcgen`!), plus expanded E2E tests in `tests/e2e.rs` (`/health/live` vs `/ready`, `/metrics`, full `rekey` over REST & gRPC, `update_policy`, `list_policy_bindings`, `list_key_versions`, pagination, malformed JSON returning structured `ErrorEnvelope`, failed auth emitting `auth.failed` audit event, rate limit `429` + `Retry-After`).
- [ ] **Step 2:** Run `cargo test -p strongbox-api --lib` to verify RED.
- [x] **Step 3:** Implement `rate_limit.rs`, update `tls.rs`, `error.rs`, `rest.rs`, `proto/strongbox/v1/strongbox.proto`, `grpc.rs`, `lib.rs`.
- [x] **Step 4:** Run `cargo test -p strongbox-api --lib && cargo clippy -p strongbox-api --all-targets -- -D warnings` (sandboxed) and `cargo test -p strongbox-api --test e2e` (outside sandbox for loopback TCP).
- [x] **Step 5:** Commit (`feat(api): add TLS hot-reload, rate limiter, K8s probes, /metrics, rekey, and Day-2 REST/gRPC APIs`).

---

### Task 5: `strongboxd`, `strongbox-cli`, `Dockerfile`, `docker-compose.yml`, & GitHub Actions CI

**Files:**
- Modify: `crates/strongboxd/src/{config,server}.rs`
- Modify: `crates/strongbox-cli/src/commands.rs`
- Modify: `config/strongbox.example.toml`
- Modify: `README.md`
- Create: `Dockerfile` (multi-stage non-root `strongbox` uid `10001` + `HEALTHCHECK` against `/v1/sys/health/live`)
- Create: `docker-compose.yml` (`strongboxd` + `postgres:16-alpine` with healthcheck)
- Create: `.github/workflows/ci.yml` (`clippy`, `cargo test --workspace` with **live Postgres 16** service container, `docker build`, zero-new-deps check)

**Interfaces:**
- Consumes: Task 4 `ReloadableCertResolver`, `RateLimitConfig`, `RestConfig`, `VaultService::reopen_audit_sinks`.
- Produces:
  - `strongboxd`: `[rate_limit]`, `[server] metrics_enabled` (and optional `metrics_listen_addr`), `[tls] reload_interval_secs` (default `60`, `0` disables polling); `#[cfg(unix)] SIGHUP` handler reloading TLS cert resolver AND calling `service.reopen_audit_sinks()`.
  - `strongbox-cli`: case-insensitive `parse_action` (`encrypt`, `Encrypt`, `generate-data-key`, `generate_data_key`, `GenerateDataKey`); `rekey {init, update, cancel, status}`; `policy update`; `policy bindings`; `key versions`; `--offset`/`--limit` on `ns list`, `key list`, `policy list`, `token list`.

- [ ] **Step 1:** Write failing unit tests for new `strongboxd` config defaults/validation and `strongbox-cli` case-insensitive `parse_action`.
- [ ] **Step 2:** Run `cargo test -p strongboxd -p strongbox-cli` to verify RED.
- [x] **Step 3:** Implement `strongboxd`, `strongbox-cli`, `config/strongbox.example.toml`, `README.md`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`.
- [ ] **Step 4:** Verify:
  - `git diff main -- Cargo.toml` *(Review Focus #5: confirm zero new external crates!)*
  - `cargo test --workspace --exclude strongbox-api && cargo test -p strongbox-api --lib && cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p strongbox-api --test e2e` (outside sandbox for loopback TCP)
  - Live `strongboxd` ↔ `strongbox-cli` smoke test (including `/health/live`, `/health/ready`, `/metrics`, `rekey`, `seal`, **old share rejected**, **new share unseals**, `policy update`, `key versions`, and offline `audit verify`).
- [x] **Step 5:** Commit (`feat(ops): add SIGHUP reload, CLI Day-2 commands, Dockerfile, docker-compose, and CI`).
