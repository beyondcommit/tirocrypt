# Strongbox Core — Pre-Pilot Enterprise Hardening Design Specification

**Date:** 2026-12-20
**Status:** Ready for Approval
**License:** MIT
**Dependency Rule:** Zero new external Cargo dependencies in the core vault engine

---

## 1. Intent & Dependency Principle

Following our end-user enterprise review of Strongbox Core v0.1 (`main` @ `a402fe0`), this pass closes the Day-2 operational, compliance, packaging, and Admin-Portal prerequisite gaps before positioning Strongbox Core as pilot-ready v1.0.

**Core supply-chain rule (explicitly requested by user):** Minimize external dependencies in the vault engine. Reuse existing vetted crates (`axum`, `tonic`, `rustls`, `sqlx`, `tokio`, `aes-gcm`, `chacha20poly1305`, `ed25519-dalek`, `hkdf`, `hmac`, `sha2`, `subtle`, `zeroize`) and implement small operational utilities (Prometheus text metrics, TLS cert hot-reload, token-bucket rate limiter) directly in pure Rust. **Zero new external crates** may be added to root `Cargo.toml` `[workspace.dependencies]`; the only manifest change is switching `license = "MIT"` and enabling `features = ["zeroize"]` on the existing `aes-gcm` and `chacha20poly1305` dependencies.

The **Admin Portal** (Project 2) will run in a separate Docker container with its own isolated frontend dependencies, keeping the vault engine's dependency graph minimal.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **OSS & Docker readiness:** MIT `LICENSE`, `SECURITY.md`, GitHub Actions CI with **live PostgreSQL 16** contract & audit tests, multi-stage non-root `Dockerfile`, and local `docker-compose.yml`.
- **Cryptographically invalidating Shamir `rekey`:** Quorum-authorized custodian offboarding that immediately invalidates every old Shamir share with zero downtime and zero DEK re-wrapping.
- **Forensic audit completeness:** Tamper-evident audit events for failed authentication (REST/gRPC), failed crypto operations, and safe structured metadata on `token.create` / `sys.rekey_complete`, plus `SIGHUP` log reopen for `logrotate`.
- **Zero-dep SRE operability:** Distinct Kubernetes liveness/readiness probes, Prometheus text `/metrics`, TLS certificate hot-reload without restarting/re-sealing, and per-IP + unseal/rekey rate limiting.
- **Day-2 & Admin Portal-ready APIs + DX:** Zero-downtime `update_policy`, `list_policy_bindings`, `list_key_versions`, `seal_status.progress`, pagination on `list_*`, `zeroize` on remaining AEAD crates, case-insensitive CLI `--actions`, and structured JSON error envelopes for invalid JSON/UUIDs.

### Non-Goals
- **Admin Portal Web UI (Project 2):** Separate container/repo built against these REST APIs.
- **Format-Preserving Encryption (FF1)** and **PKCS#11 HSM / TPM auto-unseal** (next roadmap pillars).
- **Full Root Key rotation (`RK -> RK'` re-wrapping all `DEK_v`s):** Separate future disaster-recovery feature.
- **OpenTelemetry OTLP exporter**, **language SDKs**, and **isolated `mlock` / `RLIMIT_CORE=0` unsafe crate**.

### Anti-Goals
- Adding new external Cargo crates for metrics, file watching, or rate limiting.
- Putting plaintext, ciphertext, raw AAD, keys, shares, or tokens into `AuditEvent.details` or Prometheus metric labels.
- Breaking existing v0.1 SQLite/PostgreSQL databases (all schema changes must be strictly additive via `0002_pre_pilot_hardening.sql`).

---

## 3. Key Architectural Decisions

### 3.1 Shamir `rekey` via Seal Key (`SK_gen`) Wrapping `RK` (Selected: Option 1)
A naive Shamir re-split of `RK` itself does *not* invalidate old shares — any `T` old shares would still reconstruct `RK` forever. To make **quorum-authorized `rekey` cryptographically invalidate all old shares** without re-wrapping every `DEK_v` in storage:

1. **New two-layer seal envelope (default on `init` and `rekey`):**
   - Generate 256-bit `RK` (unchanged: derives `NS_KEK`, `AuditSignKey`, `TokenHashKey`, and canary) and a separate 256-bit **Seal Key (`SK_gen`)**.
   - Wrap `RK` under `SK_gen` with AES-256-GCM:
     `wrapped_rk = AES-256-GCM(key = SK_gen, nonce = 96-bit random, AAD = "strongbox:v1:wrap-rk" || generation(u32 BE), plaintext = RK)`
   - Split `SK_gen` (not `RK`) into `(N, T)` Shamir shares over $GF(2^8)$.
   - Persist `SealMetadata { seal_type, threshold, shares, generation, canary_ciphertext, canary_nonce, wrapped_rk: Some(...), wrapped_rk_nonce: Some(...), created_at }`.
2. **Legacy v0.1 backward compatibility:** Existing v0.1 rows with `wrapped_rk = None` unseal identically (shares reconstruct `RK` directly); their first `rekey` seamlessly upgrades them to `generation = 2` with `wrapped_rk = Some(...)`.
3. **Why this wins:** When a custodian leaves, `T` existing custodians submit their shares to reconstruct `SK_gen`, unwrap `RK`, verify the canary, generate a fresh `SK_{gen+1}`, re-wrap `RK` under `SK_{gen+1}`, split `SK_{gen+1}` into `(N', T')` shares, and atomically persist `SealMetadata(generation + 1)`. Every old share becomes mathematically useless against the new `wrapped_rk` immediately — with zero DEK re-wrapping and zero downtime.

*(Option 2 — full `RK -> RK'` rotation — remains out of scope for this pass.)*

### 3.2 Pure-Rust Operability Utilities (Zero New Crates)
- **Metrics (~120 LOC):** Atomic counters + fixed histogram buckets rendered directly as Prometheus text format `0.0.4` instead of pulling `prometheus` / `metrics`.
- **TLS hot-reload (~80 LOC):** `rustls::server::ResolvesServerCert` implementation using `Arc<RwLock<Arc<CertifiedKey>>>` refreshed on `SIGHUP` and periodic `mtime` polling instead of pulling `notify`.
- **Rate limiter (~80 LOC):** Bounded `Mutex<HashMap<IpAddr, Bucket>>` token bucket (LRU/oldest eviction cap) instead of pulling `governor` / `dashmap`.

---

## 4. Component Design

### 4.1 OSS Packaging, Docker & CI
- Switch root `Cargo.toml` `[workspace.package] license = "MIT"` and add MIT `LICENSE` at repo root.
- Add `SECURITY.md` (vulnerability reporting, supported versions, security model summary).
- Add multi-stage non-root `Dockerfile`:
  - Builder stage: `rust:1-bookworm` building `--release --bins`.
  - Runtime stage: `debian:bookworm-slim` (with `ca-certificates`), non-root `strongbox` user (`uid 10001`), read-only-friendly config/data mount points, `HEALTHCHECK` calling `/v1/sys/health/live`, `ENTRYPOINT ["/usr/local/bin/strongboxd"]`.
- Add `docker-compose.yml` running `strongboxd` + `postgres:16-alpine` (with healthcheck and mounted local volume/config for easy local evaluation).
- Add `.github/workflows/ci.yml`: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, live **PostgreSQL 16** service container setting `STRONGBOX_TEST_POSTGRES_URL` to exercise `PostgresStorage` and `PostgresAuditSink` contract tests, and `docker build`.
- Clean up stray local `strongbox.db*` dev artifacts from the working tree root (already git-ignored).

### 4.2 Shamir `rekey` & `Seal` Additions
- **`strongbox-core`:**
  - `SealMetadata` gains `generation: u32` (default `1`), `wrapped_rk: Option<Vec<u8>>`, `wrapped_rk_nonce: Option<Vec<u8>>` (with `#[serde(default)]` for v0.1 JSON compatibility).
  - `Seal` trait gains `fn progress(&self) -> u8;` (sync count of valid distinct pending shares while `Sealed`, `0` otherwise).
  - `StorageBackend` gains `async fn update_seal_metadata(&self, expected_generation: u32, metadata: &SealMetadata) -> Result<(), CoreError>` (optimistic CAS rejecting stale generation with `CoreError::Conflict`).
- **`strongbox-crypto`:**
  - Add `wrap::wrap_root_key` / `wrap::unwrap_root_key` using domain AAD `"strongbox:v1:wrap-rk" || generation(u32 BE)`.
  - Update `ShamirSeal::initialize` to generate `SK_1`, wrap `RK`, split `SK_1`, and persist `generation = 1`, `wrapped_rk: Some(...)`.
  - Update `ShamirSeal::submit_unseal_share` to handle both `wrapped_rk: Some(...)` (reconstruct `SK_gen` -> unwrap `RK` -> verify canary) and `wrapped_rk: None` (legacy direct `RK` reconstruction -> verify canary).
  - Add `ShamirSeal::rekey_with_shares(shares: &[SecretBytes], new_threshold: u8, new_shares: u8) -> Result<SealInitOutput, CoreError>` (verifies `shares` reconstruct current `SK_gen` / legacy `RK` and match canary, generates fresh `SK_{gen+1}`, wraps `RK`, splits `SK_{gen+1}`, returns new shares + metadata at `generation + 1`; updates in-memory metadata only after `VaultService` commits to storage).
  - Add `ShamirSeal::commit_rekey_metadata(metadata: SealMetadata)` so failed storage writes never diverge in-memory metadata from persisted metadata.
- **`strongbox-storage`:**
  - Additive migration `0002_pre_pilot_hardening.sql` (SQLite + Postgres): adds `generation` (default `1`), `wrapped_rk`, `wrapped_rk_nonce` to `seal_metadata`, and `details_json` to `audit_events`.
  - Implement `update_seal_metadata` across `InMemoryStorage`, `SqliteStorage` (`BEGIN IMMEDIATE`), and `PostgresStorage` (transaction + `FOR UPDATE` + `WHERE id = 1 AND generation = $expected`).
- **`strongbox-service`:**
  - Ephemeral in-memory `RekeySession` (protected by `lifecycle_lock`, zeroized on cancel/complete/seal): `nonce: String`, `new_shares: u8`, `new_threshold: u8`, `required_threshold: u8`, `pending_shares: BTreeMap<u8, SecretBytes>`.
  - Methods:
    - `rekey_init(ctx, new_shares, new_threshold)` — requires `Unsealed` + `SystemAdmin`.
    - `rekey_status()` — returns `{ active, nonce_present, progress, required_threshold, new_shares, new_threshold, generation }` (no secrets).
    - `rekey_cancel(ctx)` — requires `SystemAdmin`, zeroizes pending shares.
    - `rekey_update(nonce, share)` — validates `nonce`, deduplicates share ID, checks length/range; on reaching `required_threshold`: runs `rekey_with_shares`, commits `update_seal_metadata(expected_gen, new_meta)`, calls `commit_rekey_metadata`, emits signed `sys.rekey_complete` audit event with `details: { generation, shares, threshold }`, zeroizes session, returns new shares ONCE. (On share/canary mismatch, clears session shares and returns error.)
- **REST / gRPC / CLI:**
  - `POST /v1/sys/rekey/init`, `POST /v1/sys/rekey/update`, `DELETE /v1/sys/rekey`, `GET /v1/sys/rekey/status`.
  - Matching gRPC RPCs: `RekeyInit`, `RekeyUpdate`, `RekeyCancel`, `RekeyStatus`.
  - CLI: `strongbox-cli rekey {init, update, cancel, status}`.
  - Note: REST/gRPC `SealMetadataBody` / proto `SealMetadata` continue omitting `wrapped_rk`, `wrapped_rk_nonce`, `canary_ciphertext`, and `canary_nonce` (expose only `seal_type`, `threshold`, `shares`, `generation`, `created_at`).

### 4.3 Forensic Audit Completeness & `SIGHUP` Reopen
- `AuditEvent` adds `details: Option<serde_json::Value>` (`#[serde(default)]`), included in `CanonicalAuditEvent` for Ed25519 signing and stored in `audit_events.details_json` (JSONB in Postgres, TEXT in SQLite).
- **Backward compatibility for `audit verify`:** `CanonicalAuditEvent` keeps `details` omitted via `#[serde(skip_serializing_if = "Option::is_none")]` so existing v0.1 JSONL events without `details` verify identically!
- **New audited events:**
  - Failed auth in REST/gRPC: `VaultService::record_auth_failure(auth_method_hint, request_id, client_addr, error_code)` emitting `action = "auth.failed"`, `outcome = Denied` (never logging tokens, JWTs, or headers).
  - Failed crypto ops in `VaultService` (`encrypt`, `decrypt`, `rewrap`, `batch_*`, `generate_data_key`, `decrypt_data_key`): emit `outcome = Error` or `Denied` with `error_code`, `namespace_id`, `resource_key_spec`, `resource_key_version`, and `aad_sha256` whenever `CryptoError`, `AadRequired`, `KeyVersionTooOld`, `KeyDisabled`, `KeyPendingDeletion`, `PayloadTooLarge`, or `InvalidInput` occurs (note: still fail-closed if audit sink fails!).
  - Enriched `details` (strictly non-secret):
    - `token.create`: `{ "target_token_id", "policy_ids", "ttl_secs" }`.
    - `sys.rekey_complete`: `{ "generation", "shares", "threshold" }`.
- **`JsonFileAuditSink::reopen(&self)`:** Added to `AuditSink` (default no-op `Ok(())`) and implemented on `JsonFileAuditSink` and `CompositeAuditSink`. Triggered on `SIGHUP` in `strongboxd` so `logrotate` can rename/rotate the file without breaking the node's monotonic `(seq, prev_hash)` Ed25519 chain.

### 4.4 Zero-Dep SRE Operability
- **Health probes:**
  - `GET /v1/sys/health/live` -> always `200 OK {"status":"alive"}`.
  - `GET /v1/sys/health/ready` -> `200 OK` when `Unsealed`, `503` when `Sealed` or `Uninitialized`.
  - `GET /v1/sys/health` -> unchanged (backward-compatible).
- **Prometheus `/metrics` (`strongbox-service/src/metrics.rs`):**
  - Config: `[server] metrics_enabled = true` (default `true`; optional `[server] metrics_listen_addr` so SREs can isolate scraping on an internal port in K8s/Docker).
  - Metrics exported in Prometheus text format `0.0.4`:
    - `strongbox_seal_state{state="uninitialized|sealed|unsealed"}` (gauge)
    - `strongbox_requests_total{op="...",outcome="ok|denied|error"}` (counter)
    - `strongbox_request_duration_seconds{op="..."}` (fixed-bucket histogram)
    - `strongbox_auth_failures_total{method="token|oidc|mtls|unknown"}` (counter)
    - `strongbox_cache_hits_total` / `strongbox_cache_misses_total` (counters)
    - `strongbox_rotations_total{outcome="ok|error"}` (counter)
    - `strongbox_rate_limited_total{tier="general|unseal"}` (counter)
    - `strongbox_tls_reloads_total{outcome="ok|error"}` (counter)
  - Zero secret, key-spec, namespace, or IP labels (prevents cardinality explosion and metadata leakage).
- **TLS cert hot-reload (`strongbox-api/src/tls.rs`):**
  - `ReloadableCertResolver` implements `rustls::server::ResolvesServerCert`.
  - Checks file `mtime` every `tls.reload_interval_secs` (default `60`s, `0` disables polling) AND reloads immediately on `SIGHUP` in `strongboxd`.
  - On read/parse error, keeps serving the last known-good `CertifiedKey`, logs an error, and increments `strongbox_tls_reloads_total{outcome="error"}`.
- **Rate limiting (`strongbox-api/src/rate_limit.rs`):**
  - Config `[rate_limit]`: `enabled = true`, `requests_per_sec = 500`, `burst = 1000`, `unseal_requests_per_sec = 2`, `unseal_burst = 10`, `max_tracked_ips = 16384`.
  - Bounded `Mutex<HashMap<IpAddr, Bucket>>` with oldest-entry eviction when full.
  - Stricter tier protects `/v1/sys/unseal`, `/v1/sys/init`, and `/v1/sys/rekey/update` against brute-force or share-flooding DoS. Returns HTTP `429 Too Many Requests` (with `Retry-After`) / gRPC `RESOURCE_EXHAUSTED`.

### 4.5 Day-2 & Admin Portal-Ready APIs + DX Polish
- **`SealStatusResponse`:** adds `progress: u8` and `generation: u32` across REST, gRPC, and `strongbox-cli status`.
- **`update_policy`:** `PUT /v1/namespaces/{ns}/policies/{name}` | `UpdatePolicy` | `strongbox-cli policy update` — validates `PolicyAdmin` (+ `SystemAdmin` escalation guard if any rule contains `Action::SystemAdmin`), updates rules in place with zero outage window, emits `InvalidationEvent::PolicyChanged`, records `policy.update` audit event.
- **`list_policy_bindings`:** `GET /v1/namespaces/{ns}/policies/{name}/bindings` | `ListPolicyBindings` | `strongbox-cli policy bindings <name>` — gated by `PolicyAdmin`.
- **`list_key_versions`:** `GET /v1/namespaces/{ns}/keys/{key}/versions` | `ListKeyVersions` | `strongbox-cli key versions <name>` — returns `Vec<KeyVersionMetadata { version, state, created_at }>` (never `wrapped_dek` or `wrap_nonce`), gated by `KeyRead`.
- **Pagination:** Optional `offset` (default `0`) and `limit` (default `100`, max `500`) on `list_namespaces`, `list_key_specs`, `list_policies`, and `list_tokens`, returning `{ items, total, next_offset }` (preserving compatibility in REST/gRPC DTOs and CLI output).
- **AEAD `zeroize` feature:** Enable `features = ["zeroize"]` on `aes-gcm` and `chacha20poly1305` in root `Cargo.toml` (already enabled on `ed25519-dalek` and pulled by `aes-gcm-siv`).
- **Case-insensitive CLI `--actions`:** Accept `encrypt`, `Encrypt`, `generate-data-key`, `generate_data_key`, `GenerateDataKey`, etc.
- **Structured Axum extractor errors:** Custom `ApiJson<T>` and `ApiPath<T>` extractors in `strongbox-api/src/rest.rs` returning `{"error":{"code":"INVALID_INPUT","message":"..."}}` JSON instead of plain-text `400`/`422`.
- **Audit failure hygiene note:** Ensure `reopen()` and `record_auth_failure` are tested cleanly without altering `VaultService::seal`'s fail-safe emergency lockdown guarantee.

---

## 5. Testing & Verification Strategy
- **Unit & crypto tests (`strongbox-crypto`):** `SK_gen` wrap/unwrap round-trip + generation AAD transplant failure; `ShamirSeal` init/unseal with `wrapped_rk: Some(...)`, legacy `wrapped_rk: None` fallback, and `rekey_with_shares` proving **old shares fail** while **new shares succeed**; `CanonicalAuditEvent` verifying legacy v0.1 JSON without `details` still passes Ed25519 verification.
- **Storage contract tests (`strongbox-storage`):** `update_seal_metadata` optimistic generation CAS, `update_policy` in-place persistence, `details_json` round-trip, and pagination across `InMemoryStorage`, `SqliteStorage`, and `PostgresStorage` (executed live in GitHub Actions CI!).
- **Service tests (`strongbox-service`):** Full `rekey` lifecycle (init -> partial shares -> duplicate share -> cancel -> wrong share -> complete -> old share rejected -> new share unseals), failed-crypto audit emission, `token.create` safe `details`, `update_policy` escalation guard, `list_policy_bindings`, `list_key_versions`, pagination, and `VaultMetrics` output.
- **API & operability tests (`strongbox-api`):** `/v1/sys/health/live` vs `/ready` (while Sealed and Unsealed), `/metrics` text format, `RateLimiter` 429 + `Retry-After` on unseal tier, `ReloadableCertResolver` keeping old cert on corrupt reload & swapping on valid reload, `ApiJson`/`ApiPath` JSON error envelopes, and full `rekey` + `update_policy` + `list_key_versions` + `list_policy_bindings` over REST and gRPC.
- **CI & Docker:** `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` with live Postgres 16 service, `docker build`, and live `strongboxd` ↔ `strongbox-cli` smoke test including `rekey`.
- **Dependency audit check:** Verify `git diff Cargo.toml` adds **zero new external crates** (only `license = "MIT"` and `features = ["zeroize"]` on `aes-gcm` and `chacha20poly1305`).

---

## 6. Decisions Made
- **License:** MIT (chosen by user).
- **Zero new external Cargo deps in core engine:** Pure-Rust metrics, TLS hot-reload, and rate limiting (chosen by user).
- **Admin Portal isolation:** Separate Docker container with its own deps in Project 2 (chosen by user).
- **Shamir `rekey` model:** Option 1 — quorum-authorized re-split using `SK_gen` wrapping `RK` so old shares are cryptographically invalidated without re-wrapping DEKs (chosen by user; two-layer `SK_gen` wrap is our cryptographic realization to ensure genuine invalidation).
- **Docker target:** Multi-stage non-root `Dockerfile` + `docker-compose.yml` (Postgres 16) + GitHub Actions CI with live Postgres.
