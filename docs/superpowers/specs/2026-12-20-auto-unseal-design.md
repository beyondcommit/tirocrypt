# TiroCrypt Auto-Unseal (PKCS#11 Helper, HTTP/KMS Wrapper & Shamir Recovery) — Design Specification

**Date:** 2026-12-20
**Status:** Ready for Approval (builder-reviewed)
**Approach:** Approach A — Isolated PKCS#11 helper process (`tirocrypt-pkcs11`) + pure-safe core
**Baseline:** `main` @ `6b1a048`

---

## 1. Intent & Why

TiroCrypt Core currently relies exclusively on manual Shamir threshold unsealing (`ShamirSeal`). That works well for single-host pilots, but production Kubernetes and enterprise clusters cannot tolerate manual Shamir ceremonies every time a pod restarts, reschedules, or scales horizontally.

This milestone adds **pluggable Auto-Unseal** using two enterprise-grade mechanisms while keeping TiroCrypt's core trust invariants intact:

1. **Native HTTP/KMS seal wrapper** inside `tirocryptd` (built directly on existing `reqwest` + `rustls-tls`, zero new crates, zero `unsafe`).
2. **Isolated PKCS#11 helper binary (`tirocrypt-pkcs11`)** in a dedicated workspace crate (`crates/vault-pkcs11`) that talks to SoftHSM2 or hardware HSMs over a private `0600` Unix domain socket — keeping third-party C PKCS#11 `.so` vendor drivers completely out of `tirocryptd`'s address space.
3. **Mandatory Shamir recovery shares** alongside every auto-seal configuration, so an HSM/KMS outage, revoked token, or lost external key never causes permanent lockout.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Define a small, object-safe `RootKeyWrapper` port in `vault-core` and a composable `AutoSeal<W>` implementation of `Seal` in `vault-crypto` (keeping `vault-core` free of crypto/network/SQL deps and `vault-crypto` free of async runtime/network/SQL deps).
- Preserve `#![forbid(unsafe_code)]` across **all 9 existing core crates** (and `crates/vault-pkcs11` via `cryptoki`'s safe Rust wrapper) and add **zero new external crates** to `tirocryptd` or any of the 9 core crates.
- Add additive SQL migration `0003_auto_unseal.sql` for both SQLite and PostgreSQL, keeping existing `shamir` rows and legacy `wrapped_rk: None` rows 100% backward compatible.
- Ship two HTTP/KMS wire profiles (`generic` and `transit`) supporting TLS, custom CA bundles, optional mTLS client identity, and reloadable bearer tokens.
- Ship `tirocrypt-pkcs11` supporting `CKM_AES_GCM` (default) and `CKM_AES_KEY_WRAP_PAD` (RFC 5649 fallback, binding `SHA-256(aad) || RK` inside the wrap) over a length-bounded newline-delimited JSON protocol on a `0600` Unix domain socket inside a `0700` directory.
- Support automatic unseal on startup (fail-closed to `Sealed` if external wrapper is unreachable — never crash-loop), manual retry via `POST /v1/sys/unseal/auto`, emergency `seal` staying `Sealed`, Shamir recovery unseal (`POST /v1/sys/unseal`), quorum `rekey` rotating both `SK_gen` recovery shares and the external auto-seal blob, and atomic CAS-guarded seal migration (`shamir` ↔ auto-seal) without re-encrypting any namespace/key DEKs.
- Expose auto-seal status and controls cleanly across REST, gRPC, OpenAPI 3.1, `tirocrypt-cli`, Admin Portal (`ClusterPage`), operator docs, and CI (including a live SoftHSM2 integration job).

### Non-Goals
- Native cloud-provider SDKs (`aws-sdk-kms`, `google-cloud-kms`, `azure_security_keyvault`). Operators bridge cloud KMS via the `generic` HTTP wrapper (or a sidecar proxy) without pulling hundreds of crates into `tirocryptd`.
- TPM 2.0 direct integration (can implement `RootKeyWrapper` later).
- Multi-HSM quorum wrapping (M-of-N independent external wrappers).
- Changing existing `shamir` ciphertexts, KDF domains, or `CanonicalAuditEvent` signing format.

### Anti-Goals
- Loading C PKCS#11 `.so` vendor libraries directly into `tirocryptd`'s memory space.
- Introducing `unsafe` code into any of the 9 core workspace crates.
- Allowing auto-unseal without `T`-of-`N` Shamir recovery shares.
- Automatically re-unsealing immediately after an operator executes emergency `POST /v1/sys/seal`.
- Leaking HSM PINs, bearer tokens, raw `RK`, Shamir shares, `wrapped_rk`, or `auto_seal_ciphertext` in logs, errors, metrics, `Debug` output, or audit `details`.

---

## 3. Approaches Considered

1. **Approach A — Isolated PKCS#11 Helper Process (`tirocrypt-pkcs11`) + Pure-Safe Core [SELECTED]**
   - `tirocryptd` stays `#![forbid(unsafe_code)]` with zero new Cargo crates. A small isolated helper binary loads `libsofthsm2.so` / vendor PKCS#11 `.so` via `cryptoki` in its own OS process and serves wrap/unwrap over a `0600` Unix socket (mirroring `tirocrypt-kms`).
   - *Trade-offs:* Strong fault and memory isolation from third-party C drivers and zero bloat in `tirocryptd`; adds one companion crate/binary to supervise when using PKCS#11.
2. **Approach B — In-Process PKCS#11 Behind `--features pkcs11`**
   - Adds `crates/vault-pkcs11` as an optional compile-time dependency of `tirocryptd`.
   - *Trade-offs:* Single binary, but loads C `.so` code into `tirocryptd`'s memory space alongside unsealed root keys and puts `cryptoki` in the daemon's dependency graph.
3. **Approach C — Subprocess `pkcs11-tool` CLI Wrapper**
   - Shells out to OpenSC `pkcs11-tool` on startup.
   - *Trade-offs:* Zero new Cargo crates anywhere, but brittle across HSM vendors and poor PIN/error hygiene.

**Decision:** Approach A was chosen by the user.

---

## 4. Detailed Architecture & Wire Protocols

### 4.1 Core Ports & Types (`crates/vault-core`)

Add to `crates/vault-core/src/types.rs`:
- `WrappedKeyBlob`:
  - `seal_type: String` (`"http_kms"` or `"pkcs11_uds"`)
  - `key_id: String` (logical/external key identifier, e.g. key label or Transit key name)
  - `mechanism: String` (e.g. `"aes-gcm"`, `"aes-key-wrap-pad"`, `"http-generic"`, `"vault-transit"`)
  - `ciphertext: Vec<u8>` (opaque wrapper output, including IV/tag when applicable)
- Extend `SealMetadata` with additive `#[serde(default)]` fields (omitted or `None` for pure `"shamir"`):
  - `auto_seal_ciphertext: Option<Vec<u8>>`
  - `auto_seal_key_id: Option<String>`
  - `auto_seal_mechanism: Option<String>`
- Extend `SealStatusResponse` (in `vault-service`) and transport DTOs with:
  - `auto_unseal_enabled: bool` (true when `seal_type != "shamir"` and `auto_seal_ciphertext` is present)
- Extend `SealInitOutput`? No change needed — `metadata` already carries the additive `auto_seal_*` fields, and `shares` returns the mandatory `T`-of-`N` Shamir recovery shares.

Add to `crates/vault-core/src/ports.rs`:
```rust
#[async_trait]
pub trait RootKeyWrapper: Send + Sync {
    /// Static driver identifier ("http_kms" or "pkcs11_uds").
    fn seal_type(&self) -> &'static str;

    /// Active key identifier configured for new wraps.
    fn key_id(&self) -> &str;

    /// Wraps a 32-byte root key bound to `aad`.
    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError>;

    /// Unwraps a previously wrapped blob, verifying `aad`.
    async fn unwrap(
        &self,
        blob: &WrappedKeyBlob,
        aad: &[u8],
    ) -> Result<SecretBytes, CoreError>;
}
```
- `SealMigrationTarget` (defined in `vault-core::types`):
  - `Shamir` — downgrade to manual Shamir threshold seal (clears `auto_seal_*` fields)
  - `Auto` — migrate to (or re-wrap under) the daemon's configured `[seal]` wrapper (`http_kms` or `pkcs11_uds`)
- Extend `Seal` trait with default methods (preserving backward compatibility for existing implementations/mocks):
  - `fn auto_unseal_enabled(&self) -> bool { false }`
  - `async fn auto_unseal(&self) -> Result<(), CoreError>` (default returns `CoreError::InvalidInput("auto-unseal is not configured")`)
  - `async fn reload_metadata(&self, _metadata: SealMetadata) -> Result<(), CoreError> { Ok(()) }` *(called by `VaultService::auto_unseal` while `Sealed` so horizontally scaled nodes always unwrap the latest persisted `generation`/seal metadata from storage)*
  - `async fn prepare_seal_migration(&self, _current_shares: &[SecretBytes], _target: SealMigrationTarget) -> Result<SealMetadata, CoreError>` (default returns `InvalidInput`)
  - `async fn commit_seal_migration(&self, _metadata: SealMetadata) -> Result<(), CoreError>` (default returns `InvalidInput`)

*(Redacted `Debug` hygiene: never print `auto_seal_ciphertext`, `wrapped_rk`, `canary_ciphertext`, `shares`, `plaintext`, or credentials in `Debug` or error strings.)*

### 4.2 Cryptographic Domain Separation & `AutoSeal<W>` (`crates/vault-crypto`)

Define a deterministic, generation-bound AAD builder in `vault-crypto::wrap`:
```text
auto_seal_aad(seal_type, generation) =
    "vault:v1:auto-seal-rk" || generation.to_be_bytes() || seal_type.as_bytes()
```
*(Uses the eternal generic `vault:v1:` domain prefix per codebase convention — unaffected by brand renames.)*

- **`AutoSeal<W: RootKeyWrapper>`** wraps an inner `ShamirSeal` (reusing its `RwLock<SealPhase>`, share validation, canary encryption/verification, `SK_gen` wrapping, and zeroization logic!) plus `wrapper: Option<Arc<W>>`.
- **Single-`RK` Dual Wrapping:**
  - `RK` (32 random bytes from `OsRng`) is wrapped **independently** by two layers inside `SealMetadata`:
    1. **Recovery layer:** `SK_gen` (split into `T`-of-`N` Shamir recovery shares) wraps `RK` into `wrapped_rk` / `wrapped_rk_nonce` using existing `"vault:v1:wrap-rk" || generation_be`.
    2. **Auto-unseal layer:** `wrapper.wrap(&rk, &auto_seal_aad(wrapper.seal_type(), generation))` writes `auto_seal_ciphertext`, `auto_seal_key_id`, `auto_seal_mechanism`, and sets `seal_type = wrapper.seal_type()`.
  - `canary_ciphertext` / `canary_nonce` are derived from `RK` identically to `ShamirSeal` — **so canary verification proves integrity regardless of whether `RK` came from the external HSM/KMS or from Shamir recovery shares.**
- **Note on `AutoSeal` without external wrapper dependency in `vault-crypto`:** Because `RootKeyWrapper` is a trait in `vault-core`, `vault-crypto` gains **zero** runtime, HTTP, Unix-socket, or PKCS#11 dependencies.

### 4.3 Additive Storage Migration `0003_auto_unseal.sql` (`crates/vault-storage`)

SQLite (`crates/vault-storage/migrations/sqlite/0003_auto_unseal.sql`):
```sql
ALTER TABLE seal_metadata ADD COLUMN auto_seal_ciphertext BLOB NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_key_id TEXT NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_mechanism TEXT NULL;
```
PostgreSQL (`crates/vault-storage/migrations/postgres/0003_auto_unseal.sql`):
```sql
ALTER TABLE seal_metadata ADD COLUMN auto_seal_ciphertext BYTEA NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_key_id TEXT NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_mechanism TEXT NULL;
```
- Update `save_seal_metadata`, `get_seal_metadata`, and `update_seal_metadata` (across `memory`, `sqlite`, `postgres`) to persist and read the three new columns **and** update `seal_type` on `update_seal_metadata` (needed for seal migration; verify CAS checks `expected_generation`!).
- Existing `shamir` rows have `NULL` in all three columns and deserialize/unseal identically.

### 4.4 Native HTTP/KMS Seal Wrapper (`crates/vault-server/src/seal_http.rs`)

Implemented purely on existing `reqwest` (`rustls-tls`), `rustls`, `base64`, `serde`, `serde_json`, `zeroize` (**zero new crates**):
- **TLS & Auth:**
  - Enforces `https://` by default (rejects `http://` unless `allow_insecure_http = true`, logging a loud security warning).
  - Optional `ca_cert_path` (custom CA PEM), optional `client_cert_path` + `client_key_path` (mTLS identity).
  - Token read from `token_file` on each call (wrapped in `Zeroizing<String>`, allowing token rotation without restarting `tirocryptd`) or fallback `TIROCRYPT_SEAL_HTTP_TOKEN` env var (never inline in TOML recommended; redacted `Debug`).
  - Strict timeout (`timeout_secs`, default `10`, max `60`), bounded response size (`64 KiB`), and `retries = 0` on unwrap failure inside startup (operator can retry explicitly or via configured startup retry loop capped at `startup_retries`, default `3` with short backoff).
- **Wire Profile 1 — `generic`:**
  - `POST {endpoint}/wrap`
    - Request: `{"plaintext_b64":"...","aad_b64":"...","key_id":"..."}`
    - Response: `{"ciphertext_b64":"...","key_id":"..."}` (optional `mechanism`)
  - `POST {endpoint}/unwrap`
    - Request: `{"ciphertext_b64":"...","aad_b64":"...","key_id":"..."}`
    - Response: `{"plaintext_b64":"..."}`
  - Auth header: `Authorization: Bearer <token>` (when token configured).
- **Wire Profile 2 — `transit` (HashiCorp Vault / OpenBao Transit compatible):**
  - `POST {endpoint}/v1/{mount}/encrypt/{key_id}`
    - Request: `{"plaintext":"<b64>","context":"<aad_b64>"}`
    - Response: `{"data":{"ciphertext":"vault:v1:..."}}` (UTF-8 bytes stored in `auto_seal_ciphertext`)
  - `POST {endpoint}/v1/{mount}/decrypt/{key_id}`
    - Request: `{"ciphertext":"vault:v1:...","context":"<aad_b64>"}`
    - Response: `{"data":{"plaintext":"<b64>"}}`
  - Auth header: `X-Vault-Token: <token>` (plus optional `X-Vault-Namespace` header when configured).
  - *(Note: `mount` defaults to `"transit"`; both `key_id` and `mount` are validated against `^[a-zA-Z0-9._-]+$` before URL interpolation.)*
- **Key Rotation Allowlist *(Engineering Call)*:** Both `http_kms` and `pkcs11_uds` accept optional `previous_key_ids: []`. During `unwrap`, `blob.key_id` **must** match either the active `key_id` or an entry in `previous_key_ids` — allowing zero-downtime wrap-key rotation before running `migrate` without permitting arbitrary key decryption from a tampered DB row.

### 4.5 Isolated PKCS#11 Helper (`crates/vault-pkcs11` → binary `tirocrypt-pkcs11`)

- **Isolation:** Separate workspace member `crates/vault-pkcs11` (`#![forbid(unsafe_code)]`, using `cryptoki` safe Rust bindings). The **only** crate in the entire workspace permitted to depend on `cryptoki`. Update `.github/workflows/ci.yml`'s zero-new-deps Python guard with an explicit per-manifest allowlist granting `cryptoki` **solely** to `crates/vault-pkcs11/Cargo.toml` — preserving the strict 44-crate limit on all 9 core crates!
- **Transport:** Private Unix domain socket inside an existing `0700` directory, socket file chmod'd to `0600` (matching `tirocrypt-kms`). One request per connection, newline-delimited JSON (`\n`), strict **64 KiB** frame limit on both sides, zero HTTP parser needed.
  - Request:
    - `{"op":"ping"}` → `{"ok":true,"key_id":"...","mechanism":"aes-gcm"}`
    - `{"op":"wrap","plaintext_b64":"...","aad_b64":"...","key_id":"..."}` → `{"ok":true,"ciphertext_b64":"...","key_id":"...","mechanism":"..."}`
    - `{"op":"unwrap","ciphertext_b64":"...","aad_b64":"...","key_id":"...","mechanism":"..."}` → `{"ok":true,"plaintext_b64":"..."}`
  - Error response: `{"ok":false,"error":"<sanitized message>"}` (never leaks PIN, key material, or raw PKCS#11 pointers).
- **PKCS#11 Operations:**
  - Opens module `library_path` (e.g. `/usr/lib/softhsm/libsofthsm2.so`), selects slot by `slot_id` or `token_label`, logs in as `User` using PIN read from `pin_file` (or `TIROCRYPT_PKCS11_PIN`, wrapped in `Zeroizing<String>` — never passed as a CLI value!).
  - Finds AES secret key by `key_label` (and optional `key_id` hex bytes). Fails cleanly if missing or ambiguous (multiple keys with same label).
  - **`aes-gcm` (default, `CKM_AES_GCM`):** Generates a 12-byte random IV via HSM RNG (`generate_random`) or `OsRng`, encrypts with `aad` passed in `GcmParams` and 128-bit tag, stores envelope `0x01 || iv[12] || ct_with_tag`.
  - **`aes-key-wrap-pad` (optional fallback, `CKM_AES_KEY_WRAP_PAD` RFC 5649):** Because RFC 5649 has no native AAD parameter, wraps `SHA-256(aad)[32] || rk[32]` (64 bytes) and verifies `SHA-256(aad)` in constant time (`subtle::ConstantTimeEq`) after unwrapping — guaranteeing generation/seal-type AAD binding even on HSMs without `CKM_AES_GCM`! Stores envelope `0x02 || wrapped_bytes`.
- **Client adapter (`crates/vault-server/src/seal_pkcs11_uds.rs`):** Thin `UnixStream` + `serde_json` client implementing `RootKeyWrapper` inside `tirocryptd` (**zero new crates**). Refuses to connect if the socket path is not owned by the current UID or is group/world-accessible (Unix permission check `mode & 0o077 == 0`).
- **Helper Key Allowlist & Packaging *(Engineering Call)*:** `tirocrypt-pkcs11` accepts `--key-label` (active wrap key) plus repeatable `--previous-key-label` (unwrap-only during wrap-key rotation), failing closed if `unwrap` requests any unlisted key or if multiple HSM objects share a label. Package `tirocrypt-pkcs11` in a **separate** `Dockerfile.pkcs11` (and separate `tirocrypt-pkcs11-linux-{arch}.tar.gz` release archive in `release.yml`), leaving the main `Dockerfile` and core `tirocrypt` image completely free of `cryptoki`/PKCS#11 dependencies. Helm sidecar integration is documented as an example in this milestone; full Helm HA/sidecar templates stay in the HA milestone.

### 4.6 Lifecycle, State Machine & Seal Migration

| Event | Behavior (`shamir` seal) | Behavior (`auto_seal`: `http_kms` / `pkcs11_uds`) |
|---|---|---|
| **Boot (`Uninitialized`)** | Stays `Uninitialized` | Stays `Uninitialized` |
| **Boot (`Sealed`, persisted metadata)** | Stays `Sealed` until `T` shares | Attempts `auto_unseal()` once on startup (with bounded retries). Success → `Unsealed` + `sys.auto_unseal_complete` audit event. Failure → logs sanitized error, **stays `Sealed` (fails closed, does not crash-loop)**; emits `sys.auto_unseal_failed` audit event. |
| **`POST /v1/sys/init`** | Generates `RK`, `T`-of-`N` shares, stays `Sealed` | Generates `RK`, `T`-of-`N` **recovery shares**, wraps `RK` externally **and immediately verifies `wrapper.unwrap()` round-trip** *(catches write-only KMS/HSM permissions before persisting anything!)*, persists metadata, emits `sys.init` (`UnsealedPending`), then attempts to attach the audit keypair & emit signed `sys.auto_unseal_complete`. **If post-persist attach/audit fails *(Engineering Call)*:** fails safe to `Sealed` **and still returns `200`** with `shares`, `bootstrap_token`, `metadata`, and `auto_unseal_warning` so the operator never loses their only copy of recovery shares or bootstrap token! |
| **`POST /v1/sys/unseal` (share)** | Submits Shamir share | Submits Shamir **recovery** share (works identically even if HSM/KMS is down!). |
| **`POST /v1/sys/unseal/auto`** | Returns `400 INVALID_INPUT` | Reloads latest `SealMetadata` from storage *(Engineering Call — prevents stale metadata on sealed peer pods)* and retries `auto_unseal()` while `Sealed` (unauthenticated on strict `RateTier::Unseal` bucket, matching `/v1/sys/unseal`!). Returns updated `SealStatusResponse`. |
| **`POST /v1/sys/seal`** | Zeroizes `RK`, stays `Sealed` | Zeroizes `RK`, stays `Sealed` (**does NOT auto-unseal again** until explicit `POST /v1/sys/unseal/auto`, Shamir recovery shares, or restart). |
| **`rekey` (`init`/`update`/`cancel`)** | Rotates `SK_gen` shares (`generation + 1`) | When `metadata.seal_type == configured [seal].type`, rotates `SK_gen` recovery shares **AND** re-wraps `RK` with `wrapper.wrap(&rk, auto_seal_aad(seal_type, generation + 1))`, persisting atomically via CAS `update_seal_metadata` before switching in-memory state. **When `metadata.seal_type != configured [seal].type` *(Engineering Call)*:** rejects `rekey` with `409 CONFLICT` directing the operator to run `POST /v1/sys/seal/migrate` first (zero silent metadata overwrite!). |
| **`POST /v1/sys/seal/migrate`** | Migrates `shamir` → configured auto-seal (`target: "auto"`) | Migrates between `shamir` and configured auto-seal (or re-wraps under a rotated active `key_id`/mechanism) via explicit `target: "auto" \| "shamir"`. Requires `SystemAdmin` + `Unsealed` + valid quorum of current Shamir shares. **Re-wraps `RK` under the EXISTING `SK_gen` at `generation + 1` *(Engineering Call)*:** existing Shamir recovery shares remain valid (no risky share rotation during migration); operators wanting fresh shares run `rekey` afterward. Persists atomically via `update_seal_metadata` CAS, emits `sys.seal_migrate`, returns `SealStatusBody`, **zero DEKs re-encrypted**. |

- **Config mismatch guard on boot:** If persisted `SealMetadata.seal_type` differs from configured `[seal].seal_type` (e.g. operator configured `pkcs11_uds` before migrating a `shamir` DB), `tirocryptd` logs a clear warning and allows Shamir recovery unseal + `POST /v1/sys/seal/migrate` rather than silently overwriting metadata!
- **`--dev` mode:** Unaffected — remains pure in-memory `shamir` 1-of-1.

### 4.7 Configuration Schema (`[seal]` in `tirocrypt.toml` + `TIROCRYPT_SEAL_*`)

```toml
[seal]
type = "shamir" # "shamir" (default) | "http_kms" | "pkcs11_uds"
startup_retries = 3
startup_retry_delay_secs = 2

[seal.http_kms]
profile = "generic"            # "generic" | "transit"
endpoint = "https://kms.internal:8443"
key_id = "tirocrypt-root-wrap"
previous_key_ids = []          # unwrap-only allowlist during wrap-key rotation
mount = "transit"              # used by "transit" profile
vault_namespace = ""           # optional X-Vault-Namespace for "transit"
token_file = "/run/secrets/kms-token"
ca_cert_path = ""
client_cert_path = ""
client_key_path = ""
timeout_secs = 10
allow_insecure_http = false    # unsafe; dev/test only

[seal.pkcs11_uds]
socket_path = "/run/tirocrypt-pkcs11/pkcs11.sock"
key_id = "tirocrypt-root-wrap"
previous_key_ids = []          # unwrap-only allowlist during wrap-key rotation
timeout_secs = 10
```
Corresponding env overrides follow existing `TIROCRYPT_` convention (e.g. `TIROCRYPT_SEAL_TYPE`, `TIROCRYPT_SEAL_HTTP_ENDPOINT`, `TIROCRYPT_SEAL_HTTP_TOKEN_FILE`, `TIROCRYPT_SEAL_HTTP_TOKEN`, `TIROCRYPT_SEAL_PKCS11_SOCKET_PATH`, `TIROCRYPT_SEAL_PKCS11_KEY_ID`).

### 4.8 API, CLI, OpenAPI & Admin Portal Changes

- **REST (`crates/vault-api/src/rest.rs`) & OpenAPI (`docs/openapi.yaml`):**
  - `SealStatusBody` adds `auto_unseal_enabled: bool`.
  - `POST /v1/sys/unseal/auto` (unauthenticated, `RateTier::Unseal` rate limit): triggers auto-unseal retry when `Sealed`; returns `SealStatusBody` (`200`), or `503`/`400` on wrapper failure / wrong seal type.
  - `POST /v1/sys/seal/migrate` (authenticated `SystemAdmin`, `RateTier::Unseal`): body `{ "target": "auto" | "shamir", "shares": ["<b64>", ...] }`, migrates persisted seal between `shamir` and configured auto-seal (or re-wraps under a rotated active `key_id`/mechanism), returns updated `SealStatusBody`.
  - Matching gRPC RPCs in `proto/vault/v1/vault.proto` (`AutoUnseal`, `MigrateSeal`, `SealStatusResponse.auto_unseal_enabled` preserving existing field numbers!).
- **CLI (`crates/vault-cli`):**
  - `tirocrypt-cli unseal --auto` (calls `POST /v1/sys/unseal/auto`)
  - `tirocrypt-cli seal migrate --target <auto|shamir> --share <b64>...` (calls `POST /v1/sys/seal/migrate`)
- **Admin Portal (`portal/`):**
  - `ClusterPage.tsx`:
    - When `sealStatus.auto_unseal_enabled === true` (or `seal_type !== 'shamir'`), clearly labels shares as **Shamir Recovery Shares** in Init/Unseal/Rekey UI.
    - When `Sealed` and `auto_unseal_enabled === true`, displays a **Retry Auto-Unseal** button alongside the Shamir recovery share form.
    - In `Unsealed` state, displays the active `seal_type` badge cleanly (`shamir`, `http_kms`, `pkcs11_uds`).

---

## 5. Testing & Verification Strategy

1. **Pure-Rust unit & contract tests (local, zero SoftHSM required):**
   - `vault-crypto`: `AutoSeal` with deterministic in-memory mock `RootKeyWrapper` covering `init` auto-unseal, `seal` staying sealed, `auto_unseal` success, wrapper outage failing closed to `Sealed`, Shamir recovery unseal while wrapper is offline, AAD transplant/generation mismatch rejection, `rekey` rotating both `SK_gen` recovery shares and external wrapped blob, and `migrate` (`shamir` → `auto` → `shamir`) with canary continuity.
   - `vault-storage`: SQLite + PostgreSQL `0003_auto_unseal.sql` migration contract tests (`auto_seal_*` round-trip, legacy `NULL` row compatibility, `update_seal_metadata` updating `seal_type` with CAS).
   - `vault-service`: end-to-end `init` (auto-unseal), startup `auto_unseal` (success & failure audit events), `POST /v1/sys/unseal/auto`, `seal` staying sealed, Shamir recovery, `rekey` CAS rollback safety, `migrate` requiring `SystemAdmin` + valid quorum.
   - `vault-server`: `HttpKmsWrapper` tests against local loopback mock HTTP servers for both `generic` and `transit` profiles (token file reload, bad response bounds, timeout, `allow_insecure_http` validation); `Pkcs11UdsWrapper` tests against local mock Unix socket server (permission check `mode & 0o077 == 0`, frame cap, error sanitization).
   - `vault-pkcs11`: unit tests for `aes-gcm` & `aes-key-wrap-pad` envelope framing, constant-time `SHA-256(aad)` check, 64 KiB frame limit, and redacted `Debug`.
2. **Real SoftHSM2 integration test (Docker + GitHub Actions Ubuntu CI):**
   - Install `softhsm2` in CI job `pkcs11-softhsm`, initialize a disposable SoftHSM2 token, generate a 256-bit AES wrap key, run `tirocrypt-pkcs11` on a `0600` Unix socket inside a `0700` dir, and exercise **both** `CKM_AES_GCM` and `CKM_AES_KEY_WRAP_PAD` end-to-end through `tirocryptd` (init → restart auto-unseal → seal → Shamir recovery → rekey → encrypt/decrypt continuity → kill helper → verify fail-closed `Sealed`!).
   - Also run the same SoftHSM2 verification locally via Docker so it is verified before merge.
3. **Portal, OpenAPI & Supply-Chain Checks:**
   - `npm --prefix portal test && npm --prefix portal run build`
   - `python3 scripts/check-openapi.py`
   - `cargo clippy --locked --workspace --all-targets -- -D warnings`
   - Updated CI zero-new-deps guard confirming `cryptoki` is permitted **only** in `crates/vault-pkcs11/Cargo.toml` and `cargo deny --locked check` passes cleanly.
