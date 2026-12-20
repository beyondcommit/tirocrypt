# Strongbox Core (v1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Strongbox Core (v1) — a self-hosted, cloud-independent enterprise Encrypt/Decrypt-as-a-Service in Rust with a pluggable Shamir seal, hardened key-committing multi-algorithm AEAD cryptography, multi-tenant namespaces, scheduled HA-safe key rotation, RBAC, fail-closed Ed25519-signed audit logging, dual REST + gRPC APIs, and an ops CLI.

**Architecture:** Modular hexagonal Cargo workspace (Approach A) with strict one-way crate boundaries: zero-I/O `strongbox-core` and `strongbox-crypto` at the center, pure-trait orchestration in `strongbox-service`, swappable adapters (`strongbox-storage`, `strongbox-audit`, `strongbox-auth`, `strongbox-api`), and thin `strongboxd` + `strongbox-cli` binaries.

**Tech Stack:** Rust 1.100+, Cargo workspace, `tokio`, `aes-gcm`, `aes-gcm-siv`, `chacha20poly1305`, `ed25519-dalek`, `hkdf`, `hmac`, `sha2`, `subtle`, `zeroize`, `sqlx` (SQLite + PostgreSQL), `axum`, `tonic` + `protoc-bin-vendored`, `rustls`, `jsonwebtoken`, `clap`, `proptest`.

**Spec:** `docs/superpowers/specs/2026-12-19-strongbox-design.md`

## Global Constraints

- Rust toolchain 1.100+ on macOS arm64 / Linux; `#![forbid(unsafe_code)]` enforced across all workspace crates via `[workspace.lints.rust]`.
- `protoc` is NOT pre-installed on host: `strongbox-api/build.rs` MUST use `protoc-bin-vendored` to locate `protoc`.
- Strict dependency boundaries: `strongbox-core` has ZERO crypto/DB/HTTP/gRPC crates; `strongbox-crypto` has ZERO async runtime/DB/network crates; `strongbox-service` has ZERO `sqlx`/`axum`/`tonic` crates.
- Memory & log hygiene: all raw key bytes, root keys, Shamir shares, DEKs, and derived keys live in `SecretBytes` (`ZeroizeOnDrop`, redacted `Debug`, constant-time equality); plaintext, ciphertext, raw AAD, keys, and bearer tokens must NEVER appear in logs, error messages, or audit events.
- Permanent binary ciphertext envelope format: `[0x01][alg_id: u8][usage: u8][key_version: u32 BE][salt_len: u8][salt][nonce_len: u8][nonce][commit_tag: 32B][ciphertext_and_tag]`; REST string form `sbx:v1:<base64url-no-pad>`.
- Domain separation constants verbatim from spec: `"strongbox:v1:seal-canary"`, `"strongbox:v1:ns-kek"`, `"strongbox:v1:wrap-dek"`, `"strongbox:v1:audit-sign-key"` (salt `b"strongbox-audit-ed25519"`), `"strongbox:v1:token-hmac"` (salt `b"strongbox-token"`), `"strongbox:v1:cipher"`.
- Defaults verbatim from spec: default namespace `"default"`, default `max_payload_bytes = 65_536`, server hard cap `1_048_576`, `max_batch_size = 256`, default token max TTL 24h (`86_400`s), default soft-delete grace period 7d (`604_800`s; min 24h, max 90d), rotation interval min `3600`s (overridable for tests), cache safety TTL `30`s.

## Review Focus

1. Empty plaintext (`0` bytes) and exact `max_payload_bytes` boundary vs. `max_payload_bytes + 1` -> must succeed at `0` and `max_payload_bytes` and reject `+1` with `CoreError::PayloadTooLarge` (pinned in Task 3 & Task 7).
2. Duplicate/replayed Shamir share index during unseal -> must NOT advance unseal progress or corrupt Lagrange interpolation (pinned in Task 3).
3. Concurrent rotation race on the same due `KeySpec` -> must increment `current_version` by exactly `1` with zero duplicate or skipped versions (pinned in Task 4 & Task 7).
4. Malformed/truncated ciphertext envelopes (length overflow in `salt_len`/`nonce_len`, unknown `alg_id`/`usage`, invalid base64url) -> must return typed `InvalidInput`/`CryptoError` with zero panics (pinned in Task 3 & Task 8).
5. Unsafe startup or key-policy misconfiguration (`--insecure-allow-plaintext` combined with `mtls` auth; `interval_secs < min_rotation_interval_secs`) -> must fail fast at startup / creation time (pinned in Task 7 & Task 9).

---

## File Structure

```text
strongbox/
├── Cargo.toml                                # Workspace root, members, shared deps & lints
├── .gitignore                                # target/, *.db, *.db-wal, *.db-shm, .env
├── README.md                                 # Build, config, init/unseal, REST/gRPC/CLI quickstart
├── config/strongbox.example.toml             # Annotated example strongboxd configuration
├── proto/strongbox/v1/strongbox.proto        # Canonical gRPC contract
└── crates/
    ├── strongbox-core/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── secret.rs                     # SecretBytes (ZeroizeOnDrop, redacted Debug, CT eq)
    │       ├── error.rs                      # CoreError enum
    │       ├── types.rs                      # Domain types, enums, slugs, usage flags, audit & auth structs
    │       └── ports.rs                      # Seal, CipherEngine, StorageBackend, Authenticator, AuditSink, Clock
    ├── strongbox-crypto/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── gf256.rs                      # Constant-time GF(2^8) field ops
    │       ├── shamir.rs                     # Split/reconstruct over GF(2^8), share encoding
    │       ├── kdf.rs                        # HKDF-SHA-512 hierarchy & domain-separated subkeys
    │       ├── wrap.rs                       # AES-256-GCM DEK wrap/unwrap with AAD binding
    │       ├── audit_signer.rs               # Ed25519 audit signing/verifying & canonical event hashing
    │       ├── envelope.rs                   # Binary & sbx:v1:<base64url> envelope encode/decode
    │       ├── aead.rs                       # HkdfAes256Gcm, Aes256GcmSiv, XChaCha20Poly1305, CipherRegistry
    │       └── seal.rs                       # ShamirSeal implementing strongbox_core::Seal
    ├── strongbox-storage/
    │   ├── Cargo.toml
    │   ├── migrations/
    │   │   ├── sqlite/0001_init.sql
    │   │   └── postgres/0001_init.sql
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── memory.rs                     # InMemoryStorage
    │   │   ├── sqlite.rs                     # SqliteStorage (WAL mode, serialized rotation tx)
    │   │   └── postgres.rs                   # PostgresStorage (FOR UPDATE SKIP LOCKED, LISTEN/NOTIFY)
    │   └── tests/contract.rs                 # Shared StorageBackend contract test suite
    ├── strongbox-audit/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── json_file.rs                  # JsonFileAuditSink (JSONL, optional fsync, chain resume)
    │       ├── stdout.rs                     # StdoutAuditSink
    │       ├── postgres.rs                   # PostgresAuditSink (chain resume + paginated queries)
    │       ├── composite.rs                  # CompositeAuditSink (All | AnyRequired)
    │       └── verify.rs                     # Offline Ed25519 per-node chain verifier
    ├── strongbox-auth/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── policy.rs                     # PolicyEngine (namespace check, Deny>Allow, TokenAdmin rule)
    │       ├── token.rs                      # TokenAuthenticator (HMAC lookup, uncached)
    │       ├── oidc.rs                       # OidcAuthenticator (static issuers, JWKS cache, RS/ES/EdDSA)
    │       ├── mtls.rs                       # MtlsAuthenticator (static SAN/CN -> namespace/role rules)
    │       └── composite.rs                  # CompositeAuthenticator
    ├── strongbox-service/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── config.rs                     # ServiceConfig (caps, TTLs, rotation/grace minimums)
    │       ├── cache.rs                      # Bounded TTL zeroized KeyCache
    │       ├── audit_chain.rs                # AuditChainCoordinator (node_id, boot_id, seq, Ed25519 sign)
    │       ├── scheduler.rs                  # RotationScheduler + purge sweep driven by Clock
    │       └── service.rs                    # VaultService (System, Control, Data plane + invalidation)
    ├── strongbox-api/
    │   ├── Cargo.toml
    │   ├── build.rs                          # tonic-build using protoc-bin-vendored
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── error.rs                      # CoreError -> HTTP StatusCode & tonic::Code
    │   │   ├── tls.rs                        # rustls ServerConfig builder (TLS 1.3 + optional mTLS)
    │   │   ├── rest.rs                       # Axum router, CORS allowlist, body cap, peer cert extractor
    │   │   └── grpc.rs                       # Tonic VaultService adapter + peer cert extractor
    │   └── tests/e2e.rs                      # Identical full lifecycle suite over REST and gRPC
    ├── strongboxd/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── main.rs
    │       ├── config.rs                     # TOML + env overrides + unsafe-combo validation
    │       └── server.rs                     # Component wiring, background tasks, graceful shutdown seal
    └── strongbox-cli/
        ├── Cargo.toml
        └── src/
            ├── main.rs
            ├── client.rs                     # HTTPS/mTLS REST client
            └── commands.rs                   # init, unseal, seal, status, ns, key, policy, token, data, audit
```

---

### Task 1: Workspace Scaffold & `strongbox-core`

**Files:**
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: `crates/strongbox-core/Cargo.toml`
- Create: `crates/strongbox-core/src/lib.rs`
- Create: `crates/strongbox-core/src/secret.rs`
- Create: `crates/strongbox-core/src/error.rs`
- Create: `crates/strongbox-core/src/types.rs`
- Create: `crates/strongbox-core/src/ports.rs`

**Interfaces:**
- Consumes: none (root crate).
- Produces:
  - `SecretBytes`: `new(Vec<u8>)`, `from_slice(&[u8])`, `as_bytes(&self) -> &[u8]`, `len(&self) -> usize`, `is_empty(&self) -> bool`, `ZeroizeOnDrop`, redacted `Debug` (`"SecretBytes([REDACTED; N])"`), `PartialEq`/`Eq` using constant-time byte comparison (`ct_eq`).
  - `CoreError`: `Uninitialized`, `Sealed`, `AlreadyInitialized`, `InvalidShare`, `CanaryMismatch`, `Unauthenticated`, `PermissionDenied`, `NotFound(String)`, `AlreadyExists(String)`, `InvalidInput(String)`, `PayloadTooLarge { max: usize, actual: usize }`, `BatchTooLarge { max: usize, actual: usize }`, `KeyDisabled`, `KeyPendingDeletion`, `KeyVersionTooOld { version: u32, min_version: u32 }`, `AadRequired`, `CryptoError(String)`, `AuditUnavailable(String)`, `StorageError(String)`, `Conflict(String)`, `Internal(String)`.
  - Domain types in `types.rs`:
    - `Namespace { id: Uuid, name: String, created_at: DateTime<Utc>, deleted_at: Option<DateTime<Utc>> }` + `validate_namespace_name(&str) -> Result<(), CoreError>` (`[a-z0-9][a-z0-9-]{0,62}`).
    - `CipherAlgorithm` (`#[repr(u8)]`: `HkdfAes256Gcm = 1`, `Aes256GcmSiv = 2`, `XChaCha20Poly1305 = 3`).
    - `CipherUsage` (`#[repr(u8)]`: `Direct = 1`, `DataKey = 2`).
    - `AlgorithmParams` (`None`, future FPE variant reserved via `#[non_exhaustive]`).
    - `KeyUsageFlags(u8)`: `ENCRYPT`, `DECRYPT`, `REWRAP`, `ENVELOPE`, `ALL`.
    - `KeyState` (`Active`, `DecryptOnly`, `Disabled`, `PendingDeletion { delete_after: DateTime<Utc> }`).
    - `VersionState` (`Active`, `DecryptOnly`, `Destroyed`).
    - `RotationPolicy { auto_rotate: bool, interval_secs: Option<u64>, next_rotation_at: Option<DateTime<Utc>> }`.
    - `KeySpec`, `KeyVersion` + `validate_key_spec_name(&str) -> Result<(), CoreError>` (`[a-z0-9][a-z0-9-_]{0,127}`).
    - `CiphertextMetadata { version: u32, usage: CipherUsage }`, `CipherInput<'a>`, `CipherOutput`.
    - `SealState` (`Uninitialized`, `Sealed`, `Unsealed`), `SealMetadata { seal_type: String, threshold: u8, shares: u8, canary_ciphertext: Vec<u8>, canary_nonce: Vec<u8>, created_at: DateTime<Utc> }`, `SealInitConfig { threshold: u8, shares: u8 }`, `SealInitOutput { shares: Vec<SecretBytes>, metadata: SealMetadata }`, `UnsealProgress { sealed: bool, threshold: u8, progress: u8 }`.
    - `AuthMethod` (`ScopedToken`, `OidcJwt`, `Mtls`), `Principal { id: String, auth_method: AuthMethod, namespace_scope: Option<Uuid>, allowed_namespaces: Vec<String>, roles: Vec<String> }`, `AuthRequest { bearer_token: Option<SecretBytes>, mtls_san_uris: Vec<String>, mtls_dns_names: Vec<String>, mtls_cn: Option<String> }`.
    - `Effect` (`Allow`, `Deny`), `Action` (`Encrypt`, `Decrypt`, `Rewrap`, `GenerateDataKey`, `DecryptDataKey`, `RewrapDataKey`, `KeyRead`, `KeyCreate`, `KeyUpdate`, `KeyRotate`, `KeyDelete`, `PolicyAdmin`, `TokenAdmin`, `AuditRead`, `NamespaceAdmin`, `SystemAdmin`), `PolicyRule { effect, key_spec_pattern, actions }`, `Policy`, `PolicyBinding { id, namespace_id, policy_id, subject_type, subject_id, created_at }`, `ServiceTokenRecord` (stores `token_hash: [u8; 32]`, never raw token).
    - `ChainStatus` (`Signed`, `UnsealedPending`), `AuditOutcome` (`Success`, `Denied`, `Error`), `AuditEvent` (all fields from Spec Section 8), `AuditQuery`, `AuditPage`.
    - `InvalidationEvent` (`KeySpecChanged { namespace_id, key_spec_id }`, `PolicyChanged { namespace_id }`, `NamespaceChanged { namespace_id }`, `FullFlush`).
    - `RotationCandidate { key_spec_id: Uuid, namespace_id: Uuid, expected_version: u32, next_rotation_at: DateTime<Utc> }`, `KeyVersionUpdate`, `PurgeCandidate`.
    - `DEFAULT_NAMESPACE = "default"`, `DEFAULT_MAX_PAYLOAD_BYTES = 65_536`, `DEFAULT_SERVER_MAX_PAYLOAD_BYTES = 1_048_576`, `DEFAULT_MAX_BATCH_SIZE = 256`, `DEFAULT_TOKEN_MAX_TTL_SECS = 86_400`, `DEFAULT_DELETION_GRACE_SECS = 604_800`, `MIN_DELETION_GRACE_SECS = 86_400`, `MAX_DELETION_GRACE_SECS = 7_776_000`, `DEFAULT_MIN_ROTATION_INTERVAL_SECS = 3_600`, `DEFAULT_CACHE_TTL_SECS = 30`.
  - Port traits in `ports.rs`:
    - `Seal` (`seal_type`, `state`, `initialize`, `submit_unseal_share`, `seal`, `root_key`, `reset_progress`)
    - `CipherEngine` (`algorithm`, `inspect_ciphertext`, `encrypt`, `decrypt`)
    - `StorageBackend` (seal metadata, namespaces, key specs, key versions, atomic rotation & purge tx callbacks, policies & bindings, tokens, `subscribe_invalidations`)
    - `Authenticator` (`authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError>`)
    - `AuditSink` (`record(&self, event: &AuditEvent) -> Result<(), CoreError>`, `last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError>`, `query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError>`)
    - `Clock` (`now(&self) -> DateTime<Utc>`) + `SystemClock`.

- [ ] **Step 1: Initialize git repository, `.gitignore`, root `Cargo.toml`, and `crates/strongbox-core/Cargo.toml`**
  - Initialize git (`git init`) if `.git` does not exist.
  - `.gitignore` excludes `/target`, `*.db`, `*.db-wal`, `*.db-shm`, `.env`.
  - Root `Cargo.toml` defines `[workspace]` with `members = ["crates/strongbox-core"]` (later tasks append members as they are created so `cargo test --workspace` stays green at every commit), `resolver = "2"`, `[workspace.package] edition = "2021"`, `[workspace.lints.rust] unsafe_code = "forbid"`, and shared `[workspace.dependencies]` (`serde`, `serde_json`, `thiserror`, `zeroize`, `uuid` with `v4`/`v7`/`serde`, `chrono` with `serde`, `async-trait`, `tokio`, `tracing`, `futures-core`).
  - `crates/strongbox-core/Cargo.toml` includes ONLY `serde`, `serde_json`, `thiserror`, `zeroize`, `uuid`, `chrono`, `async-trait`, `futures-core` (for `BoxStream` return of `subscribe_invalidations`) — ZERO crypto/DB/HTTP/gRPC deps.

- [ ] **Step 2: Write unit tests in `crates/strongbox-core/src/lib.rs` (or module `#[cfg(test)]`)**
  - `secret_bytes_redacts_debug_and_compares_bytes`: asserts `format!("{:?}", s)` contains `"REDACTED"` and does NOT contain secret bytes/hex; asserts `SecretBytes::from_slice(b"abc") == SecretBytes::from_slice(b"abc")` and `!= b"abd"`.
  - `secret_bytes_zeroizes_on_drop`: verifies `zeroize()` clears internal buffer to all zeros.
  - `namespace_slug_validation`: accepts `"default"`, `"payments-prod-1"`, rejects `""`, `"Payments"`, `"-bad"`, `"a".repeat(64)`, `"a_b"`.
  - `key_spec_slug_validation`: accepts `"pii-ssn"`, `"card_vault_1"`, rejects `""`, `"PII"`, `"a".repeat(129)`, `"foo/bar"`.
  - `key_usage_flags_bitops`: verifies `ALL.contains(ENCRYPT)` and `KeyUsageFlags::ENVELOPE.contains(ENCRYPT) == false`.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `cargo test -p strongbox-core`
  - Expected: FAIL (missing modules / types).

- [ ] **Step 4: Implement `secret.rs`, `error.rs`, `types.rs`, `ports.rs`, and `lib.rs`**
  - Implement constant-time equality in `secret.rs` with a pure-Rust XOR-accumulate loop over lengths + bytes (no external crypto crate needed in `strongbox-core`, zero unsafe).
  - Derive `Debug`, `Clone`, `Serialize`, `Deserialize` on domain DTOs; never derive `Serialize` on `SecretBytes` or `ServiceTokenRecord.token_hash` exposed in metadata views (create `ServiceTokenMetadata` without `token_hash`).
  - `ports.rs` exposes async traits using `#[async_trait]` and `#[forbid(unsafe_code)]`.

- [ ] **Step 5: Run tests to verify pass**
  - Run: `cargo test -p strongbox-core && cargo clippy -p strongbox-core --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 6: Commit**
  ```bash
  git add .gitignore Cargo.toml docs/superpowers crates/strongbox-core
  git commit -m "feat(core): scaffold workspace and strongbox-core domain types and ports"
  ```

---

### Task 2: `strongbox-crypto` Primitives (`gf256`, `shamir`, `kdf`, `wrap`, `audit_signer`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-crypto"` and crypto workspace deps)
- Create: `crates/strongbox-crypto/Cargo.toml`
- Create: `crates/strongbox-crypto/src/lib.rs`
- Create: `crates/strongbox-crypto/src/gf256.rs`
- Create: `crates/strongbox-crypto/src/shamir.rs`
- Create: `crates/strongbox-crypto/src/kdf.rs`
- Create: `crates/strongbox-crypto/src/wrap.rs`
- Create: `crates/strongbox-crypto/src/audit_signer.rs`

**Interfaces:**
- Consumes: `strongbox_core::{SecretBytes, CoreError, CipherAlgorithm, AuditEvent, ChainStatus}`.
- Produces:
  - `shamir::split_secret(secret: &SecretBytes, threshold: u8, shares: u8) -> Result<Vec<SecretBytes>, CoreError>` (wire format per share: `[share_id: u8 (1..=shares)][payload: secret.len()]`).
  - `shamir::reconstruct_secret(shares: &[SecretBytes], threshold: u8) -> Result<SecretBytes, CoreError>` (rejects `< threshold`, duplicate `share_id`, mismatched lengths, `share_id == 0`).
  - `kdf::derive_seal_canary_key(root_key: &SecretBytes) -> Result<SecretBytes, CoreError>` (`info = b"strongbox:v1:seal-canary"`).
  - `kdf::derive_namespace_kek(root_key: &SecretBytes, namespace_id: Uuid) -> Result<SecretBytes, CoreError>` (`salt = namespace_id.as_bytes()`, `info = b"strongbox:v1:ns-kek"`).
  - `kdf::derive_audit_sign_seed(root_key: &SecretBytes) -> Result<[u8; 32], CoreError>` (`salt = b"strongbox-audit-ed25519"`, `info = b"strongbox:v1:audit-sign-key"`).
  - `kdf::derive_token_hash_key(root_key: &SecretBytes) -> Result<SecretBytes, CoreError>` (`salt = b"strongbox-token"`, `info = b"strongbox:v1:token-hmac"`).
  - `kdf::hash_token(token_hash_key: &SecretBytes, raw_token: &str) -> Result<[u8; 32], CoreError>` (HMAC-SHA-256).
  - `kdf::derive_message_keys(dek: &SecretBytes, salt: &[u8], context: &[u8]) -> Result<(SecretBytes, SecretBytes), CoreError>` (HKDF-SHA-512 -> `(k_enc[32], k_commit[32])`).
  - `wrap::wrap_dek(ns_kek: &SecretBytes, namespace_id: Uuid, key_spec_id: Uuid, version: u32, algorithm: CipherAlgorithm, dek: &SecretBytes) -> Result<(Vec<u8>, Vec<u8>), CoreError>` (returns `(wrapped_dek, wrap_nonce)` using AES-256-GCM with AAD `"strongbox:v1:wrap-dek" || namespace_id || key_spec_id || version_be || alg_id`).
  - `wrap::unwrap_dek(...) -> Result<SecretBytes, CoreError>`.
  - `audit_signer::AuditKeypair`: `from_root_key(root_key: &SecretBytes) -> Result<Self, CoreError>`, `public_key_bytes(&self) -> [u8; 32]`, `public_key_base64(&self) -> String`, `compute_event_hash(prev_hash: &[u8; 32], event: &AuditEvent) -> Result<[u8; 32], CoreError>`, `sign_hash(&self, event_hash: &[u8; 32]) -> String`, `verify_event(pubkey: &[u8; 32], prev_hash: &[u8; 32], event: &AuditEvent) -> Result<(), CoreError>`, `canonical_event_bytes(event: &AuditEvent) -> Result<Vec<u8>, CoreError>` (excludes `event_hash` and `signature` so signing & verification hash the exact same canonical representation).

- [ ] **Step 1: Add `strongbox-crypto` to workspace with pure-Rust crypto deps only**
  - Deps: `strongbox-core`, `aes-gcm`, `aes-gcm-siv`, `chacha20poly1305`, `ed25519-dalek` (with `zeroize`), `hkdf`, `hmac`, `sha2`, `rand_core` (with `getrandom` / `os_rng`), `base64`, `subtle`, `zeroize`, `uuid`, `serde_json`, `chrono`. Dev-dep: `proptest`. Zero async runtime/DB/network deps.

- [ ] **Step 2: Write failing tests (KATs + adversarial + `proptest`)**
  - `gf256`: algebraic identities (`a * 1 == a`, `a * inv(a) == 1` for all `a != 0`, distributivity, no lookup-table secret indexing).
  - `shamir`: `split_and_reconstruct_3_of_5` (all C(5,3) subsets recover exact secret); `reconstruct_below_threshold_fails`; `reconstruct_rejects_duplicate_share_id`; `reconstruct_invalid_threshold_rejected` (`T=0`, `T>N`, `N=0`); `proptest` across random `N in 1..=10, T in 1..=N` and secret lengths `1..=64`.
  - `kdf`: RFC 5869 HKDF-SHA-512 KAT verification; `namespace_keks_differ_per_namespace`; `subkeys_are_domain_separated` (canary != ns_kek != token_hash_key != audit_seed).
  - `wrap`: `wrap_unwrap_roundtrip`; `unwrap_fails_on_transplanted_namespace_id`; `unwrap_fails_on_transplanted_key_spec_id`; `unwrap_fails_on_transplanted_version`; `unwrap_fails_on_transplanted_algorithm`.
  - `audit_signer`: `sign_and_verify_chain_two_events`; `verify_fails_on_mutated_action_or_seq`; `verify_fails_on_wrong_pubkey`; `verify_fails_on_broken_prev_hash`.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `cargo test -p strongbox-crypto`
  - Expected: FAIL.

- [ ] **Step 4: Implement `gf256.rs`, `shamir.rs`, `kdf.rs`, `wrap.rs`, `audit_signer.rs`**
  - `gf256.rs`: irreducible polynomial `0x11b` (AES field), branchless constant-time Russian-peasant multiplication, inverse via Fermat's little theorem `a^254`.
  - `shamir.rs`: evaluate random degree `T-1` polynomial per byte at `x = 1..=shares`; reconstruct at `x = 0` via Lagrange interpolation; zeroize polynomial coefficients immediately after evaluation.
  - `audit_signer.rs`: canonical JSON built from an explicit ordered struct omitting `event_hash` and `signature`; Ed25519 key zeroized via `ed25519_dalek` `SigningKey` zeroize feature.

- [ ] **Step 5: Run tests to verify pass**
  - Run: `cargo test -p strongbox-crypto && cargo clippy -p strongbox-crypto --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 6: Commit**
  ```bash
  git add Cargo.toml Cargo.lock crates/strongbox-crypto
  git commit -m "feat(crypto): add Shamir GF(2^8), HKDF hierarchy, DEK wrap, and Ed25519 audit signer"
  ```

---

### Task 3: `strongbox-crypto` Envelope, Multi-Algorithm AEAD Engines & `ShamirSeal`

**Files:**
- Create: `crates/strongbox-crypto/src/envelope.rs`
- Create: `crates/strongbox-crypto/src/aead.rs`
- Create: `crates/strongbox-crypto/src/seal.rs`
- Modify: `crates/strongbox-crypto/src/lib.rs`
- Test: `crates/strongbox-crypto/tests/crypto_integration.rs`

**Interfaces:**
- Consumes: Task 1 (`CipherEngine`, `CipherInput`, `CipherOutput`, `CiphertextMetadata`, `CipherAlgorithm`, `CipherUsage`, `Seal`, `SealState`, `SealInitConfig`, `SealInitOutput`, `UnsealProgress`, `StorageBackend`? NO — `strongbox-crypto` has ZERO I/O; `ShamirSeal` takes optional persisted `SealMetadata` via constructor/loader method `load_metadata(metadata: SealMetadata)` so `strongbox-service` persists it without coupling crypto to storage!).
- Produces:
  - `envelope::ENVELOPE_FORMAT_VERSION: u8 = 0x01`, `envelope::REST_PREFIX: &str = "sbx:v1:"`.
  - `envelope::ParsedEnvelope { algorithm, usage, key_version, salt, nonce, commit_tag: [u8; 32], ciphertext_and_tag }`.
  - `envelope::encode_binary(...) -> Vec<u8>`, `decode_binary(bytes: &[u8]) -> Result<ParsedEnvelope, CoreError>`.
  - `envelope::encode_rest(binary: &[u8]) -> String`, `decode_rest(s: &str) -> Result<Vec<u8>, CoreError>`.
  - `aead::HkdfAes256GcmEngine`, `aead::Aes256GcmSivEngine`, `aead::XChaCha20Poly1305Engine` (all implementing `CipherEngine` with 32-byte random salt, 12/12/24-byte random nonce, HMAC-SHA-256 key commitment verified via `subtle::ConstantTimeEq` BEFORE decrypt).
  - `aead::CipherRegistry`: `new_default() -> Self`, `register(&mut self, engine: Arc<dyn CipherEngine>)`, `get(&self, alg: CipherAlgorithm) -> Result<Arc<dyn CipherEngine>, CoreError>`.
  - `seal::ShamirSeal`: `new_uninitialized() -> Self`, `new_sealed(metadata: SealMetadata) -> Self`, `metadata(&self) -> Option<SealMetadata>`, `verify_canary(root_key: &SecretBytes, metadata: &SealMetadata) -> Result<(), CoreError>`, implements `strongbox_core::Seal`.

- [ ] **Step 1: Write failing tests in `crates/strongbox-crypto/tests/crypto_integration.rs`**
  - Covers all 3 algorithms (`HkdfAes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`):
    - `roundtrip_all_algorithms_with_and_without_aad`
    - `empty_plaintext_and_exact_64kib_roundtrip` *(Review Focus #1)*
    - `single_bit_flip_fails_every_section` (flips bits in header, `alg_id`, `usage`, `version`, `salt`, `nonce`, `commit_tag`, `ciphertext`, `tag` -> every flip returns `Err`)
    - `cross_namespace_keyspec_version_and_aad_fail`
    - `usage_domain_separation_blocks_direct_vs_datakey` (encrypt with `Direct`, decrypt with `DataKey` -> fails; vice versa -> fails)
    - `key_commitment_rejects_mismatched_commit_tag_before_decrypt`
    - `explicit_key_version_mismatch_rejected`
    - `malformed_envelope_no_panic` *(Review Focus #4)*: truncated headers, `salt_len = 255`, `nonce_len = 255`, `format_version = 0x99`, unknown `alg_id = 0x77`, unknown `usage = 0x09`, invalid base64url / missing `sbx:v1:` prefix -> all return typed `Err`, zero panics
    - `rest_encoding_prefix_and_roundtrip`
    - `shamir_seal_init_seal_unseal_lifecycle` (verifies `root_key()` fails while `Uninitialized`/`Sealed`, succeeds after `T` shares, fails again after `seal()`)
    - `shamir_seal_duplicate_share_does_not_advance_progress` *(Review Focus #2)* (submitting share 1 twice leaves `progress == 1`, never advances to `2`)
    - `shamir_seal_corrupted_share_fails_canary_and_resets_progress`
    - `proptest` round-trip over random plaintexts (`0..=2048` bytes) and random AADs across all 3 engines.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p strongbox-crypto --test crypto_integration`
  - Expected: FAIL.

- [ ] **Step 3: Implement `envelope.rs`, `aead.rs`, `seal.rs`, export in `lib.rs`**
  - Envelope decoder MUST use `checked_add` and slice bounds checks on every offset before indexing.
  - `ShamirSeal` stores state inside `tokio`-free `std::sync::RwLock` (since `strongbox-crypto` forbids async runtime deps; `#[async_trait]` methods resolve synchronously with zero blocking I/O).
  - Canary constant: `b"strongbox:v1:canary-ok"`, encrypted with AES-256-GCM under `derive_seal_canary_key(RK)` and a fresh 96-bit nonce.
  - Deduplicate shares inside `ShamirSeal` by `share[0]` (share ID); reject empty or malformed share ID (`0`). On canary mismatch, clear pending shares (`ZeroizeOnDrop`) and return `CoreError::CanaryMismatch`.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p strongbox-crypto && cargo clippy -p strongbox-crypto --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/strongbox-crypto
  git commit -m "feat(crypto): add committing AEAD engines, envelope framing, and ShamirSeal"
  ```

---

### Task 4: `strongbox-storage` (InMemory, SQLite, PostgreSQL + Contract Tests)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-storage"`, `sqlx`, `tokio-stream`, `futures-util`)
- Create: `crates/strongbox-storage/Cargo.toml`
- Create: `crates/strongbox-storage/migrations/sqlite/0001_init.sql`
- Create: `crates/strongbox-storage/migrations/postgres/0001_init.sql`
- Create: `crates/strongbox-storage/src/lib.rs`
- Create: `crates/strongbox-storage/src/memory.rs`
- Create: `crates/strongbox-storage/src/sqlite.rs`
- Create: `crates/strongbox-storage/src/postgres.rs`
- Create: `crates/strongbox-storage/tests/contract.rs`

**Interfaces:**
- Consumes: `strongbox_core::{StorageBackend, CoreError, SealMetadata, Namespace, KeySpec, KeyVersion, Policy, PolicyBinding, ServiceTokenRecord, RotationCandidate, KeyVersionUpdate, PurgeCandidate, InvalidationEvent}`.
- Produces:
  - `InMemoryStorage::new() -> Self`
  - `SqliteStorage::connect(database_url: &str) -> Result<Self, CoreError>` (enables WAL + foreign keys + runs embedded SQLite migrations)
  - `PostgresStorage::connect(database_url: &str, max_connections: u32) -> Result<Self, CoreError>` (runs embedded Postgres migrations; emits `NOTIFY strongbox_invalidation, '<json>'` on mutations; `subscribe_invalidations` listens via `PgListener` and emits `InvalidationEvent::FullFlush` on reconnect; exposes `pool(&self) -> &PgPool` for `PostgresAuditSink`).
  - Atomic rotation method on `StorageBackend`:
    `async fn rotate_key_spec_atomic<F>(&self, candidate: &RotationCandidate, now: DateTime<Utc>, make_new_version: F) -> Result<Option<KeyVersion>, CoreError>` (actually, to keep trait object-safe for `Arc<dyn StorageBackend>`, use a clean value-returning pattern: `try_rotate_key_spec(&self, key_spec_id: Uuid, expected_version: u32, now: DateTime<Utc>, new_version: KeyVersion, next_rotation_at: Option<DateTime<Utc>>) -> Result<bool, CoreError>` plus `acquire_due_rotations` / Postgres `FOR UPDATE SKIP LOCKED` inside `PostgresStorage::try_rotate_key_spec_due`! Verify object safety cleanly in `strongbox-core/src/ports.rs` if signature needs adjustment).
  - *Note on object safety:* In Task 1 keep `StorageBackend` 100% object-safe (`dyn StorageBackend`) — no generic methods on traits. Use `try_rotate_key_spec(&self, key_spec_id: Uuid, expected_current_version: u32, require_due_at: Option<DateTime<Utc>>, new_version: KeyVersion, next_rotation_at: Option<DateTime<Utc>>) -> Result<Option<KeySpec>, CoreError>`. For PostgreSQL, `BEGIN; SELECT ... WHERE id = $1 AND current_version = $2 AND ($3 IS NULL OR next_rotation_at <= $3) FOR UPDATE SKIP LOCKED;` guarantees at most one HA node wins the rotation even under simultaneous ticks!

- [ ] **Step 1: Define SQLite & PostgreSQL migrations (`0001_init.sql`)**
  - Tables: `seal_metadata` (singleton row `id = 1`), `namespaces`, `key_specs` (unique `(namespace_id, name)`), `key_versions` (PK `(key_spec_id, version)`), `policies` (unique `(namespace_id, name)`), `policy_bindings`, `service_tokens` (unique `token_hash`), `audit_events` (indexed on `(namespace_id, timestamp DESC)` and `(node_id, seq DESC)`, unique `(node_id, boot_id, seq)`).

- [ ] **Step 2: Write shared contract test suite in `crates/strongbox-storage/tests/contract.rs`**
  - Parameterized `async fn run_contract_suite(store: Arc<dyn StorageBackend>)` testing:
    - Seal metadata set-once (`AlreadyInitialized` on second write)
    - Namespace CRUD + unique slug constraint
    - KeySpec CRUD + unique `(namespace_id, name)` constraint + KeyVersion fetch/purge
    - Policy & binding CRUD + subject lookup + delete cascade/guard
    - Token create/lookup by hash/revoke/list (metadata never contains raw token)
    - `concurrent_rotation_race_increments_exactly_once` *(Review Focus #3)*: spawns 8 concurrent tasks calling `try_rotate_key_spec` on the same due key spec at `expected_current_version = 1`; asserts **exactly 1** returns `Some(updated)` with `current_version == 2`, **7** return `None`, and stored versions are strictly `[1, 2]`.
    - Soft-delete grace-period query (`list_due_purges`) and permanent purge clearing `wrapped_dek` + `wrap_nonce` bytes and setting `VersionState::Destroyed`.
  - Runs automatically against `InMemoryStorage` and `SqliteStorage` (temp file + `:memory:`), and conditionally against `PostgresStorage` when `STRONGBOX_TEST_POSTGRES_URL` env var is set.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `cargo test -p strongbox-storage`
  - Expected: FAIL.

- [ ] **Step 4: Implement `memory.rs`, `sqlite.rs`, `postgres.rs`, and `lib.rs`**
  - `SqliteStorage`: `SqliteConnectOptions::create_if_missing(true).journal_mode(SqliteJournalMode::Wal).foreign_keys(true)`; `try_rotate_key_spec` uses `BEGIN IMMEDIATE` transaction checking `current_version = ?` and `next_rotation_at <= ?`.
  - `PostgresStorage`: emits `NOTIFY strongbox_invalidation, '<json>'` inside the mutating transaction (so rolled-back transactions never notify peers); `subscribe_invalidations` spawns a reconnecting `PgListener` task pushing events onto a broadcast/mpsc channel and emitting `InvalidationEvent::FullFlush` after every reconnect.

- [ ] **Step 5: Run tests to verify pass**
  - Run: `cargo test -p strongbox-storage && cargo clippy -p strongbox-storage --all-targets -- -D warnings`
  - Expected: PASS (InMemory + SQLite contract tests pass; Postgres test skipped cleanly with notice if env var unset).

- [ ] **Step 6: Commit**
  ```bash
  git add Cargo.toml Cargo.lock crates/strongbox-core/src/ports.rs crates/strongbox-storage
  git commit -m "feat(storage): add InMemory, SQLite, and Postgres backends with contract tests"
  ```

---

### Task 5: `strongbox-audit` (Sinks & Offline Ed25519 Chain Verifier)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-audit"`)
- Create: `crates/strongbox-audit/Cargo.toml`
- Create: `crates/strongbox-audit/src/lib.rs`
- Create: `crates/strongbox-audit/src/json_file.rs`
- Create: `crates/strongbox-audit/src/stdout.rs`
- Create: `crates/strongbox-audit/src/postgres.rs`
- Create: `crates/strongbox-audit/src/composite.rs`
- Create: `crates/strongbox-audit/src/verify.rs`

**Interfaces:**
- Consumes: `strongbox_core::{AuditSink, AuditEvent, AuditQuery, AuditPage, ChainStatus, CoreError}`, `strongbox_crypto::audit_signer::AuditKeypair`, `sqlx::PgPool`.
- Produces:
  - `JsonFileAuditSink::open(path: impl AsRef<Path>, fsync: bool) -> Result<Self, CoreError>` (append-only JSONL; reads last line on open to resume `last_chain_link` per `node_id`; `query` returns `Err(InvalidInput("non-queryable sink"))`).
  - `StdoutAuditSink::new() -> Self` (writes single-line JSON to stdout; `last_chain_link` returns `Ok(None)` so each boot starts a fresh signed chain from genesis `0x00..00`).
  - `PostgresAuditSink::new(pool: PgPool) -> Self` (inserts into `audit_events`, resumes `last_chain_link` per `node_id`, supports paginated `query` filtered by `namespace_id`, `action`, `key_spec`, `from`, `to`, `cursor`/`offset`, `limit`).
  - `CompositeMode` (`AllMustSucceed`, `AtLeastOneRequired`), `CompositeAuditSink::new(sinks: Vec<Arc<dyn AuditSink>>, mode: CompositeMode) -> Self` (delegates `query` to first queryable sink; delegates `last_chain_link` to first sink returning `Some`).
  - `verify::verify_jsonl_file(path: impl AsRef<Path>, pubkey: &[u8; 32]) -> Result<VerificationReport, CoreError>` + `verify_events(events: &[AuditEvent], pubkey: &[u8; 32]) -> Result<VerificationReport, CoreError>` (`VerificationReport { total_events, signed_events, unsealed_pending_events, nodes_verified }`). Tracks per-`(node_id, boot_id)` chains independently: permits `UnsealedPending` events (requiring `signature.is_none()`); enforces contiguous `seq`, matching `prev_hash`, recomputed `event_hash`, and valid Ed25519 signature across all `Signed` events anchored at `0x00..00` genesis (or resumed `prev_hash` when cross-boot continuation matches).

- [ ] **Step 1: Write failing tests**
  - `json_file_sink_persists_resumes_and_verifies`: writes 3 signed events, reopens file, confirms `last_chain_link` returns `(seq=3, hash3)`, appends event 4, verifies entire JSONL offline with `verify_jsonl_file`.
  - `verify_detects_tampered_field_deleted_event_and_wrong_pubkey`.
  - `verify_allows_unsealed_pending_before_signed_chain`.
  - `composite_all_must_succeed_fails_when_one_sink_fails`.
  - `composite_at_least_one_succeeds_when_secondary_sink_fails`.
  - `composite_writes_identical_event_hash_and_signature_to_all_sinks`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p strongbox-audit`
  - Expected: FAIL.

- [ ] **Step 3: Implement `json_file.rs`, `stdout.rs`, `postgres.rs`, `composite.rs`, `verify.rs`, and `lib.rs`**
  - Use `tokio::sync::Mutex` around `std::fs::File` writes inside `JsonFileAuditSink` (with `sync_data()` when `fsync == true`).
  - Ensure `CompositeAuditSink` passes the exact `&AuditEvent` unchanged to every sink.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p strongbox-audit && cargo clippy -p strongbox-audit --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.toml Cargo.lock crates/strongbox-audit
  git commit -m "feat(audit): add JSONL, stdout, Postgres, composite sinks and Ed25519 verifier"
  ```

---

### Task 6: `strongbox-auth` (`PolicyEngine`, `TokenAuthenticator`, `OidcAuthenticator`, `MtlsAuthenticator`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-auth"`, `jsonwebtoken`, `reqwest`)
- Create: `crates/strongbox-auth/Cargo.toml`
- Create: `crates/strongbox-auth/src/lib.rs`
- Create: `crates/strongbox-auth/src/policy.rs`
- Create: `crates/strongbox-auth/src/token.rs`
- Create: `crates/strongbox-auth/src/oidc.rs`
- Create: `crates/strongbox-auth/src/mtls.rs`
- Create: `crates/strongbox-auth/src/composite.rs`

**Interfaces:**
- Consumes: `strongbox_core::{Authenticator, AuthRequest, AuthMethod, Principal, Effect, Action, Policy, PolicyRule, StorageBackend, Clock, CoreError}`, `strongbox_crypto::kdf::hash_token`.
- Produces:
  - `policy::PolicyEngine`:
    - `matches_pattern(pattern: &str, key_spec_name: &str) -> bool` (exact match, trailing-`*` prefix glob like `"payments-*"`, or `"*"`).
    - `principal_can_access_namespace(principal: &Principal, namespace_id: Uuid, namespace_name: &str) -> bool` (checks `namespace_scope == Some(namespace_id)` or `allowed_namespaces` containing `namespace_name` or `"*"`).
    - `evaluate(principal: &Principal, namespace: &Namespace, policies: &[Policy], key_spec_name: &str, action: Action) -> Result<(), CoreError>` (namespace check -> collect matching rules -> any `Deny` denies -> any `Allow` allows -> default deny).
    - `validate_token_delegation(caller_policies: &[Policy], target_namespace_id: Uuid, attached_policies: &[Policy]) -> Result<(), CoreError>` *(implements Decision 3A: caller may attach any existing non-`SystemAdmin` policy belonging to `target_namespace_id`; rejects `SystemAdmin` policies and cross-namespace policies)*.
  - `token::generate_token_string() -> SecretBytes` (`"sbx_tok_" + base64url_no_pad(32 random bytes)`), `token::TokenAuthenticator::new(storage: Arc<dyn StorageBackend>, token_hash_key: SecretBytes, clock: Arc<dyn Clock>) -> Self` (strictly uncached lookup against `StorageBackend`).
  - `oidc::OidcIssuerConfig { issuer, audience, jwks_url, role_claim, allowed_namespaces: Vec<String>, default_roles: Vec<String>, jwks_refresh_secs: u64 }`, `OidcAuthenticator::new(configs: Vec<OidcIssuerConfig>, clock: Arc<dyn Clock>) -> Self` + `with_static_jwks(configs, static_jwks_map, clock)` for deterministic offline unit tests (`RS256`, `ES256`, `EdDSA` only; rejects `HS*`/`none`).
  - `mtls::MtlsRule { match_type: MtlsMatchType (SpiffeUri | DnsSan | CommonName), pattern: String, allowed_namespaces: Vec<String>, roles: Vec<String> }`, `MtlsAuthenticator::new(rules: Vec<MtlsRule>) -> Self`.
  - `composite::CompositeAuthenticator::new(auths: Vec<Arc<dyn Authenticator>>) -> Self`.

- [ ] **Step 1: Write failing tests**
  - `policy_matrix_encrypt_cannot_decrypt_or_rewrap`.
  - `policy_deny_overrides_allow_and_default_is_deny`.
  - `policy_prefix_glob_matches_payments_star`.
  - `policy_cross_namespace_denied_even_with_matching_role_name`.
  - `token_admin_delegation_allows_namespace_encrypt_policy_and_rejects_system_admin_or_other_ns` *(Decision 3A)*.
  - `token_auth_validates_live_rejects_expired_and_immediately_rejects_revoked`.
  - `mtls_auth_maps_spiffe_uri_dns_and_cn_and_rejects_unknown`.
  - `oidc_auth_validates_eddsa_es256_rs256_rejects_bad_aud_expired_and_alg_none`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p strongbox-auth`
  - Expected: FAIL.

- [ ] **Step 3: Implement `policy.rs`, `token.rs`, `oidc.rs`, `mtls.rs`, `composite.rs`, and `lib.rs`**
  - `OidcAuthenticator`: cache JWKS in `RwLock<HashMap<String, JwkSet>>` with refresh timestamp; never trust `alg` header blindly (allowlist `RS256`, `ES256`, `EdDSA` only); validate `iss`, `aud`, `exp`, `nbf`.
  - `TokenAuthenticator`: check prefix `sbx_tok_`, compute HMAC-SHA-256 via `hash_token`, query `storage.get_token_by_hash`, check `revoked_at.is_none()` and `expires_at > clock.now()`, load policy IDs to populate `roles` (`"policy:<policy_id>"` so `PolicyEngine` evaluates bound policies uniformly).

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p strongbox-auth && cargo clippy -p strongbox-auth --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.toml Cargo.lock crates/strongbox-auth
  git commit -m "feat(auth): add PolicyEngine, Token, OIDC/JWT, and mTLS authenticators"
  ```

---

### Task 7: `strongbox-service` (Orchestration, Cache, Audit Chain, Rotation Scheduler, `VaultService`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-service"`)
- Create: `crates/strongbox-service/Cargo.toml`
- Create: `crates/strongbox-service/src/lib.rs`
- Create: `crates/strongbox-service/src/config.rs`
- Create: `crates/strongbox-service/src/cache.rs`
- Create: `crates/strongbox-service/src/audit_chain.rs`
- Create: `crates/strongbox-service/src/scheduler.rs`
- Create: `crates/strongbox-service/src/service.rs`

**Interfaces:**
- Consumes: `strongbox-core`, `strongbox-crypto`, `strongbox-auth` (for `PolicyEngine`, `TokenAuthenticator`, `CompositeAuthenticator`). ZERO dependency on `sqlx`, `axum`, or `tonic`.
- Produces:
  - `ServiceConfig` (`node_id`, `server_max_payload_bytes: 1_048_576`, `max_batch_size: 256`, `token_max_ttl_secs: 86_400`, `bootstrap_token_ttl_secs: 3_600`, `min_deletion_grace_secs: 86_400`, `max_deletion_grace_secs: 7_776_000`, `default_deletion_grace_secs: 604_800`, `min_rotation_interval_secs: 3_600`, `cache_ttl_secs: 30`, `cache_max_entries: 10_000`, `scheduler_poll_secs: 30`, `enable_scheduler: bool`).
  - `KeyCache`: bounded TTL cache for `Namespace`, `KeySpec`, `Policy`, unwrapped `NS_KEK` (`SecretBytes`), and unwrapped `DEK_v` (`SecretBytes`). Methods: `invalidate_key_spec`, `invalidate_namespace_policies`, `invalidate_namespace`, `clear_and_zeroize`.
  - `AuditChainCoordinator`: holds `(node_id, boot_id, seq, prev_hash)` behind `tokio::sync::Mutex`; when `AuditKeypair` is attached (post-unseal), hashes + signs events before calling `AuditSink::record`; while `Sealed`/`Uninitialized`, emits `ChainStatus::UnsealedPending` with `signature: None`.
  - `RotationScheduler`: `tick_once(&self) -> Result<usize, CoreError>` (exposed publicly for deterministic `MockClock` tests) + `run_purges_once(&self) -> Result<usize, CoreError>` + `spawn(self, shutdown: CancellationToken)`.
  - `VaultService`:
    - `new(...) -> Self`, `start_background_tasks(&self) -> JoinHandle<()>` (invalidation listener with `FullFlush` on reconnect + optional `RotationScheduler`).
    - System Plane: `health()`, `seal_status()`, `audit_pubkey()`, `init(req)`, `unseal(share)`, `seal(principal, meta)` (**fail-safe**: always zeroizes `RK`, `KeyCache`, `TokenHashKey`, `AuditKeypair` and transitions to `Sealed` even if `AuditSink` fails!).
    - Control Plane: `create_namespace`, `list_namespaces`, `get_namespace`, `create_key_spec`, `get_key_spec`, `list_key_specs`, `update_key_spec_policy`, `rotate_key_spec`, `schedule_key_deletion`, `cancel_key_deletion`, `purge_old_versions`, `create_policy`, `get_policy`, `list_policies`, `delete_policy`, `bind_policy`, `unbind_policy`, `create_token`, `revoke_token`, `list_tokens`, `query_audit`.
    - Data Plane: `encrypt`, `decrypt` (accepts optional `key_version: Option<u32>`), `rewrap` (preserves `usage`: checks `Rewrap` for `Direct`, `RewrapDataKey` for `DataKey`; optional `key_version`), `batch_encrypt`, `batch_decrypt`, `batch_rewrap` (per-item results/errors, authz checked once up front, batch audited), `generate_data_key` (`DataKey` domain, optional `return_plaintext`), `decrypt_data_key` (`DataKey` domain).
    - Request metadata struct `RequestContext { principal: Principal, request_id: String, client_addr: Option<String> }`.

- [ ] **Step 1: Write failing tests in `crates/strongbox-service/tests/service_tests.rs`**
  - Uses `InMemoryStorage`, `ShamirSeal`, `CipherRegistry::new_default()`, `MockClock`, and a controllable `FaultableAuditSink`.
  - `full_lifecycle_init_unseal_encrypt_decrypt_rewrap_datakey_seal`
  - `sealed_and_uninitialized_reject_all_data_and_control_ops`
  - `fail_closed_audit_returns_audit_unavailable_and_leaks_no_data` (flips `FaultableAuditSink` to fail -> `encrypt` and `decrypt` return `CoreError::AuditUnavailable`!)
  - `emergency_seal_succeeds_and_zeroizes_even_when_audit_sink_down`
  - `payload_boundary_zero_exact_and_plus_one` *(Review Focus #1)*
  - `min_rotation_interval_enforced_at_creation` *(Review Focus #5)*
  - `mock_clock_scheduled_rotation_advances_version_and_rewraps`
  - `concurrent_scheduler_ticks_rotate_exactly_once` *(Review Focus #3)*
  - `min_decryption_version_and_purge_old_versions_block_old_ciphertexts`
  - `soft_delete_grace_period_cancel_and_purge_after_expiry`
  - `datakey_usage_enforced_decrypt_cannot_unwrap_datakey_and_rewrap_checks_rewrap_datakey`
  - `batch_partial_failure_succeeds_valid_items_and_reports_per_item_error`
  - `cache_miss_on_newer_key_version_fetches_from_storage`
  - `rbac_cross_namespace_and_token_admin_delegation`
  - `require_aad_enforced_and_aad_sha256_logged_without_raw_aad`

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p strongbox-service`
  - Expected: FAIL.

- [ ] **Step 3: Implement `config.rs`, `cache.rs`, `audit_chain.rs`, `scheduler.rs`, `service.rs`, and `lib.rs`**
  - On `init`: creates `Seal` (Shamir), persists `SealMetadata`, creates `"default"` namespace, creates `"system-admin"` policy with `[Allow, "*", [SystemAdmin, NamespaceAdmin, PolicyAdmin, TokenAdmin, AuditRead, ...]]`, issues bootstrap `ServiceTokenRecord` (`bootstrap_token_ttl_secs`), initializes `AuditChainCoordinator` with `AuditKeypair`, immediately seals or unseals? Per spec: `init` initializes the root key and returns Shamir shares + bootstrap token ONCE; node starts `Sealed` until operators submit `T` unseal shares (standard Vault semantics — confirm `init` zeros temporary `RK` before returning unless auto-unsealed, and emits `UnsealedPending` audit events for `init` and each `unseal` share until `unseal_complete` anchors the signed Ed25519 chain!).
  - On `decrypt`/`rewrap`: delegate header parsing to `CipherEngine::inspect_ciphertext`; if `Some(meta)` and caller supplied `Some(explicit_ver)` where `explicit_ver != meta.version`, return `CoreError::InvalidInput("key_version mismatch")`; if `None` (future FPE), require `explicit_ver.is_some()`.
  - Validate `key_spec.allowed_ops` against requested operation (`Encrypt`, `Decrypt`, `Rewrap`, `Envelope`).
  - Always invoke `audit_chain.record(...)` BEFORE returning `Ok(result)` on every non-`seal` operation.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p strongbox-service && cargo clippy -p strongbox-service --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.toml Cargo.lock crates/strongbox-service
  git commit -m "feat(service): add VaultService, KeyCache, Ed25519 audit chain, and RotationScheduler"
  ```

---

### Task 8: `strongbox-api` (REST + gRPC + `rustls` TLS/mTLS + Dual E2E Suite)

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongbox-api"`, `axum`, `tower`, `tower-http`, `tonic`, `prost`, `prost-types`, `tonic-build`, `protoc-bin-vendored`, `rustls`, `tokio-rustls`, `axum-server`, `x509-parser`, `rustls-pemfile`)
- Create: `proto/strongbox/v1/strongbox.proto`
- Create: `crates/strongbox-api/Cargo.toml`
- Create: `crates/strongbox-api/build.rs`
- Create: `crates/strongbox-api/src/lib.rs`
- Create: `crates/strongbox-api/src/error.rs`
- Create: `crates/strongbox-api/src/tls.rs`
- Create: `crates/strongbox-api/src/rest.rs`
- Create: `crates/strongbox-api/src/grpc.rs`
- Create: `crates/strongbox-api/tests/e2e.rs`

**Interfaces:**
- Consumes: `strongbox-core`, `strongbox-service::VaultService`, `strongbox-auth::CompositeAuthenticator`, `strongbox-crypto::envelope`.
- Produces:
  - `proto/strongbox/v1/strongbox.proto`: `package strongbox.v1;` defining `VaultService` RPCs mirroring every endpoint in Spec Section 10 (System: `Health`, `SealStatus`, `AuditPubkey`, `Init`, `Unseal`, `Seal`; Control: Namespace, KeySpec, Policy, Binding, Token, `QueryAudit`; Data: `Encrypt`, `Decrypt` (with `optional uint32 key_version`), `Rewrap` (with `optional uint32 key_version`), `BatchEncrypt`, `BatchDecrypt`, `BatchRewrap`, `GenerateDataKey`, `DecryptDataKey`).
  - `build.rs`: sets `env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?)` before `tonic_build::configure().compile_protos(&["../../proto/strongbox/v1/strongbox.proto"], &["../../proto"])`.
  - `rest::RestConfig { cors_allowed_origins: Vec<String>, max_body_bytes: usize, max_concurrency: usize }`.
  - `rest::build_router(service: Arc<VaultService>, authenticator: Arc<dyn Authenticator>, config: RestConfig) -> Router` implementing every route from Spec Section 10:
    - `GET /v1/sys/health`, `GET /v1/sys/seal-status`, `GET /v1/sys/audit-pubkey`, `POST /v1/sys/init`, `POST /v1/sys/unseal`, `POST /v1/sys/seal`
    - `POST/GET /v1/namespaces`, `GET /v1/namespaces/{ns}`
    - `POST/GET /v1/namespaces/{ns}/keys`, `GET/PATCH /v1/namespaces/{ns}/keys/{key}`, `POST /v1/namespaces/{ns}/keys/{key}/rotate`, `POST /v1/namespaces/{ns}/keys/{key}/delete`, `POST /v1/namespaces/{ns}/keys/{key}/cancel-delete`, `POST /v1/namespaces/{ns}/keys/{key}/purge-versions`
    - `POST/GET /v1/namespaces/{ns}/policies`, `GET/DELETE /v1/namespaces/{ns}/policies/{name}`, `POST /v1/namespaces/{ns}/policies/{name}/bindings`, `DELETE /v1/namespaces/{ns}/policies/{name}/bindings/{id}`
    - `POST/GET /v1/namespaces/{ns}/tokens`, `DELETE /v1/namespaces/{ns}/tokens/{id}`
    - `GET /v1/namespaces/{ns}/audit`
    - `POST /v1/namespaces/{ns}/keys/{key}/{encrypt,decrypt,rewrap,batch-encrypt,batch-decrypt,batch-rewrap,datakey,datakey/decrypt}`
  - `grpc::StrongboxGrpcService::new(service: Arc<VaultService>, authenticator: Arc<dyn Authenticator>) -> Self` implementing `VaultServiceServer<Self>`.
  - `tls::TlsConfig { cert_path, key_path, client_ca_path: Option<PathBuf>, require_client_cert: bool }`, `tls::build_server_config(cfg: &TlsConfig) -> Result<rustls::ServerConfig, CoreError>`, `tls::extract_peer_identities(der_certs: &[CertificateDer<'_>]) -> PeerIdentities`.
  - `error::to_http_response(err: CoreError) -> Response` and `error::to_tonic_status(err: CoreError) -> tonic::Status` (consistent mapping: `Unauthenticated` -> 401/`UNAUTHENTICATED`, `PermissionDenied` -> 403/`PERMISSION_DENIED`, `NotFound` -> 404/`NOT_FOUND`, `AlreadyExists`/`Conflict`/`AlreadyInitialized` -> 409/`ALREADY_EXISTS`, `InvalidInput`/`PayloadTooLarge`/`BatchTooLarge`/`AadRequired`/`KeyVersionTooOld` -> 400/`INVALID_ARGUMENT`, `AuditUnavailable`/`Sealed`/`Uninitialized` -> 503/`UNAVAILABLE`, never leaking internal secrets).

- [ ] **Step 1: Write `proto/strongbox/v1/strongbox.proto` and `crates/strongbox-api/build.rs`**
  - Verify `protoc-bin-vendored` compiles cleanly on macOS arm64.

- [ ] **Step 2: Write failing dual-transport E2E tests in `crates/strongbox-api/tests/e2e.rs`**
  - Runs the full lifecycle (`init -> unseal(3/5) -> health 200 -> audit-pubkey -> create ns -> create key spec -> create policy & scoped token -> encrypt -> decrypt -> rewrap -> batch_encrypt/decrypt/rewrap -> generate_data_key -> decrypt_data_key -> rotate -> seal`) over **both** REST (`axum` on ephemeral port) and gRPC (`tonic` on ephemeral port).
  - Includes malformed REST `sbx:v1:!!!bad!!!` ciphertext returning HTTP `400` with no panic *(Review Focus #4)*.
  - Includes CORS preflight test confirming configured origin is allowed and unlisted origin is rejected.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `cargo test -p strongbox-api`
  - Expected: FAIL.

- [ ] **Step 4: Implement `error.rs`, `tls.rs`, `rest.rs`, `grpc.rs`, and `lib.rs`**
  - REST uses `sbx:v1:<base64url-no-pad>` strings for ciphertexts and standard base64 for plaintext/AAD bytes; gRPC uses raw binary `bytes`.
  - Both extract `Authorization: Bearer <token>` and optional TLS peer cert identities (via `axum` request extensions / `tonic::Request::peer_certs()`).
  - REST attaches `RequestBodyLimitLayer`, `ConcurrencyLimitLayer`, and `CorsLayer` (strict allowlist; never wildcard `*` with credentials).

- [ ] **Step 5: Run tests to verify pass**
  - Run: `cargo test -p strongbox-api && cargo clippy -p strongbox-api --all-targets -- -D warnings`
  - Expected: PASS.

- [ ] **Step 6: Commit**
  ```bash
  git add Cargo.toml Cargo.lock proto crates/strongbox-api
  git commit -m "feat(api): add dual Axum REST and Tonic gRPC adapters with TLS/mTLS and E2E tests"
  ```

---

### Task 9: `strongboxd`, `strongbox-cli`, Config, Docs & Live Smoke Test

**Files:**
- Modify: `Cargo.toml` (add `"crates/strongboxd"`, `"crates/strongbox-cli"`, `toml`, `clap`)
- Create: `crates/strongboxd/Cargo.toml`
- Create: `crates/strongboxd/src/main.rs`
- Create: `crates/strongboxd/src/config.rs`
- Create: `crates/strongboxd/src/server.rs`
- Create: `crates/strongbox-cli/Cargo.toml`
- Create: `crates/strongbox-cli/src/main.rs`
- Create: `crates/strongbox-cli/src/client.rs`
- Create: `crates/strongbox-cli/src/commands.rs`
- Create: `config/strongbox.example.toml`
- Create: `README.md`

**Interfaces:**
- Consumes: all library crates (`strongbox-core`, `strongbox-crypto`, `strongbox-storage`, `strongbox-audit`, `strongbox-auth`, `strongbox-service`, `strongbox-api`).
- Produces:
  - `strongboxd`: `--config <path>` (plus `STRONGBOX_*` env overrides), `--insecure-allow-plaintext` flag (prints loud `WARN` and **refuses to start** with exit code != 0 if `auth.mtls` is enabled or TLS cert/key missing without the flag *(Review Focus #5)*). Loads persisted `SealMetadata` if initialized (starting `Sealed`), wires chosen `StorageBackend` (`memory` | `sqlite` | `postgres`), `AuditSink` (`json_file` | `stdout` | `postgres` | composite), `Authenticator` (`token` + static `oidc` + static `mtls`), starts REST + gRPC listeners (TLS 1.3 by default), installs `SIGINT`/`SIGTERM` handler calling `service.system_seal_on_shutdown()` to zeroize `RK` and caches before exit.
  - `strongbox-cli`: `--addr`, `--token` (or `STRONGBOX_TOKEN`), `--ca-cert`, `--client-cert`, `--client-key`, `--namespace` (default `"default"`). Subcommands: `init`, `unseal`, `seal`, `status`, `audit-pubkey`, `ns {create,list,get}`, `key {create,get,list,rotate,update,delete,cancel-delete,purge-versions}`, `policy {create,get,list,delete,bind,unbind}`, `token {create,list,revoke}`, `encrypt`, `decrypt`, `rewrap`, `datakey {generate,decrypt}`, `audit {query,verify --pubkey <b64> <file>}`.
  - `config/strongbox.example.toml` & `README.md`.

- [ ] **Step 1: Write failing config validation tests in `crates/strongboxd/src/config.rs`**
  - `insecure_plaintext_with_mtls_fails_fast` *(Review Focus #5)*
  - `missing_tls_certs_without_insecure_flag_fails_fast`
  - `example_config_toml_parses_cleanly`

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p strongboxd`
  - Expected: FAIL.

- [ ] **Step 3: Implement `strongboxd`, `strongbox-cli`, `config/strongbox.example.toml`, and `README.md`**
  - Keep CLI secrets safe: never log tokens/shares/plaintexts; read shares/plaintexts from stdin or flags cleanly.
  - `audit verify` runs 100% offline using `strongbox_audit::verify::verify_jsonl_file`.

- [ ] **Step 4: Run full workspace verification + live daemon/CLI smoke test**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Smoke test: build `strongboxd` & `strongbox-cli`, start `strongboxd` with `--insecure-allow-plaintext` on ephemeral local ports backed by a temp SQLite DB + temp JSONL audit log, run `strongbox-cli init` -> `unseal` (3 shares) -> `status` -> `key create` -> `encrypt` -> `decrypt` -> `audit-pubkey` -> `audit verify` offline -> `seal` -> clean shutdown; remove temp files.
  - Expected: ALL tests, clippy, and smoke test PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.toml Cargo.lock config README.md crates/strongboxd crates/strongbox-cli
  git commit -m "feat(bin): add strongboxd server, strongbox-cli, example config, and README"
  ```
