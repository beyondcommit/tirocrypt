# Strongbox — Enterprise Encrypt/Decrypt-as-a-Service Design Specification

**Date:** 2026-12-19
**Status:** Ready for Approval (builder-reviewed)
**Language / Toolchain:** Rust (Cargo multi-crate workspace)

---

## 1. Intent & The Why

Enterprises need strong, centralized encryption for sensitive data (PII, payment tokens, secrets, files) with strict access boundaries and automatic key rotation. Today, teams typically rely on cloud KMS offerings (AWS KMS, GCP KMS) or HashiCorp Vault Enterprise — which carry two major downsides:

1. **High ongoing cost** — per-request API charges explode at high TPS (e.g., encrypting millions of database columns), and enterprise features like multi-tenant namespaces and HSM auto-unseal sit behind expensive licenses.
2. **Cloud vendor lock-in** — tying application encryption to a single cloud provider complicates hybrid, on-prem, sovereign, and multi-cloud architectures.

**Strongbox** is a self-hosted, cloud-independent, enterprise-grade Encrypt/Decrypt-as-a-Service written in Rust. It prioritizes cryptographic rigor, memory safety, strict zero-trust boundaries, and a modular codebase built to be audited, tested, maintained, and extended — specifically preparing for **Format-Preserving Encryption (FPE)** and **PKCS#11 HSM / TPM auto-unseal** as clean future extensions.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Cloud-independent & self-hosted:** Runs on bare metal, VMs, or Kubernetes in any cloud or on-prem environment with zero cloud-provider dependencies.
- **Enterprise-grade security:** Zero plaintext keys on disk, memory-zeroized key handling, hardened key-committing AEAD cryptography, strict deny-by-default per-key-spec permissions (`encrypt` vs `decrypt` vs `rewrap` vs `admin`), first-class tenant namespaces, and fail-closed tamper-evident audit logging.
- **Scheduled & safe key rotation:** Automatic per-key-spec rotation on a configurable schedule, HA-safe across multiple nodes, with `rewrap` support and `min_decryption_version` enforcement.
- **High-throughput enterprise workloads:** Bounded direct encryption, batch endpoints to eliminate per-field network overhead, and envelope encryption (`generate_data_key` / `decrypt_data_key`) for large files.
- **Dual API transport:** Both HTTP/REST (JSON) and gRPC (Protobuf) over TLS/mTLS backed by a single transport-agnostic service core, plus an ops CLI.
- **Clean, extendable, testable architecture:** Strict hexagonal Cargo workspace where cryptography and domain logic have zero I/O dependencies, making future additions (`strongbox-fpe`, `strongbox-seal-pkcs11`) pure plug-in crates.

### Non-Goals (v1 — Core Vault Service)
- **Web Admin Portal (Project 2):** Planned as a dedicated companion project built on top of Strongbox's v1 REST API (see Section 10 for portal-ready API endpoints such as audit querying, public-key export, and strict CORS support).
- **Format-Preserving Encryption (FPE) implementation:** Explicitly deferred to a follow-up phase, *but* v1 must define the exact `CipherEngine` / `KeySpec` / transport extension seams (including optional `key_version` on decrypt/rewrap) so FPE (e.g., NIST SP 800-38G FF1) drops in cleanly without refactoring storage, auth, rotation, or transport layers.
- **PKCS#11 HSM / TPM auto-unseal driver implementation:** Deferred to a follow-up crate (`strongbox-seal-pkcs11`), *but* v1 must define and exercise the `Seal` trait boundary with the built-in Shamir seal.
- **General-purpose secret storage (KV store), dynamic DB credentials, or PKI/CA engine:** Strongbox focuses strictly on Encryption-as-a-Service (Transit/KMS semantics), not replicating every Vault secrets engine.
- **Formal FIPS 140-3 module certification in v1:** Uses NIST-aligned primitives by default in pure Rust; FIPS C-module bindings are out of scope for v1.
- **Multi-GB streaming encryption through the vault:** Large payloads use envelope encryption (`generate_data_key`), not streaming through Strongbox.
- **Built-in enterprise Identity Provider (IdP) or custom Raft consensus engine:** Relies on mTLS/OIDC (plus scoped short-lived internal service tokens) for auth and PostgreSQL for multi-node HA.

### Anti-Goals (Failure Conditions Even If Features "Work")
- **Plaintext keys or secrets on disk or in logs:** Any path that writes unwrapped root/KEK/DEK bytes to disk, env dumps, error messages, `Debug` output, or audit logs is a critical defect.
- **Silent audit bypass:** Returning plaintext or ciphertext when audit logging failed violates enterprise forensic requirements.
- **Silent single-click key destruction:** Permanently destroying a key spec without a grace period risks irreversible enterprise data loss.
- **Cryptographic/transport/DB coupling:** Importing `sqlx`, `axum`, or `tonic` inside core domain or cryptography crates undermines auditability and testability.

---

## 3. Architectural Approaches Considered

Three architectural styles were evaluated before writing this spec:

1. **Approach A — Modular Hexagonal Cargo Workspace (Multi-Crate Ports & Adapters) [SELECTED]**
   - Split into strict one-way crates: `strongbox-core` (domain + traits, zero I/O), `strongbox-crypto` (pure cryptography, zero I/O), `strongbox-service` (orchestration, rotation scheduler, RBAC, audit wrapper), adapter crates (`strongbox-storage`, `strongbox-auth`, `strongbox-audit`, `strongbox-api`), and binaries (`strongboxd`, `strongbox-cli`).
   - *Trade-offs:* Small upfront `Cargo.toml`/DTO boilerplate, in exchange for compile-time architectural boundaries, isolated cryptographic auditing, fast deterministic unit testing with fake clocks/storage, and plug-in extensibility for FPE and PKCS#11.
2. **Approach B — Single-Crate Layered Monolith (Feature-Gated Modules)**
   - One Rust crate with internal modules and Cargo feature flags.
   - *Trade-offs:* Less initial boilerplate, but relies on developer discipline instead of compiler boundaries; DB/HTTP dependencies tend to leak into core layers over time, and auditing crypto in isolation is harder.
3. **Approach C — Split Control-Plane and Data-Plane Microservices**
   - Separate `strongbox-control` and `strongbox-dataplane` services with an internal key-sync protocol.
   - *Trade-offs:* Tight network isolation between admin and data traffic, but high operational complexity, key-revocation sync lag, and higher deployment cost on day one. (Approach A can later toggle control-plane routes or the rotation scheduler per node via config without splitting the architecture upfront.)

**Decision:** **Approach A** was chosen by the user to maximize auditability, long-term maintainability, testability, and clean extensibility for FPE and HSM plugins.

---

## 4. Workspace & Crate Architecture

```text
strongbox/
├── Cargo.toml                  # Workspace root, shared dependency versions & lints
├── proto/                      # Canonical gRPC .proto definitions (strongbox/v1/*.proto)
└── crates/
    ├── strongbox-core/         # Domain models, SecretBytes, error types, port traits (ZERO I/O)
    ├── strongbox-crypto/       # Pure crypto: Shamir, HKDF hierarchy, AEAD engines, Ed25519 audit chain (ZERO I/O)
    ├── strongbox-service/      # VaultService, SealManager, RotationScheduler, PolicyEngine, KeyCache
    ├── strongbox-storage/      # StorageBackend impls: InMemory, SQLite, PostgreSQL (+ migrations)
    ├── strongbox-auth/         # Authenticator impls: mTLS, OIDC/JWT, ScopedToken
    ├── strongbox-audit/        # AuditSink impls: JsonFile, Stdout, Postgres, Composite (fail-closed)
    ├── strongbox-api/          # Thin Axum REST + Tonic gRPC adapters & TLS/mTLS server wiring
    ├── strongboxd/             # Server binary (config loading, wiring, graceful shutdown)
    └── strongbox-cli/          # Admin & ops CLI binary (init, unseal, key/policy/token/audit ops)
```

### Strict Dependency Rules
- `strongbox-core` depends ONLY on lightweight foundational crates (`serde`, `thiserror`, `zeroize`, `uuid`, `chrono`, `async-trait`). No crypto, DB, HTTP, or gRPC crates.
- `strongbox-crypto` depends ONLY on `strongbox-core` + vetted pure-Rust crypto crates (`aes-gcm`, `aes-gcm-siv`, `chacha20poly1305`, `ed25519-dalek`, `hkdf`, `hmac`, `sha2`, `rand_core`, `subtle`, `zeroize`). No async runtime, DB, or network crates.
- `strongbox-service` depends ONLY on `strongbox-core` (+ `strongbox-crypto` via traits/registry, `tokio` for sync/timers, `tracing`). It has ZERO dependency on `sqlx`, `axum`, or `tonic`.
- Adapter crates (`strongbox-storage`, `strongbox-auth`, `strongbox-audit`, `strongbox-api`) depend on `strongbox-core` (and `strongbox-api` depends on `strongbox-service`).
- Workspace enforces `#![forbid(unsafe_code)]` across all crates in v1.

---

## 5. Cryptographic Architecture & Key Hierarchy

### 5.1 Root of Trust & Pluggable `Seal`
All persistent cryptographic key material is encrypted before leaving Strongbox memory. The Root Key never touches disk in plaintext.

```rust
// Conceptual port trait in strongbox-core
#[async_trait]
pub trait Seal: Send + Sync {
    fn seal_type(&self) -> &'static str;
    async fn state(&self) -> SealState; // Uninitialized | Sealed | Unsealed
    async fn initialize(&self, config: SealInitConfig) -> Result<SealInitOutput, CoreError>;
    async fn submit_unseal_share(&self, share: SecretBytes) -> Result<UnsealProgress, CoreError>;
    async fn seal(&self) -> Result<(), CoreError>;
    async fn root_key(&self) -> Result<SecretBytes, CoreError>; // Fails if Sealed/Uninitialized
}
```

- **Built-in `ShamirSeal` (v1):**
  - On `init`: generates a 256-bit cryptographically random Root Key via OS CSPRNG (`OsRng`), splits it into `N` shares with threshold `T` (`1 <= T <= N <= 255`, recommended default `N=5, T=3`) using Shamir's Secret Sharing over $GF(2^8)$ (byte-wise Lagrange interpolation, constant-time field arithmetic).
  - Persists a **Seal Canary** in storage: a known constant encrypted under a canary subkey derived from the Root Key (`HKDF(root, "strongbox:v1:seal-canary")`), plus Shamir metadata (`shares`, `threshold`, share IDs/commitments). The Root Key itself is never stored.
  - On `unseal`: operators submit shares one at a time; shares are held in `ZeroizeOnDrop` memory until `T` distinct shares arrive. Once reconstructed, Strongbox verifies the Root Key against the Seal Canary. On mismatch, all pending shares are cleared and an error is returned. On match, the Root Key is held in memory (`ZeroizeOnDrop`) and pending shares are immediately zeroized.
  - On `seal` or graceful shutdown: Root Key, derived Namespace KEK cache, and DEK cache are immediately zeroized.
- **Future PKCS#11 HSM / TPM extension:** A future `strongbox-seal-pkcs11` crate implements `Seal` by wrapping the Root Key under an HSM-resident KEK on `init` and auto-unwrapping it on startup — with zero changes to `strongbox-service` or `strongbox-storage`.

### 5.2 Key Hierarchy & Domain Separation
Strongbox uses a strict 4-tier hierarchy with cryptographic domain separation at every level:

1. **Root Key (`RK`, 256-bit):** Exists only in unsealed node memory (never persisted).
2. **Namespace KEK (`NS_KEK`, 256-bit):** Deterministically derived in memory from `RK` via `HKDF-SHA-512`:
   - `NS_KEK = HKDF-SHA-512(IKM = RK, salt = namespace_id.as_bytes(), info = "strongbox:v1:ns-kek")`
   - Provides cryptographic isolation between namespaces in addition to RBAC isolation.
3. **Key Spec Version Key (`DEK_v`, 256-bit):** Independently generated via `OsRng` for each version `v` of a `KeySpec`.
   - Stored in `StorageBackend` **only wrapped** under `NS_KEK` using `AES-256-GCM` with a fresh 96-bit nonce and AAD = `"strongbox:v1:wrap-dek" || namespace_id || key_spec_id || version_be || algorithm_id`.
   - Binding `namespace_id`, `key_spec_id`, `version`, and `algorithm_id` into the wrap AAD prevents a compromised DB admin from transplanting a wrapped key row into another namespace, key spec, or version.
4. **Per-Message Derived Key (`K_enc`, `K_commit`):** Derived per encryption operation from `DEK_v` and a fresh 256-bit random salt.

Separate system subkeys derived from `RK`:
- **Audit Signing Keypair (Ed25519):** `AuditSeed = HKDF-SHA-512(IKM = RK, salt = b"strongbox-audit-ed25519", info = "strongbox:v1:audit-sign-key")` (32-byte Ed25519 private seed; signing key stays strictly in unsealed RAM, while the Ed25519 verifying public key can be exported for offline, forgery-proof audit verification).
- **Token Hash Key:** `HKDF-SHA-512(IKM = RK, salt = b"strongbox-token", info = "strongbox:v1:token-hmac")`

### 5.3 Multi-Algorithm `CipherEngine` & Hardened Default
Every `KeySpec` selects an immutable `CipherAlgorithm`. All v1 AEAD ciphers provide **256-bit symmetric strength** (Grover/post-quantum resistant), **per-message HKDF key derivation** (eliminating nonce-exhaustion volume limits), and **explicit key commitment** (preventing multi-key / invisible-salamander attacks):

| Algorithm Enum | Underlying Primitive | Nonce / Salt | Best For |
|---|---|---|---|
| `HkdfAes256Gcm` *(Default)* | HKDF-SHA-512 + AES-256-GCM + HMAC-SHA-256 commitment | 256-bit salt + 96-bit random nonce | Enterprise compliance (NIST primitives) + unlimited volume safety |
| `Aes256GcmSiv` | HKDF-SHA-512 + AES-256-GCM-SIV + HMAC-SHA-256 commitment | 256-bit salt + 96-bit random nonce | Nonce-misuse resistance + NIST AES-256 |
| `XChaCha20Poly1305` | HKDF-SHA-512 + XChaCha20-Poly1305 + HMAC-SHA-256 commitment | 256-bit salt + 192-bit random nonce | Pure software constant-time performance without AES-NI |
| *(Future Extension)* `FpeFf1` | NIST SP 800-38G FF1 (AES-256) | Tweak (from AAD/tweak field), configurable alphabet/radix | Credit cards, SSNs, account numbers |

#### Hardened Per-Message AEAD Construction
For any encryption under `(namespace_id, key_spec_id, version, algorithm, usage)` with `plaintext` and optional `caller_aad` (where `usage` is `0x01 = Direct` for `Encrypt`/`Decrypt`/`Rewrap` and `0x02 = DataKey` for `GenerateDataKey`/`DecryptDataKey`/`RewrapDataKey`):
1. Generate random 32-byte `salt` and algorithm-appropriate random `nonce` (`OsRng`).
2. Construct canonical domain context:
   `context = "strongbox:v1:cipher" || alg_id(u8) || usage(u8) || namespace_id(16B) || key_spec_id(16B) || version(u32 BE)`
3. Derive 64 bytes via `HKDF-SHA-512(IKM = DEK_v, salt = salt, info = context)` -> split into `K_enc` (32B) and `K_commit` (32B).
4. Compute `aad_digest = SHA-256(caller_aad)` (empty bytes if omitted).
5. Build AEAD associated data: `effective_aad = context || nonce || aad_digest`.
6. Encrypt `plaintext` with the algorithm's AEAD using `(K_enc, nonce, effective_aad)` -> `ciphertext_and_tag`.
7. Compute 32-byte key-commitment tag: `commit_tag = HMAC-SHA-256(K_commit, effective_aad || ciphertext_and_tag)`.
8. On decrypt: parse envelope, validate `usage` matches the called operation (cryptographically preventing a `Decrypt` principal from unwrapping a `DataKey` envelope and vice versa), derive `(K_enc, K_commit)`, verify `commit_tag` in constant time (`subtle::ConstantTimeEq`) *before* decrypting, then decrypt & verify AEAD tag. Zeroize `K_enc` and `K_commit` immediately on drop.

#### Self-Describing Ciphertext Envelope
- **Binary format** (used directly in gRPC; encoded as `sbx:v1:<base64url-no-pad>` in JSON/REST):
  `[format_version: u8 (0x01)][alg_id: u8][usage: u8][key_version: u32 BE][salt_len: u8][salt][nonce_len: u8][nonce][commit_tag: 32B][ciphertext_and_tag: remainder]`
- **Design rationale (Builder Call):** `namespace_id` and `key_spec_id` are intentionally **omitted** from the ciphertext envelope to avoid leaking key metadata in stored database columns, while still being cryptographically bound via HKDF `context` and `effective_aad` so a ciphertext cannot be decrypted under any other namespace or key spec. Including `usage` in the permanent header and HKDF context enforces cryptographic separation between direct ciphertexts and wrapped data keys.

#### FPE Extension Seam
`CipherEngine` owns ciphertext framing, parsing, and version inspection (`inspect_ciphertext` returns `Option<CiphertextMetadata { version, usage }>` — `Some` for self-describing AEAD envelopes, `None` for format-preserving ciphertexts without headers). It operates on a typed `CipherInput` / `CipherOutput` abstraction (carrying `payload`, `aad_or_tweak: Option<&[u8]>`, `usage`, `explicit_version: Option<u32>`, and `params: &AlgorithmParams`). `KeySpec` stores an extensible `AlgorithmParams` enum (`None` for AEAD; future `FpeFf1 { alphabet, radix, min_len, max_len }`). All v1 `Decrypt`, `Rewrap`, and `Batch*` transport schemas reserve an optional `key_version: Option<u32>` field (validated against the envelope header for AEAD; required for future FPE) so FPE drops into v1 endpoints with zero breaking transport changes.

---

## 6. Domain Model, Key Rotation & Lifecycle

### 6.1 Core Entities
- **Namespace:**
  - `id: Uuid` (UUIDv7), `name: String` (unique slug `[a-z0-9][a-z0-9-]{0,62}`, `"default"` created on init), `created_at: DateTime<Utc>`, `deleted_at: Option<DateTime<Utc>>`.
- **KeySpec:**
  - `id: Uuid` (UUIDv7), `namespace_id: Uuid`, `name: String` (unique per namespace, `[a-z0-9][a-z0-9-_]{0,127}`).
  - `algorithm: CipherAlgorithm`, `algorithm_params: AlgorithmParams`.
  - `allowed_ops: KeyUsageFlags` (defaults to all: `Encrypt | Decrypt | Rewrap | Envelope`; allows creating envelope-only or direct-only specs).
  - `current_version: u32` (starts at `1`).
  - `min_decryption_version: u32` (starts at `1`; ciphertexts encrypted with `version < min_decryption_version` are rejected on decrypt/rewrap).
  - `require_aad: bool` (default `false`; when `true`, encrypt/decrypt calls without AAD are rejected).
  - `max_payload_bytes: u32` (default `65_536` = 64 KiB; cannot exceed server hard cap, default `1_048_576` = 1 MiB).
  - `rotation_policy: RotationPolicy { auto_rotate: bool, interval_secs: Option<u64>, next_rotation_at: Option<DateTime<Utc>> }`. *(Minimum allowed interval: 3600s / 1 hour in production config, overridable for tests.)*
  - `state: KeyState` — `Active` | `DecryptOnly` | `Disabled` | `PendingDeletion { delete_after: DateTime<Utc> }`.
  - `created_at`, `updated_at`.
- **KeyVersion:**
  - `key_spec_id: Uuid`, `version: u32`, `wrapped_dek: Vec<u8>`, `wrap_nonce: Vec<u8>`, `state: VersionState` (`Active` | `DecryptOnly` | `Destroyed`), `created_at: DateTime<Utc>`.

### 6.2 Scheduled Key Rotation & Multi-Node HA Coordination
- A background `RotationScheduler` runs inside `strongbox-service` only while the vault is `Unsealed`, ticking on a configurable poll interval (default 30s) using an injected `Clock` trait (enabling deterministic millisecond unit tests).
- On each tick:
  1. Queries storage for `KeySpec` rows where `state = Active`, `auto_rotate = true`, and `next_rotation_at <= clock.now()`.
  2. For each candidate, executes an **atomic rotation transaction** via `StorageBackend`:
     - **PostgreSQL:** `BEGIN; SELECT ... FROM key_specs WHERE id = $1 AND next_rotation_at <= $2 FOR UPDATE SKIP LOCKED;` — ensures two HA nodes waking up simultaneously never double-rotate the same key spec.
     - **SQLite / InMemory:** serialized write transaction with the same `next_rotation_at <= now` re-check.
  3. Generates fresh 256-bit `DEK_{v+1}` via `OsRng`, wraps with `NS_KEK`, inserts `KeyVersion(v+1)`, updates `current_version = v+1` and `next_rotation_at = now + interval_secs`, commits, writes a fail-closed system audit event (`action = "key.auto_rotate"`), and refreshes the local key cache.
- **Cache Coherence & Near-Immediate Invalidation Across HA Nodes:**
  - Nodes cache `KeySpec` metadata, RBAC policies, and unwrapped `KeyVersion` DEKs in bounded zeroized in-memory caches backed by a 30s safety TTL.
  - **Near-immediate cross-node invalidation (PostgreSQL `LISTEN/NOTIFY`):** Every mutation transaction in `PostgresStorage` (key-spec state/policy/version updates, deletion scheduling, policy/binding changes, namespace changes) emits `NOTIFY strongbox_invalidation, '<event_json>'`. Each HA node subscribes via `StorageBackend::subscribe_invalidations()` to evict affected cache entries within milliseconds, and performs a **full cache flush** upon listener reconnect. (`InMemoryStorage` and `SqliteStorage` return a no-op stream.)
  - **Token revocation is strictly uncached:** `TokenAuthenticator` checks token hashes and `revoked_at`/`expires_at` directly against `StorageBackend` on each request so revocations take effect immediately across all nodes.
  - On `decrypt`/`rewrap`, if a ciphertext references a `key_version` newer than what's in the local node's cache, the node performs a single cache-miss fetch from `StorageBackend` so cross-node rotation is immediately transparent with zero failed decrypts.

### 6.3 Key Lifecycle & Safe Deletion
- **Soft-delete with grace period:** Calling `ScheduleDeletion` moves a `KeySpec` to `PendingDeletion { delete_after: now + grace_period }` (default grace period: 7 days, configurable min 24h, max 90d). While `PendingDeletion`, all crypto operations fail; an admin can call `CancelDeletion` to restore it to `Disabled` or `Active`.
- A background purge sweep (same HA-safe locking pattern) permanently erases wrapped `KeyVersion` material after `delete_after` passes and records a `key.purged` audit event.
- **Crypto-shredding old versions:** Updating `min_decryption_version` immediately prevents decryption of older versions; an explicit admin `PurgeOldVersions` action destroys wrapped key bytes for versions `< min_decryption_version`.

---

## 7. Authentication & Authorization

### 7.1 Pluggable `Authenticator` Pipeline
Every non-health/non-unseal request must authenticate to a `Principal`:
```rust
pub struct Principal {
    pub id: String,                  // e.g. "tok:<id>", "oidc:<iss>:<sub>", "mtls:<spiffe_id>"
    pub auth_method: AuthMethod,     // ScopedToken | OidcJwt | Mtls
    pub namespace_scope: Option<Uuid>, // Scoped tokens are locked to one namespace (or system)
    pub roles: Vec<String>,          // Roles/groups mapped from JWT claims, cert SANs, or token bindings
}
```
Three built-in authenticators behind the `Authenticator` trait:
1. **`MtlsAuthenticator` (Static startup config):** Extracts verified client X.509 certificate identity (SPIFFE URI SAN, DNS SAN, or Subject CN) from the TLS transport layer and matches it against static `strongboxd` config rules that explicitly bind each identity/pattern to allowed `namespace`(s) (or `"*"` only for cluster-level `SystemAdmin` operators) and `roles`.
2. **`OidcAuthenticator` (Static startup config):** Validates bearer JWTs (`RS256`, `ES256`, `EdDSA`) against statically configured issuer JWKS URLs (cached with background refresh), verifying `iss`, `aud`, `exp`, `nbf`, and extracting `sub`, configured role/group claims, and the issuer's statically bound `namespace`(s) (or `"*"` only for cluster-level `SystemAdmin` operators). Keeping OIDC/mTLS definitions in immutable startup config prevents role names from leaking across namespaces and prevents a compromised admin token from injecting a rogue IdP (while the `Authenticator` trait leaves room for optional dynamic DB-backed auth mounts later).
3. **`TokenAuthenticator` (Persisted, uncached lookup):** Validates Strongbox-issued short-lived service tokens (`sbx_tok_<base64url(32 random bytes)>`):
   - Tokens are hashed using `HMAC-SHA-256(TokenHashKey, raw_token)` and stored only as hashes with `expires_at` (required TTL; default max 24h, configurable), `revoked_at`, `namespace_id`, and `policy_ids`.
   - Raw token is returned **once** at creation time. Supports token rotation (issue replacement + revoke old) and immediate revocation.
   - On `init`, Strongbox creates a single short-lived bootstrap `SystemAdmin` token (returned once) so operators can create initial namespaces, key specs, RBAC policies/bindings, and scoped service tokens before revoking the bootstrap token.

### 7.2 Granular Per-Key-Spec Authorization (Deny-by-Default)
Policies live inside a `Namespace` (except `SystemAdmin` policies for seal/namespace management) and contain ordered rules:

```rust
pub struct PolicyRule {
    pub effect: Effect,              // Allow | Deny
    pub key_spec_pattern: String,    // Exact name ("pii-ssn"), prefix glob ("payments-*"), or "*"
    pub actions: Vec<Action>,        // Encrypt, Decrypt, Rewrap, GenerateDataKey, DecryptDataKey,
                                     // RewrapDataKey, KeyRead, KeyCreate, KeyUpdate, KeyRotate,
                                     // KeyDelete, PolicyAdmin, TokenAdmin, AuditRead,
                                     // NamespaceAdmin, SystemAdmin
}
```
- **Evaluation semantics:**
  1. Verify principal is bound to the target `Namespace` (OIDC/mTLS static config bindings and scoped token `namespace_id` strictly constrain which namespace(s) a principal may access; cross-namespace access is always denied unless explicitly `SystemAdmin` performing namespace management).
  2. Collect all policies bound to the principal's `id` or `roles` within that namespace.
  3. If **any** matching rule has `Effect::Deny` -> **DENY**.
  4. Else if **any** matching rule has `Effect::Allow` -> **ALLOW**.
  5. Else -> **DENY** (default deny).
- **`TokenAdmin` delegation rule:** A principal granted `TokenAdmin` in namespace `N` may attach any existing non-`SystemAdmin` policy belonging to namespace `N` when calling `CreateToken`. This supports dedicated CI/CD token brokers that mint scoped `Encrypt`/`Decrypt` tokens without holding `Encrypt`/`Decrypt` rights themselves. `TokenAdmin` can never attach `SystemAdmin` policies or policies from other namespaces, and every `CreateToken` event is audit-logged with caller, target token ID, attached policies, and TTL.
- Example: A checkout microservice receives `[Allow, "card-vault", [Encrypt]]`; a fraud/settlement service receives `[Allow, "card-vault", [Decrypt]]`; a nightly rotation job receives `[Allow, "card-vault", [Rewrap]]` — none of them can perform the others' actions.

---

## 8. Fail-Closed Tamper-Evident Audit Logging

- **Every** crypto operation, key-spec change, rotation, policy/token change, seal/unseal attempt, and auth/authz denial emits an `AuditEvent`.
- **Zero secret leakage:** `AuditEvent` records `event_id`, `node_id`, `boot_id`, `seq`, `timestamp`, `request_id`, `namespace_id`, `principal_id`, `auth_method`, `action`, `resource` (`key_spec`, `key_version`), `outcome` (`Success` | `Denied` | `Error`), `error_code`, `aad_sha256` (optional hash only), `client_addr`, `chain_status` (`Signed` | `UnsealedPending`), `prev_hash`, `event_hash`, and `signature` (`Option<String>`, Ed25519 base64). It **never** includes plaintext, ciphertext, raw AAD, keys, or tokens.
- **Per-Node Ed25519 Signed Hash Chains (Offline-Verifiable, HA-Friendly):**
  - Each `strongboxd` node owns its own monotonic sequence `(node_id, boot_id, seq)` inside `VaultService` / `AuditChainSigner` so HA nodes never contend on a global Postgres row lock during high-TPS encryption.
  - While `Unsealed`, `event_hash = SHA-256(prev_hash || canonical_event_json)` and `signature = Ed25519::sign(AuditSignKey, event_hash)` are computed *before* dispatching to `AuditSink` (so `CompositeAuditSink` writes identical signed events to every configured sink).
  - `JsonFileAuditSink` and `PostgresAuditSink` persist and resume chain continuity per `node_id` across restarts; `StdoutAuditSink` starts a fresh signed chain per `(node_id, boot_id)` from genesis hash `0x00..00`.
  - Operators retrieve the cluster's Ed25519 verifying public key via `GET /v1/sys/audit-pubkey` and run `strongbox-cli audit verify --pubkey <pubkey> <logfile>` completely offline with zero access to `RK` or Shamir shares and zero forgery risk.
- **Pre-Unseal & Emergency `seal` Semantics:**
  - Events emitted while `Uninitialized` or `Sealed` (e.g., `init`, `unseal` attempts) cannot be signed with `RK` and are emitted with `chain_status = UnsealedPending` and `signature = None`; the signed Ed25519 chain anchors at each node's `unseal_complete` event.
  - **Fail-Closed Enforcement:** For all normal data-plane and control-plane operations, `VaultService` invokes `AuditSink::record(&event)` **before** returning results to the transport adapter. If `AuditSink::record` returns an error, `VaultService` discards the operation result and returns `503 AuditUnavailable`.
  - **Fail-Safe Emergency Lockdown:** `POST /v1/sys/seal` is the single deliberate exception — even if `AuditSink` is unavailable, `seal` **always** immediately zeroizes `RK` and all caches and transitions the node to `Sealed` (logging the audit write failure loudly to `stderr` and flagging the response).
- **Built-in Sinks (`strongbox-audit`):** `JsonFileAuditSink` (append-only JSONL with `fsync` option), `StdoutAuditSink` (structured JSON for container log collectors), `PostgresAuditSink` (supports paginated audit queries for the CLI and upcoming Admin Portal), and `CompositeAuditSink` (configurable all-must-succeed or at-least-one-required mode).

---

## 9. Persistence & Storage Abstraction

`StorageBackend` is an async trait in `strongbox-core` with three implementations in `strongbox-storage`:
1. **`InMemoryStorage`** — Zero-setup, deterministic, used in unit tests and ephemeral dev mode.
2. **`SqliteStorage`** — Single-node persistent standalone deployment & fast integration tests (`sqlx` with WAL mode).
3. **`PostgresStorage`** — Production multi-node HA deployment (`sqlx` connection pool, embedded SQL migrations, `FOR UPDATE SKIP LOCKED` atomic rotation locking).

A **shared storage contract test suite** runs identical behavioral tests (CRUD, unique constraints, rotation lock race tests, token revocation, audit chain persistence) against all storage backends to guarantee parity.

---

## 10. API Surface (Dual REST + gRPC & CLI)

Both transports are thin adapters in `strongbox-api` calling the exact same `VaultService` methods and mapping `CoreError` consistently to HTTP status codes and gRPC `tonic::Code`s.

### Data Plane (Namespace-scoped)
- `Encrypt` — `POST /v1/namespaces/{ns}/keys/{key}/encrypt` | `VaultService.Encrypt`
  - Input: `plaintext` (base64 in REST / `bytes` in gRPC), optional `aad`.
  - Output: `ciphertext`, `key_version`.
- `Decrypt` — `POST /v1/namespaces/{ns}/keys/{key}/decrypt` | `VaultService.Decrypt`
  - Input: `ciphertext`, optional `aad`, optional `key_version` (validated against header for AEAD; reserved/required for future FPE).
  - Output: `plaintext`, `key_version`.
- `Rewrap` — `POST /v1/namespaces/{ns}/keys/{key}/rewrap` | `VaultService.Rewrap`
  - Input: `ciphertext`, optional `aad`, optional `key_version`. Preserves envelope `usage` (`Direct` checks `Rewrap`, `DataKey` checks `RewrapDataKey`). Decrypts under old version and re-encrypts under `current_version` inside Strongbox without exposing plaintext.
  - Output: `ciphertext`, `from_version`, `to_version`.
- `BatchEncrypt` / `BatchDecrypt` / `BatchRewrap` — Up to `max_batch_size` (default 256) items per request (with optional per-item `key_version` on decrypt/rewrap); returns per-item results or per-item error codes without failing valid items (while checking authz once up front and auditing the batch count & outcome).
- `GenerateDataKey` — `POST /v1/namespaces/{ns}/keys/{key}/datakey` | `VaultService.GenerateDataKey`
  - Input: `key_bits` (`256`, default `256`), optional `aad`, `return_plaintext: bool` (default `true`; `false` for `GenerateDataKeyWithoutPlaintext`).
  - Output: `plaintext_key` (optional, zeroized after response serialization), `wrapped_key` (Strongbox `DataKey`-domain ciphertext envelope), `key_version`.
- `DecryptDataKey` — `POST /v1/namespaces/{ns}/keys/{key}/datakey/decrypt` | `VaultService.DecryptDataKey`
  - Input: `wrapped_key`, optional `aad`.
  - Output: `plaintext_key`, `key_version`.

### Control Plane (Namespace-scoped)
- Namespaces: `Create`, `List`, `Get` (`SystemAdmin`).
- Key Specs: `Create`, `Get`, `List`, `UpdatePolicy` (rotation interval, `min_decryption_version`, `require_aad`, `state`), `Rotate` (manual immediate rotation), `ScheduleDeletion`, `CancelDeletion`, `PurgeOldVersions`.
- Policies & Bindings: `CreatePolicy`, `GetPolicy`, `ListPolicies`, `DeletePolicy`, `BindPolicy`, `UnbindPolicy`.
- Service Tokens: `CreateToken`, `RevokeToken`, `ListTokens` (metadata only, never hashes or raw tokens).
- Audit Logs: `GET /v1/namespaces/{ns}/audit` (paginated query filtered by action/key/time when a queryable sink like `PostgresAuditSink` is configured, gated by `AuditRead` — supports both CLI and the companion Admin Portal).

### System Plane
- `GET /v1/sys/health` (liveness/readiness: returns `200` if unsealed, `503` if sealed/uninitialized)
- `GET /v1/sys/seal-status` (returns initialized/sealed state, threshold, progress — no secrets)
- `GET /v1/sys/audit-pubkey` (returns the cluster's Ed25519 audit verification public key once unsealed — enables offline verification)
- `POST /v1/sys/init` (one-time cluster initialization -> returns Shamir shares + bootstrap token ONCE)
- `POST /v1/sys/unseal` (submit one Shamir share)
- `POST /v1/sys/seal` (authenticated `SystemAdmin` -> immediately seals node & zeroizes memory, fail-safe even if audit sink is down)

### Transport Security & Operations (`strongboxd` & `strongbox-cli`)
- **TLS / mTLS & CORS:** `rustls` (pure Rust TLS 1.3) for both `axum` REST and `tonic` gRPC listeners (configurable separate ports, e.g., `:8443` REST and `:8444` gRPC, with explicit dev-only `--insecure-allow-plaintext` flag that prints a loud startup warning and refuses to run if mTLS auth is enabled). Configurable strict CORS allowlist on REST endpoints to support the companion Admin Portal securely.
- **Rate & Size Protection:** Hard request body caps, `max_payload_bytes` per item, `max_batch_size`, and configurable concurrency limits.
- **`strongbox-cli`:** Ergonomic CLI (`init`, `unseal`, `seal`, `status`, `ns`, `key`, `policy`, `token`, `encrypt`, `decrypt`, `rewrap`, `datakey`, `audit verify`) communicating over HTTPS/mTLS.

---

## 11. Testing & Verification Strategy

1. **Cryptographic Verification (`strongbox-crypto`):**
   - Known-Answer Tests (KATs) for HKDF-SHA-512, AES-256-GCM, AES-256-GCM-SIV, XChaCha20-Poly1305, and Shamir Secret Sharing (threshold recovery, `< T` shares fail, corrupted share fails canary).
   - Adversarial unit tests: 1-bit flip in ciphertext/nonce/salt/commit-tag/header fails decrypt; wrong key version, wrong key spec, wrong namespace, or wrong AAD fails decrypt; key-commitment mismatch fails before decryption.
   - Property-based tests (`proptest`) for round-trip encryption/decryption and Shamir splitting across arbitrary thresholds and payloads.
2. **Service & Policy Verification (`strongbox-service`):**
   - Exhaustive RBAC matrix tests (`Encrypt`-only cannot `Decrypt` or `Rewrap`; `Deny` overrides `Allow`; cross-namespace denied).
   - Deterministic `MockClock` tests proving scheduled rotation advances versions on schedule, handles `min_decryption_version`, and honors soft-delete grace periods.
   - Fail-closed audit tests: injecting a failing `AuditSink` proves `Encrypt`/`Decrypt` returns `503` and leaks zero data.
   - Seal state machine tests: all data/control operations rejected while `Uninitialized` or `Sealed`; re-sealing clears caches.
3. **Storage Contract Tests (`strongbox-storage`):**
   - Shared test suite executed against `InMemoryStorage`, `SqliteStorage`, and (when `STRONGBOX_TEST_POSTGRES_URL` is set) `PostgresStorage`, including concurrent rotation lock contention tests.
4. **End-to-End Transport Tests (`strongbox-api`):**
   - Full lifecycle integration tests (`init -> unseal -> create namespace -> create key spec -> create policies/tokens -> encrypt/decrypt/rewrap/batch/datakey -> rotate -> seal`) exercised identically over **both** REST (`axum`) and gRPC (`tonic`).

---

## 12. Decisions Made by User vs. Builder Calls

### Explicitly Decided by User
- Self-hosted, cloud-independent, lower-cost enterprise Encrypt/Decrypt-as-a-Service in Rust, extendable to FPE later.
- Pluggable `Seal` (built-in Shamir in-memory + clean trait boundary for PKCS#11 HSM / TPM).
- Pluggable `Authenticator` (mTLS + OIDC/JWT + short-lived internal service tokens), with OIDC/mTLS configured via static startup config with explicit per-namespace bindings (`1B`).
- Multi-algorithm `CipherEngine` defaulting to hardened HKDF-derived AES-256-GCM, plus AES-256-GCM-SIV and XChaCha20-Poly1305, with FPE seam.
- Pluggable `StorageBackend` (PostgreSQL for HA + SQLite/in-memory for standalone & tests), with near-immediate HA invalidation via Postgres `LISTEN/NOTIFY` and uncached token checks (`2A`).
- Operations: Direct bounded `encrypt`/`decrypt`/`rewrap`, `batch_*`, and Envelope (`generate_data_key`/`decrypt_data_key`).
- First-class Namespaces with cryptographic KEK separation.
- `TokenAdmin` delegates any existing non-`SystemAdmin` policy inside its namespace (`3A`).
- Dual transport: both HTTP/REST and gRPC over a shared core.
- Architecture: Approach A (Modular Hexagonal Cargo Workspace).
- Companion Admin Portal (Web UI) requested alongside the core service.

### Proposed / Engineering Calls Made by Assistant (Flagged for Review)
- **Ed25519 per-node audit chains:** Switched from symmetric HMAC to Ed25519 derived from `RK`, exposing the public key at `GET /v1/sys/audit-pubkey` for offline, forgery-proof verification without touching `RK`/Shamir shares, and using per-node `(node_id, boot_id, seq)` chains so HA nodes don't serialize on a single DB lock.
- **Cryptographic `usage` separation in ciphertext envelopes:** Added a `usage` byte (`Direct` vs `DataKey`) to the binary header and HKDF context (plus `RewrapDataKey` action) so `Decrypt` and `DecryptDataKey` permissions are cryptographically enforced, not just policy-enforced.
- **FPE transport readiness in v1:** Delegated ciphertext framing/version inspection to `CipherEngine` and reserved an optional `key_version` field on v1 `Decrypt`/`Rewrap`/`Batch*` requests so FPE can drop in with zero breaking API changes.
- **Pre-unseal audit & fail-safe emergency `seal`:** Pre-unseal lifecycle events are recorded unsigned (`UnsealedPending`), while emergency `POST /v1/sys/seal` always zeroizes memory and locks down even if the audit sink is unreachable.
- **Key lifecycle & safety:** Separate `rewrap` and `admin` permissions, soft-delete grace period (default 7 days), `min_decryption_version` crypto-shredding, omitting `namespace_id`/`key_spec_id` from plaintext ciphertext headers, and `#![forbid(unsafe_code)]` across workspace crates in v1.

### Explicitly Left to the Builder
- Exact crate dependency versions compatible with Rust 1.100.1.
- Exact SQL DDL column types, index names, and migration filenames.
- Exact TOML configuration schema and environment variable overrides for `strongboxd`.
- Internal cache eviction data structure (e.g., bounded TTL map / LRU) and exact default batch/cache tuning constants.
- OpenAPI documentation generation details and CLI subcommand flag ergonomics.
