# TiroCrypt Auto-Unseal (PKCS#11 Helper, HTTP/KMS Wrapper & Shamir Recovery) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add pluggable auto-unseal to TiroCrypt using a native HTTP/KMS wrapper (`reqwest`, zero new crates) and an isolated PKCS#11 helper process (`crates/vault-pkcs11` → `tirocrypt-pkcs11` over a private `0600` Unix socket), while keeping mandatory `T`-of-`N` Shamir recovery shares, `#![forbid(unsafe_code)]`, and zero new external dependencies across all 9 existing core crates.

**Architecture:** `vault-core` adds the object-safe `RootKeyWrapper` port, `WrappedKeyBlob`, `SealMigrationTarget`, and optional `auto_seal_*` fields on `SealMetadata`. `vault-crypto` adds `AutoSeal<W>` composing `ShamirSeal` so `RK` is dual-wrapped under `SK_gen` (recovery) and `RootKeyWrapper` (auto-unseal with generation-bound AAD `"vault:v1:auto-seal-rk" || generation_be || seal_type`). `vault-storage` adds additive migration `0003_auto_unseal.sql` for SQLite and PostgreSQL. `vault-service` coordinates immediate post-`init` auto-unseal (with safe failure returning credentials), startup/retry `auto_unseal` (reloading latest metadata), emergency `seal` staying `Sealed`, `rekey` (409 on seal-type mismatch), and atomic CAS-guarded `migrate_seal`. `vault-server` implements `HttpKmsWrapper` (`generic` + `transit`) and `Pkcs11UdsWrapper` (pure-Rust `UnixStream`). `crates/vault-pkcs11` isolates `cryptoki` in its own OS process (`Dockerfile.pkcs11`, separate release archive).

**Tech Stack:** Existing 9 core crates (zero new crates, `time::OffsetDateTime`, `axum`, `tonic`, `reqwest`, `sqlx`, `rustls`, `zeroize`, `subtle`), isolated 10th crate `crates/vault-pkcs11` (`cryptoki`, `clap`, `serde`, `serde_json`, `base64`, `tokio`, `tracing`, `tracing-subscriber`, `zeroize`, `sha2`, `subtle`), React 19 Admin Portal, SoftHSM2 in Docker & GitHub Actions CI.

**Design Spec:** [docs/superpowers/specs/2026-12-20-auto-unseal-design.md](../specs/2026-12-20-auto-unseal-design.md)

---

## Global Constraints

1. **Zero new external crates in the 9 core crates:** `crates/vault-{core,crypto,storage,audit,auth,service,api,server,cli}/Cargo.toml` gain zero new external dependencies. Only the isolated 10th crate `crates/vault-pkcs11` is permitted to depend on `cryptoki`.
2. **`#![forbid(unsafe_code)]`** enforced across all 10 workspace crates (including `crates/vault-pkcs11`, using `cryptoki`'s safe Rust wrapper).
3. **Strict crate boundaries:** `vault-core` has zero crypto/DB/HTTP/gRPC deps; `vault-crypto` has zero async runtime/DB/network deps; `vault-service` has zero `sqlx`/`axum`/`tonic` deps.
4. **Timestamps & Protobuf:** Use `time::OffsetDateTime` everywhere (never `chrono`). Preserve all existing `proto/vault/v1/vault.proto` field numbers; append new fields only. Keep `scripts/check-openapi.py` green.
5. **Backward compatibility:** Additive `0003_auto_unseal.sql` migration (SQLite + Postgres); existing `shamir` rows and legacy `wrapped_rk: None` rows unseal identically.
6. **Secret hygiene:** Never log, emit, or format raw `RK`, Shamir shares, `wrapped_rk`, `auto_seal_ciphertext`, `canary_ciphertext`, bearer tokens, or HSM PINs in logs, errors, `Debug`, metrics, or audit `details`.

## Review Focus

1. **Write-only external wrapper on `init`:** `AutoSeal::initialize` verifies `wrapper.unwrap()` round-trip *before* returning/persisting metadata; if post-persist attach/audit fails in `VaultService::init`, it fails safe to `Sealed` AND still returns `Ok(InitResponse { ..., auto_unseal_warning: Some(...) })` so shares and bootstrap token are never lost.
2. **AAD binding across both PKCS#11 mechanisms:** `CKM_AES_GCM` passes generation/seal-type AAD in `GcmParams`; `CKM_AES_KEY_WRAP_PAD` wraps `SHA-256(aad)[32] || rk[32]` and verifies `SHA-256(aad)` in constant time (`subtle::ConstantTimeEq`).
3. **Key rotation allowlist & blast-radius control:** Both `HttpKmsWrapper` and `Pkcs11UdsWrapper`/`tirocrypt-pkcs11` restrict `unwrap` to `{active key_id} ∪ previous_key_ids` and validate Transit path segments against `^[a-zA-Z0-9._-]+$`.
4. **Emergency `seal` & outage fail-closed behavior:** Emergency `POST /v1/sys/seal` stays `Sealed`; startup/retry auto-unseal failure stays `Sealed` (never crash-loops); Shamir recovery shares always unseal even when HSM/KMS is down.
5. **Multi-node metadata freshness & mismatch guard:** `VaultService::auto_unseal` reloads latest `SealMetadata` from storage via `Seal::reload_metadata` while `Sealed`; `rekey` returns `409 CONFLICT` when `metadata.seal_type != configured [seal].type`.
6. **Socket security:** `tirocrypt-pkcs11` enforces `0700` parent directory and `0600` socket file; `Pkcs11UdsWrapper` verifies socket UID ownership and `mode & 0o077 == 0` before connecting; 64 KiB frame cap on both sides.

---

## Tasks

### Task 1: Core Ports/Types, `AutoSeal<W>`, & `0003_auto_unseal.sql` Storage Migration (`vault-core`, `vault-crypto`, `vault-storage`)
- Modify: `crates/vault-core/src/{types,ports}.rs`, `crates/vault-crypto/src/{lib,wrap,seal}.rs`, `crates/vault-crypto/src/auto_seal.rs` (new), `crates/vault-storage/src/{memory,sqlite,postgres}.rs`, `crates/vault-storage/migrations/{sqlite,postgres}/0003_auto_unseal.sql` (new)
- Tests: `crates/vault-crypto/tests/auto_seal_tests.rs` (or `crypto_integration.rs`), `crates/vault-storage/tests/contract.rs`
- [ ] Add `WrappedKeyBlob`, `SealMigrationTarget`, additive `SealMetadata.auto_seal_*` fields (with redacted `Debug` impl on `SealMetadata` if not already redacted!), `RootKeyWrapper` trait, and `Seal` default methods (`auto_unseal_enabled`, `auto_unseal`, `reload_metadata`, `prepare_seal_migration`, `commit_seal_migration`).
- [ ] Implement `wrap::auto_seal_aad(seal_type, generation)` and `AutoSeal<W>` composing `ShamirSeal` (dual-wrapping `RK`, `init` round-trip unwrap verification, `auto_unseal`, Shamir recovery fallback, `seal` staying sealed, `reload_metadata`, `rekey` w/ mismatch `Conflict`, `prepare_seal_migration`/`commit_seal_migration` preserving existing `SK_gen` at `generation + 1`).
- [ ] Add SQLite & PostgreSQL `0003_auto_unseal.sql` and update `memory`/`sqlite`/`postgres` `save_seal_metadata`, `get_seal_metadata`, `update_seal_metadata` (updating `seal_type` + `auto_seal_*` under CAS).
- [ ] Verify `cargo test --locked -p vault-core -p vault-crypto -p vault-storage && cargo clippy --locked --workspace --all-targets -- -D warnings`. Commit.

### Task 2: `VaultService` Auto-Unseal Lifecycle, Migration & Audit (`vault-service`)
- Modify: `crates/vault-service/src/service.rs`, `crates/vault-service/src/lib.rs`, `crates/vault-service/tests/service_tests.rs`
- [ ] Extract shared `attach_unsealed_runtime(&self, action: &str, details: Option<Value>)`.
- [ ] Add `auto_unseal_enabled: bool` to `SealStatusResponse` and `auto_unseal_warning: Option<String>` to `InitResponse`.
- [ ] Update `init()` for auto-seal: persist metadata + `sys.init` (`UnsealedPending`), then attempt `attach_unsealed_runtime("sys.auto_unseal_complete", ...)`; on post-persist attach/audit error, fail safe to `Sealed` and still return `Ok(InitResponse)` with `auto_unseal_warning`.
- [ ] Add `VaultService::auto_unseal(&self)` (reload metadata while `Sealed`, run `seal.auto_unseal()`, attach runtime, emit `sys.auto_unseal_complete` or `sys.auto_unseal_failed`).
- [ ] Add `VaultService::migrate_seal(&self, ctx, target, shares)` (`SystemAdmin`, `Unsealed`, CAS `update_seal_metadata`, `commit_seal_migration`, `sys.seal_migrate`).
- [ ] Enforce `409 CONFLICT` on `rekey` when persisted `seal_type` disagrees with configured `[seal].type`.
- [ ] Verify `cargo test --locked -p vault-service && cargo clippy --locked --workspace --all-targets -- -D warnings`. Commit.

### Task 3: REST, gRPC, Protobuf, OpenAPI 3.1, CLI & Portal (`vault-api`, `proto`, `docs/openapi.yaml`, `vault-cli`, `portal`)
- Modify: `crates/vault-api/src/{rest,grpc}.rs`, `crates/vault-api/tests/e2e.rs`, `proto/vault/v1/vault.proto`, `docs/openapi.yaml`, `crates/vault-cli/src/commands.rs`, `portal/src/api/{types,client}.ts`, `portal/src/pages/ClusterPage.tsx`, `portal/src/__tests__/ClusterPage.test.tsx`
- [ ] REST: `SealStatusBody.auto_unseal_enabled`, `InitResponseBody.auto_unseal_warning`, `POST /v1/sys/unseal/auto` (unauthenticated, `unseal_routes` rate limiter), `POST /v1/sys/seal/migrate` (authenticated `SystemAdmin`, `unseal_routes` rate limiter).
- [ ] Protobuf & gRPC: append `auto_unseal_enabled` on `SealStatusResponse`, `auto_unseal_warning` on `InitResponse`, add `AutoUnseal` and `MigrateSeal` RPCs (preserving existing field numbers!).
- [ ] Update `docs/openapi.yaml` and run `scripts/check-openapi.py` (or route-coverage check if Python packages absent).
- [ ] CLI: `tirocrypt-cli unseal --auto`; backward-compatible `tirocrypt-cli seal` (no subcommand still seals!) + `tirocrypt-cli seal migrate --target <auto|shamir> --share <b64>...`.
- [ ] Portal: Shamir Recovery Shares labeling when `auto_unseal_enabled`, **Retry Auto-Unseal** button when `Sealed` + `auto_unseal_enabled`, `auto_unseal_warning` banner after `init`, active `seal_type` display.
- [ ] Verify `cargo test --locked -p vault-api --lib && cargo test --locked -p vault-cli`, `cargo test --locked -p vault-api --test e2e` (`BypassSandbox: true`), `npm --prefix portal test && npm --prefix portal run build`. Commit.

### Task 4: Native HTTP/KMS Wrapper, PKCS#11 UDS Client & `tirocryptd` `[seal]` Wiring (`vault-server`)
- Create: `crates/vault-server/src/seal_http.rs`, `crates/vault-server/src/seal_pkcs11_uds.rs`
- Modify: `crates/vault-server/src/{main,config,server}.rs`, `config/tirocrypt.example.toml`
- [ ] Implement `HttpKmsWrapper` (`generic` + `transit` profiles, `https://` enforcement unless `allow_insecure_http`, custom CA / mTLS, reloadable `token_file` / `TIROCRYPT_SEAL_HTTP_TOKEN`, `previous_key_ids` allowlist + path-segment validation, 64 KiB cap, timeout, redacted `Debug`).
- [ ] Implement `Pkcs11UdsWrapper` (`UnixStream` + newline JSON, UID + `mode & 0o077 == 0` guard, 64 KiB cap, `previous_key_ids` allowlist, timeout, redacted `Debug`).
- [ ] Wire `[seal]` config section + `TIROCRYPT_SEAL_*` env overrides, reject `--dev` combined with external seal, instantiate `AutoSeal<W>` vs `ShamirSeal`, run bounded startup `auto_unseal` retries (fail-closed to `Sealed`, warn on persisted vs configured `seal_type` mismatch).
- [ ] Unit/loopback tests for `generic`, `transit`, `pkcs11_uds` (incl. permission rejection & allowlist rejection), and config validation.
- [ ] Verify `cargo test --locked -p vault-server` (loopback tests with `BypassSandbox: true`) + `clippy`. Commit.

### Task 5: Isolated `crates/vault-pkcs11` (`tirocrypt-pkcs11`), `Dockerfile.pkcs11`, CI & Docs
- Create: `crates/vault-pkcs11/{Cargo.toml,src/main.rs,src/protocol.rs,src/pkcs11.rs}`, `Dockerfile.pkcs11`
- Modify: `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `docs/guide.md`, `CHANGELOG.md`, `agent.md`
- [ ] Add `crates/vault-pkcs11` (`#![forbid(unsafe_code)]`, binary `tirocrypt-pkcs11`) depending on `cryptoki` (only crate in workspace allowed `cryptoki`!). Run `cargo update`/`cargo build -p vault-pkcs11` with `BypassSandbox: true` and verify `deny.toml` licenses.
- [ ] Implement `tirocrypt-pkcs11`: `--socket`, `--library`, `--slot-id`/`--token-label`, `--pin-file` / `TIROCRYPT_PKCS11_PIN` (zeroized, never CLI arg), `--key-label`, repeatable `--previous-key-label`, `--mechanism aes-gcm|aes-key-wrap-pad`, `0700` dir / `0600` socket enforcement, 64 KiB newline-JSON server, `CKM_AES_GCM` (`0x01 || iv[12] || ct_tag`) + `CKM_AES_KEY_WRAP_PAD` (`0x02 || rfc5649(SHA-256(aad) || rk)` with constant-time check).
- [ ] Create `Dockerfile.pkcs11`, update `.github/workflows/ci.yml` (per-manifest `cryptoki` allowlist solely for `crates/vault-pkcs11/Cargo.toml` + live `pkcs11-softhsm` CI job), update `.github/workflows/release.yml` (separate `tirocrypt-pkcs11` tarball + image), update `docs/guide.md`, `CHANGELOG.md`, and `agent.md`.
- [ ] Unit tests in `crates/vault-pkcs11`. Verify `cargo test --locked -p vault-pkcs11 && cargo clippy --locked --workspace --all-targets -- -D warnings`. Commit.

### Task 6: Real SoftHSM2 Docker E2E Verification, Final Whole-Branch Review & Branch Finish
- [ ] Build & run a real SoftHSM2 integration test inside Docker (`BypassSandbox: true`, Debian/Ubuntu with `softhsm2` installed, disposable token + 256-bit AES wrap key) exercising `tirocrypt-pkcs11` ↔ `tirocryptd` for **both** `aes-gcm` and `aes-key-wrap-pad`: `init` auto-unseal → restart auto-unseal → `seal` → Shamir recovery → `rekey` → encrypt/decrypt continuity → `migrate` (`pkcs11_uds` → `shamir` → `pkcs11_uds`) → stop helper → fail-closed `Sealed`.
- [ ] Run Final Whole-Branch Review (`main..HEAD`, `research`, `pro`) + ONE fix wave (`pro`) + ONE scoped re-review (`flash`) if needed.
- [ ] Fresh final verification: `cargo test --locked --workspace` (plus loopback e2e), `cargo clippy --locked --workspace --all-targets -- -D warnings`, `npm --prefix portal test && npm --prefix portal run build`, CI dep-guard check, and OpenAPI route check.
- [ ] Remove SDD workspace, mark all steps done, list rulings, and present the `finishing-a-development-branch` menu.
