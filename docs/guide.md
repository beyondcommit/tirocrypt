# TiroCrypt guide

Run the commands below from the repository root. For a temporary local vault, see the [quickstart](../README.md#quickstart).

## Architecture

| Crate | Purpose |
| --- | --- |
| `vault-core` | Centralized brand constants (`brand.rs`), core domain types, `CoreError`, `SecretBytes`, and trait ports (`Seal`, `CipherEngine`, `StorageBackend`, `Authenticator`, `AuditSink`, `Clock`). |
| `vault-crypto` | Shamir threshold `ShamirSeal` with encrypted canary verification, HKDF-SHA-512 KDF (brand-agnostic `vault:v1:*` domains), AEAD ciphers (`HkdfAes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`), `tc:v1:` / `0x01` binary envelope framing, and Ed25519 audit signing. |
| `vault-storage` | `InMemoryStorage`, `SqliteStorage` (WAL mode), and `PostgresStorage` (with `LISTEN/NOTIFY` cache invalidation). |
| `vault-audit` | `JsonFileAuditSink`, `StdoutAuditSink`, `PostgresAuditSink`, `CompositeAuditSink`, and offline hash-chain/signature verification (`verify_jsonl_file`). |
| `vault-auth` | `TokenAuthenticator` (HMAC-SHA-256 service tokens with `tc_tok_` prefix), `OidcAuthenticator` (JWKS/JWT), `MtlsAuthenticator`, `CompositeAuthenticator`, and `PolicyEngine`. |
| `vault-service` | `VaultService` orchestration, bounded zeroizing `KeyCache`, `AuditChainCoordinator`, `VaultMetrics` (`tirocrypt_*` Prometheus metrics), and `RotationScheduler`. |
| `vault-api` | Axum REST transport, Tonic gRPC transport (`vault.v1.VaultService` / `GrpcVaultService`), per-IP token-bucket rate limiting, Prometheus `/metrics`, K8s probes, and hot-reloadable `rustls` (`ring`) TLS 1.3 / mTLS helpers. |
| `vault-server` | Vault daemon binary (`tirocryptd`) wiring storage, audit, auth, REST, gRPC, `SIGHUP` log/TLS reload, and `SIGINT`/`SIGTERM` shutdown sealing. |
| `vault-cli` | CLI binary (`tirocrypt-cli`) for cluster lifecycle, Shamir rekey, namespace/key/policy/token administration, data-plane crypto, and offline audit verification. |
| `vault-pkcs11` | Isolated PKCS#11 auto-unseal helper binary (`tirocrypt-pkcs11`, the only workspace crate permitted to depend on `cryptoki`) serving `aes-gcm` and `aes-key-wrap-pad` over a private `0600` Unix socket. |

## Building & Testing

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

To include live PostgreSQL 16 integration tests, set `TIROCRYPT_TEST_POSTGRES_URL`:

```bash
TIROCRYPT_TEST_POSTGRES_URL="postgres://tirocrypt:tirocrypt@127.0.0.1:5432/tirocrypt_test" \
cargo test --workspace
```

## Running `tirocryptd`

Production deployments use TLS 1.3 by default (configured in `[tls]`):

```bash
tirocryptd --config config/tirocrypt.example.toml
```

See [config/tirocrypt.example.toml](../config/tirocrypt.example.toml) for all configuration options (`[server]`, `[tls]`, `[rate_limit]`, `[storage]`, `[audit]`, `[auth.*]`, `[service]`) and `TIROCRYPT_*` environment variable overrides:

- `TIROCRYPT_CONFIG`
- `TIROCRYPT_INSECURE_ALLOW_PLAINTEXT`
- `TIROCRYPT_NODE_ID`
- `TIROCRYPT_REST_LISTEN_ADDR` / `TIROCRYPT_GRPC_LISTEN_ADDR`
- `TIROCRYPT_METRICS_ENABLED` / `TIROCRYPT_METRICS_LISTEN_ADDR`
- `TIROCRYPT_TLS_CERT_PATH` / `TIROCRYPT_TLS_KEY_PATH` / `TIROCRYPT_TLS_CLIENT_CA_PATH` / `TIROCRYPT_TLS_REQUIRE_CLIENT_CERT` / `TIROCRYPT_TLS_RELOAD_INTERVAL_SECS`
- `TIROCRYPT_SEAL_TYPE` / `TIROCRYPT_SEAL_STARTUP_RETRIES` / `TIROCRYPT_SEAL_STARTUP_RETRY_DELAY_SECS`
- `TIROCRYPT_SEAL_HTTP_PROFILE` / `TIROCRYPT_SEAL_HTTP_ENDPOINT` / `TIROCRYPT_SEAL_HTTP_KEY_ID` / `TIROCRYPT_SEAL_HTTP_PREVIOUS_KEY_IDS` / `TIROCRYPT_SEAL_HTTP_MOUNT` / `TIROCRYPT_SEAL_HTTP_VAULT_NAMESPACE` / `TIROCRYPT_SEAL_HTTP_TOKEN_FILE` / `TIROCRYPT_SEAL_HTTP_TOKEN` / `TIROCRYPT_SEAL_HTTP_CA_CERT_PATH` / `TIROCRYPT_SEAL_HTTP_CLIENT_CERT_PATH` / `TIROCRYPT_SEAL_HTTP_CLIENT_KEY_PATH` / `TIROCRYPT_SEAL_HTTP_TIMEOUT_SECS` / `TIROCRYPT_SEAL_HTTP_ALLOW_INSECURE_HTTP`
- `TIROCRYPT_SEAL_PKCS11_SOCKET_PATH` / `TIROCRYPT_SEAL_PKCS11_KEY_ID` / `TIROCRYPT_SEAL_PKCS11_PREVIOUS_KEY_IDS` / `TIROCRYPT_SEAL_PKCS11_TIMEOUT_SECS`
- `TIROCRYPT_RATE_LIMIT_ENABLED` / `TIROCRYPT_RATE_LIMIT_REQUESTS_PER_SEC` / `TIROCRYPT_RATE_LIMIT_BURST` / `TIROCRYPT_RATE_LIMIT_UNSEAL_REQUESTS_PER_SEC` / `TIROCRYPT_RATE_LIMIT_UNSEAL_BURST` / `TIROCRYPT_RATE_LIMIT_MAX_TRACKED_IPS`
- `TIROCRYPT_STORAGE_BACKEND` / `TIROCRYPT_DATABASE_URL` / `TIROCRYPT_STORAGE_MAX_CONNECTIONS`
- `TIROCRYPT_AUDIT_MODE` / `TIROCRYPT_AUDIT_JSON_FILE_ENABLED` / `TIROCRYPT_AUDIT_JSON_FILE_PATH` / `TIROCRYPT_AUDIT_JSON_FILE_FSYNC` / `TIROCRYPT_AUDIT_STDOUT_ENABLED` / `TIROCRYPT_AUDIT_POSTGRES_ENABLED`
- `TIROCRYPT_AUTH_MTLS_ENABLED` / `TIROCRYPT_ENABLE_SCHEDULER`

### Security Startup Guards & Operational Endpoints

- `tirocryptd` refuses to start if `tls.cert_path` or `tls.key_path` is missing except in explicit `--insecure-allow-plaintext` or `--dev` mode.
- `tirocryptd` refuses to start if `--insecure-allow-plaintext` is combined with `auth.mtls` (`enabled = true` or non-empty `auth.mtls.rules`).
- On `SIGINT` or `SIGTERM`, `tirocryptd` immediately calls `system_seal_on_shutdown()` to zeroize the root key, caches, and audit signer before awaiting listener drain and exiting.
- On Unix `SIGHUP`, `tirocryptd` hot-reloads the REST and gRPC TLS certificate/key (`ReloadableCertResolver`) and reopens file-backed audit sinks (`reopen_audit_sinks`) for seamless `logrotate` integration. When `tls.reload_interval_secs > 0` (default `60`), `tirocryptd` also polls certificate/key mtimes for automatic reload.
- Health & observability endpoints:
  - `GET /v1/sys/health`: Vault seal status (`200` unsealed, `503` sealed/uninitialized).
  - `GET /v1/sys/health/live`: Kubernetes liveness probe (`200` whenever the daemon process is responsive).
  - `GET /v1/sys/health/ready`: Kubernetes readiness probe (`200` only when unsealed, `503` otherwise).
  - `GET /metrics`: Prometheus text exposition (`metrics_enabled = true` by default; emits `tirocrypt_*` metrics; optionally bind a dedicated listener via `server.metrics_listen_addr`).

### Docker Compose Quickstart (Local Dev)

Start PostgreSQL 16, `tirocryptd`, and the Admin Portal locally using [docker-compose.yml](../docker-compose.yml) (configured with `--insecure-allow-plaintext` and `PORTAL_ENABLE_PLAYGROUND=true` for local dev only):

```bash
docker compose up --build
```

Then open `http://localhost:8080` for the Admin Portal (API proxied to `tirocryptd` at `http://tirocrypt:8200`). For production containers built with [Dockerfile](../Dockerfile), mount TLS certificates into `/etc/tirocrypt/tls` and omit `--insecure-allow-plaintext`.

### Local Development Mode (Plaintext)

```bash
TIROCRYPT_STORAGE_BACKEND=sqlite \
TIROCRYPT_DATABASE_URL="sqlite:///tmp/tirocrypt-dev.db" \
TIROCRYPT_AUDIT_JSON_FILE_PATH="/tmp/tirocrypt-audit.jsonl" \
cargo run --bin tirocryptd -- --insecure-allow-plaintext
```

## Using `tirocrypt-cli`

Point the CLI at `tirocryptd` using `--addr` (or `TIROCRYPT_ADDR`), pass `--token` (or `TIROCRYPT_TOKEN`), and optionally `--ca-cert`, `--client-cert`, `--client-key`, and `--namespace` (default `"default"`):

```bash
export TIROCRYPT_ADDR="http://127.0.0.1:8200"

# 1. Initialize with 3-of-5 Shamir threshold
tirocrypt-cli init --threshold 3 --shares 5

# 2. Unseal (read shares from stdin so secrets do not appear in process args)
printf '%s' "$SHARE_1" | tirocrypt-cli unseal --stdin
printf '%s' "$SHARE_2" | tirocrypt-cli unseal --stdin
printf '%s' "$SHARE_3" | tirocrypt-cli unseal --stdin

export TIROCRYPT_TOKEN="$BOOTSTRAP_TOKEN"
tirocrypt-cli status

# 3. Create a key spec, inspect versions, and encrypt/decrypt
tirocrypt-cli key create card-vault --algorithm hkdf-aes256-gcm
tirocrypt-cli key versions card-vault
printf 'hello tirocrypt' | tirocrypt-cli encrypt card-vault --stdin
tirocrypt-cli decrypt card-vault "tc:v1:..."

# 4. Quorum Shamir rekey (replaces unseal shares without re-encrypting stored DEKs)
tirocrypt-cli rekey init --new-shares 5 --new-threshold 3
printf '%s' "$SHARE_1" | tirocrypt-cli rekey update --nonce "$REKEY_NONCE" --stdin
tirocrypt-cli rekey status

# 5. Update an RBAC policy and inspect bindings (actions accept kebab/snake/Pascal/lowercase)
#    --algorithms optionally restricts a rule to keys using one of the listed
#    algorithms (POL-001); omit it for any algorithm.
tirocrypt-cli policy update app-policy --pattern "card-*" --actions encrypt,generate-data-key --algorithms hkdf-aes256-gcm,aes256-gcm-siv
tirocrypt-cli policy bindings app-policy

# 6. Verify the JSONL audit log completely offline
PUBKEY_B64=$(tirocrypt-cli audit-pubkey | jq -r .public_key)
tirocrypt-cli audit verify --pubkey "$PUBKEY_B64" /tmp/tirocrypt-audit.jsonl

# 7. Seal the node
tirocrypt-cli seal
```

### CLI Subcommands

- System: `init`, `unseal [--auto]`, `seal [migrate --target <auto|shamir> --share <b64>...]`, `status`, `audit-pubkey`, `rekey {init, update, cancel, status}`
- Namespaces: `ns {create, list [--offset N --limit N], get}`
- Keys: `key {create, get, list [--offset N --limit N], versions, rotate, update, delete, cancel-delete, purge-versions}`
- Policies & bindings: `policy {create, update, get, list [--offset N --limit N], bindings, delete, bind, unbind}`
- Tokens: `token {create, list [--offset N --limit N], revoke}`
- Data plane: `encrypt`, `decrypt`, `rewrap`, `datakey {generate, decrypt}`
- Audit: `audit {query, verify --pubkey <b64> <file>}`

## Auto-Unseal (`http_kms`, `pkcs11_uds` & `tirocrypt-pkcs11`)

TiroCrypt supports pluggable auto-unseal while **always retaining mandatory `T`-of-`N` Shamir recovery shares** alongside the external wrapper. The 32-byte root key (`RK`) is dual-wrapped under both the Shamir recovery key (`SK_gen`) and the external wrapper using generation- and seal-type-bound AAD (`"vault:v1:auto-seal-rk" || generation_be || seal_type`). `--dev` mode remains pure in-memory `shamir` (1-of-1) and rejects external seal configuration.

### Option 1: HTTP/KMS Wrapper (`seal.type = "http_kms"`)

Built directly into `tirocryptd` using `reqwest` + `rustls` (zero new crates). Enforces `https://` unless `allow_insecure_http = true` (dev/test only), supports custom CA bundles (`ca_cert_path`) and mTLS (`client_cert_path` / `client_key_path`), and reloads `token_file` on each call (falling back to `TIROCRYPT_SEAL_HTTP_TOKEN`). Set `previous_key_ids` as an unwrap-only allowlist during wrap-key rotation.

- **`profile = "generic"`** — Calls `POST {endpoint}/wrap` and `POST {endpoint}/unwrap` with `Authorization: Bearer <token>`, JSON fields `plaintext_b64` / `ciphertext_b64`, `aad_b64`, and `key_id`.
- **`profile = "transit"`** (HashiCorp Vault / OpenBao Transit) — Calls `POST {endpoint}/v1/{mount}/encrypt/{key_id}` and `POST {endpoint}/v1/{mount}/decrypt/{key_id}` with `X-Vault-Token` (and optional `X-Vault-Namespace`). Path segments (`mount`, `key_id`, `previous_key_ids`) are validated against `^[a-zA-Z0-9._-]+$`.
  - **Mandatory Transit setting:** Create the Vault/OpenBao Transit key with **`derived=true`**. TiroCrypt always sends `"context": "<aad_b64>"` on every encrypt and decrypt request to bind the wrapped root key to `generation` and `seal_type`; non-derived Transit keys will reject requests containing `context`.

```toml
[seal]
type = "http_kms"
startup_retries = 3
startup_retry_delay_secs = 2

[seal.http_kms]
profile = "transit"
endpoint = "https://vault.internal:8200"
mount = "transit"
key_id = "tirocrypt-root-wrap"
previous_key_ids = []
token_file = "/run/secrets/vault-token"
ca_cert_path = "/etc/tirocrypt/tls/kms-ca.crt"
timeout_secs = 10
```

### Option 2: Isolated PKCS#11 Helper (`seal.type = "pkcs11_uds"` + `tirocrypt-pkcs11`)

Vendor PKCS#11 C libraries (`.so`) never load into `tirocryptd`. Instead, the standalone `tirocrypt-pkcs11` binary (built from `crates/vault-pkcs11` and packaged separately in [Dockerfile.pkcs11](../Dockerfile.pkcs11) and `tirocrypt-pkcs11-linux-{arch}.tar.gz`) loads the PKCS#11 module in its own OS process and serves wrap/unwrap over a newline-delimited JSON Unix domain socket with a 64 KiB frame cap.

- **Socket & UID requirements:** Both `tirocrypt-pkcs11` and `tirocryptd` must run as the **same non-root UID** (both container images default to `10001:10001`). The helper enforces a `0700` parent directory and `0600` socket file (refusing symlinks and regular files). Effective UID ownership checks read Linux `/proc/self/status`; symlink, socket-type, and strict `0700`/`0600` DAC permission checks apply on all Unix platforms.
- **PIN hygiene:** Supply the token User PIN via `--pin-file <path>` or `TIROCRYPT_PKCS11_PIN` (both trim a single trailing `\r?\n`). There is intentionally no `--pin` CLI flag. Only the loaded in-memory copy is zeroized; with `TIROCRYPT_PKCS11_PIN`, the OS process environment block persists until exit, so prefer `--pin-file` in production.
- **Mechanisms:**
  - `--mechanism aes-gcm` (default, `CKM_AES_GCM`): envelope `0x01 || iv[12] || ct_with_tag` with HSM-generated 12-byte IV, AAD in `GcmParams`, and 128-bit tag.
  - `--mechanism aes-key-wrap-pad` (RFC 5649 fallback, `CKM_AES_KEY_WRAP_PAD`): envelope `0x02 || wrapped_bytes` wrapping `SHA-256(aad)[32] || rk[32]`, verifying `SHA-256(aad)` in constant time on unwrap.
- **Key rotation allowlist:** Pass `--key-label <active>` (wrap and unwrap) plus repeatable `--previous-key-label <old>` (unwrap-only). Configure matching `key_id` and `previous_key_ids` under `[seal.pkcs11_uds]`.

```sh
tirocrypt-pkcs11 \
  --socket /run/tirocrypt-pkcs11/pkcs11.sock \
  --library /usr/lib/softhsm/libsofthsm2.so \
  --token-label tirocrypt \
  --pin-file /run/secrets/hsm-pin \
  --key-label tirocrypt-root-wrap \
  --mechanism aes-gcm
```

```toml
[seal]
type = "pkcs11_uds"
startup_retries = 3
startup_retry_delay_secs = 2

[seal.pkcs11_uds]
socket_path = "/run/tirocrypt-pkcs11/pkcs11.sock"
key_id = "tirocrypt-root-wrap"
previous_key_ids = []
timeout_secs = 10
```

In Kubernetes, do **not** point `--socket` directly at the root of a raw `emptyDir` mount (its default owner/mode is typically `root:root` `1777`/`2775`, which `tirocrypt-pkcs11` rejects). Instead, mount an `emptyDir` at `/run/tirocrypt-pkcs11` with pod `securityContext` (`runAsUser: 10001`, `runAsGroup: 10001`, `fsGroup: 10001`), pass `--socket /run/tirocrypt-pkcs11/sock/pkcs11.sock` (and matching `socket_path` in `[seal.pkcs11_uds]`) so `tirocrypt-pkcs11` creates the `sock/` subdirectory with mode `0700`, and mount the vendor `.so` library + PIN secret read-only into the sidecar only. Alternatively, use an `initContainer` running `chown 10001:10001 /run/tirocrypt-pkcs11 && chmod 0700 /run/tirocrypt-pkcs11` before starting the helper directly at `/run/tirocrypt-pkcs11/pkcs11.sock`. Run the disposable SoftHSM2 smoke test locally with:

```sh
python3 scripts/check-pkcs11-softhsm.py
```

### Lifecycle, Migration & Outage Runbook

- **Initialization (`POST /v1/sys/init`):** Verifies a full `wrap()` + `unwrap()` round-trip before persisting metadata, writes `seal_metadata`, and immediately attempts to unseal and attach the audit signer. If post-persist attach/audit fails, `tirocryptd` fails safe to `Sealed` and still returns HTTP `200` with `shares`, `bootstrap_token`, and `auto_unseal_warning` so recovery credentials are never lost.
- **Emergency `seal`:** `POST /v1/sys/seal` zeroizes `RK` and stays **`Sealed`**. It does **not** automatically re-unseal until an operator runs `POST /v1/sys/unseal/auto` (`tirocrypt-cli unseal --auto`), submits `T` Shamir recovery shares, or restarts `tirocryptd`.
- **Migrating seals (`auto` ↔ `shamir`):** While `Unsealed` with a `SystemAdmin` token and a valid quorum of existing Shamir shares, migrate atomically without re-encrypting any namespace/key DEKs or rotating `SK_gen` (existing recovery shares remain valid at `generation + 1`):
  ```sh
  tirocrypt-cli seal migrate --target shamir --share "$SHARE_1" --share "$SHARE_2"
  tirocrypt-cli seal migrate --target auto --share "$SHARE_1" --share "$SHARE_2"
  ```
- **Config / persisted `seal_type` mismatch:** If `[seal].type = "shamir"` while persisted `seal_metadata.seal_type != "shamir"`, the Admin Portal still shows **Retry Auto-Unseal** (reflecting persisted metadata), and clicking it returns HTTP `400`. Recover by unsealing with Shamir recovery shares and running `POST /v1/sys/seal/migrate` with `target: "shamir"` (or `tirocrypt-cli seal migrate --target shamir`). Likewise, `rekey` returns `409 CONFLICT` when persisted `seal_type != configured [seal].type` — migrate first before rekeying.
- **Outage & failover runbook:**
  1. If the external HSM/KMS or `tirocrypt-pkcs11` sidecar is unreachable at boot, `tirocryptd` logs a sanitized error, emits `sys.auto_unseal_failed`, and **stays `Sealed`** rather than crash-looping.
  2. For urgent recovery while the external wrapper is offline, submit `T` Shamir recovery shares via `POST /v1/sys/unseal` (or `tirocrypt-cli unseal --stdin`).
  3. Once the external wrapper/sidecar recovers, run `tirocrypt-cli unseal --auto` (`POST /v1/sys/unseal/auto`), which reloads the latest persisted `seal_metadata` from storage before unsealing. If migrating away permanently from a failed HSM/KMS, unseal via Shamir recovery shares and run `tirocrypt-cli seal migrate --target shamir`.

## Backup, Restore & High Availability

TiroCrypt runs **active-active** as stateless application replicas against a shared PostgreSQL endpoint with zero leader election. **PostgreSQL HA itself (streaming replication, primary failover, Patroni, etc.) is out of scope** and must be provided by your cloud-managed PostgreSQL service (AWS RDS Multi-AZ, Google Cloud SQL HA, Azure Database for PostgreSQL Flexible Server, or equivalent). TiroCrypt synchronizes key specs, policies, tokens, rotations, and `seal_metadata` (including `Uninitialized → Sealed → auto_unseal` peer join, `rekey`, and `migrate_seal`) across replicas over PostgreSQL `LISTEN/NOTIFY` and reconnect `FullFlush` sweeps. Manual emergency `POST /v1/sys/seal` stays `Sealed` across peer `SealMetadataChanged` notifications.

### What Lives in the Database vs. Out-of-Band

| Stored inside the database | Kept strictly out-of-band (never in DB or backups) |
| --- | --- |
| Wrapped DEKs and namespace derivation inputs | Plaintext 32-byte root key (`RK`) |
| `seal_metadata` (wrapped `RK`, canary, auto-seal blob, generation) | Shamir recovery shares (`T`-of-`N`) |
| Namespaces, key specs, RBAC policies/bindings, hashed service tokens | External KMS bearer tokens / TLS client keys |
| PostgreSQL audit event rows (when `audit.postgres.enabled = true`) | HSM User PINs and backup decryption keys |

### PostgreSQL Backup & Restore (Managed Snapshots + Logical Export)

Use your cloud provider's **encrypted automated snapshots and point-in-time recovery (PITR)** as the primary recovery mechanism. Supplement PITR with periodic **logical exports** stored off-site in encrypted object storage:

```sh
umask 077
STAGE="$(mktemp -d)"

# 1. Logical custom-format dump (use a dedicated read/backup role).
#    pg_dump/pg_restore must match the server major version (16):
#    a newer pg_dump emits SET transaction_timeout, which PG16 rejects.
pg_dump -Fc -f "$STAGE/tirocrypt.dump" "$DATABASE_URL"

# 2. Wrap with authenticated encryption (never store plaintext dumps or rely on unauthenticated enc alone)
# Example using Encrypt-then-MAC (demonstrated in scripts/check-ha-backup.py, a test harness — not an operator CLI), age, or KMS envelope encryption.
# Always delete the plaintext dump immediately after encryption succeeds.

# 3. Restore into a fresh, isolated PostgreSQL database
pg_restore --no-owner --no-privileges -d "$RESTORE_DATABASE_URL" "$STAGE/tirocrypt-restored.dump"
```

For Kubernetes deployments using [deploy/helm/tirocrypt](../deploy/helm/tirocrypt/README.md), set `storage.backend: postgres` and `replicas >= 2` against your managed Postgres endpoint (`TIROCRYPT_STORAGE_DATABASE_URL` via Secret, `TIROCRYPT_NODE_ID` automatically set to the StatefulSet pod name, `audit.postgres.enabled: true`, `audit.jsonFile.enabled: false`).

### SQLite Online Backup & Restore

For single-node SQLite deployments, **never `cp` a live WAL-mode database file** while `tirocryptd` is running — copying without a consistent snapshot can omit `-wal` frames and corrupt the backup. Take an online consistent snapshot instead:

```sh
umask 077
STAGE="$(mktemp -d)"

# Consistent online snapshot while tirocryptd keeps serving traffic
sqlite3 /data/vault.db "VACUUM INTO '$STAGE/vault-backup.db';"
# Alternative:
# sqlite3 /data/vault.db ".backup '$STAGE/vault-backup.db'"

# Rotate audit.jsonl atomically and reopen on SIGHUP so no partial line is torn
mv /data/audit.jsonl "$STAGE/audit-backup.jsonl" && kill -HUP "$TIROCRYPT_PID"
```

Sending `SIGHUP` makes `tirocryptd` recreate the audit log immediately. Bundle `"$STAGE/vault-backup.db"` and `"$STAGE/audit-backup.jsonl"`, wrap the bundle in authenticated encryption, and delete `"$STAGE"` (including all unencrypted staging copies).

### Authenticated Encryption, Shamir Shares & Wrap-Key Retention

- **Authenticated encryption required:** Raw `openssl enc` alone is **unauthenticated** (vulnerable to bit-flipping/tampering). Wrap backup archives with genuine authenticated encryption — cloud KMS envelope encryption, `age`, or AES-256-CTR + HMAC-SHA256 Encrypt-then-MAC (demonstrated in [scripts/check-ha-backup.py](../scripts/check-ha-backup.py), verifying the MAC before decryption and rejecting any tampered byte).
- **Strict Shamir share separation:** Never store Shamir recovery shares alongside backup archives, in the same object-storage bucket, or protected by the same backup decryption key.
- **`previous_key_ids` retention rule:** When rotating an external KMS or PKCS#11 wrapping key, keep retired key IDs listed in `seal.*.previous_key_ids` (and `--previous-key-label` for `tirocrypt-pkcs11`) until **every** retained backup archive whose `seal_metadata` was wrapped under those key IDs has expired and been deleted.

### Post-Restore Verification Checklist

1. Restore into an **isolated** database or directory — never overwrite the last healthy live instance before verification.
2. Start a `tirocryptd` node pointing at the restored store (keep `TIROCRYPT_NODE_ID` matching for single-node SQLite, or any unique ID such as `node-dr` for Postgres HA).
3. Unseal via auto-unseal (or `T`-of-`N` **latest post-rekey** Shamir recovery shares if the external KMS/HSM is unreachable).
4. Confirm `GET /v1/sys/seal-status` reports the expected `state: "Unsealed"`, `seal_type`, and `generation`.
5. Run a smoke decrypt against a known canary/test AEAD (and FF1, if used) ciphertext.
6. Verify every restored node's Ed25519 audit hash chain offline with `tirocrypt-cli audit verify --pubkey "$PUBKEY_B64" <exported.jsonl>`.
7. Exercise the automated 3-node Postgres HA, live node-loss, and encrypted Postgres + SQLite DR suite anytime with:
   ```sh
   TIROCRYPT_TEST_POSTGRES_URL="postgres://tirocrypt:tirocrypt@127.0.0.1:5432/tirocrypt_test" \
     python3 scripts/check-ha-backup.py --mode all
   ```

## Admin Portal

The [portal/](../portal/) directory provides a standalone, non-root Nginx (`uid 101`, port `8080`) web console for `tirocryptd` covering cluster lifecycle (`init`, `unseal`, quorum `rekey`, `seal`, Prometheus metrics), namespaces, key specs & version lifecycle, visual/JSON RBAC policies & bindings, scoped tokens, online audit exploration, in-browser offline Ed25519 audit verification, and an env-gated Crypto Playground. Bearer tokens and OIDC JWTs are kept strictly in React memory (never written to `localStorage`, `sessionStorage`, or cookies).

### Quick Start

Via Docker Compose (recommended for local evaluation — enables the Crypto Playground automatically):

```bash
docker compose up --build
# Portal: http://localhost:8080
```

Or run the standalone container against an existing `tirocryptd` instance:

```bash
docker build -t tirocrypt-portal ./portal
docker run --rm -p 8080:8080 \
  -e VAULT_UPSTREAM_URL="https://tirocrypt.internal:8200" \
  -e VAULT_UPSTREAM_CA_CERT="/etc/ssl/certs/tirocrypt-ca.pem" \
  -v /path/to/ca.pem:/etc/ssl/certs/tirocrypt-ca.pem:ro \
  tirocrypt-portal
```

### Container Environment Variables (`/config.js` & Nginx)

At container startup, [portal/nginx/99-portal-config.sh](../portal/nginx/99-portal-config.sh) renders `/usr/share/nginx/html/config.js` (`Cache-Control: no-store`, safely JSON-escaped) and the Nginx reverse-proxy configuration from environment variables, enabling zero-rebuild runtime rebranding and OIDC configuration:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORTAL_BRAND_NAME` | `"TiroCrypt"` | Brand name shown across header, login, and title |
| `PORTAL_BRAND_TAGLINE` | `"Enterprise Encryption Console"` | Login subtitle |
| `PORTAL_CIPHERTEXT_PREFIX` | `"tc:v1:"` | Ciphertext prefix hint in Crypto Playground |
| `PORTAL_TOKEN_PREFIX` | `"tc_tok_"` | Service token prefix hint in Login & Tokens |
| `PORTAL_METRIC_PREFIX` | `"tirocrypt"` | Prometheus metric prefix parsed on the Cluster page |
| `PORTAL_CLI_NAME` | `"tirocrypt-cli"` | CLI binary name shown in offline audit verification hints |
| `PORTAL_API_BASE` | `"/api"` | Base path for REST requests (same-origin Nginx proxy) |
| `PORTAL_ENABLE_PLAYGROUND` | `"false"` | Enables `/playground` nav & route (`"true"` in `docker-compose.yml`) |
| `PORTAL_OIDC_ENABLED` | `"false"` | Enables OIDC PKCE (`S256`) login option |
| `PORTAL_OIDC_ISSUER` | `""` | IdP issuer URL (origin automatically added to CSP `connect-src`) |
| `PORTAL_OIDC_CLIENT_ID` | `""` | Public SPA OIDC client ID |
| `PORTAL_OIDC_AUDIENCE` | `""` | Optional `audience` parameter on `/authorize` |
| `PORTAL_OIDC_TOKEN_FIELD` | `"access_token"` | Token field sent as `Bearer`: `"access_token"` or `"id_token"` |
| `PORTAL_OIDC_CONNECT_ORIGINS` | `""` | Extra space-separated origins added to CSP `connect-src` |
| `PORTAL_OIDC_REDIRECT_URI` | `""` | Callback URL (defaults to `window.location.origin + "/"`) |
| `PORTAL_OIDC_SCOPES` | `"openid profile email"` | Requested OIDC scopes |
| `VAULT_UPSTREAM_URL` | `"http://tirocrypt:8200"` | Upstream `tirocryptd` URL for `/api/` proxy |
| `VAULT_UPSTREAM_SSL_VERIFY` | `"on"` | Nginx `proxy_ssl_verify` (`on` / `off`) for HTTPS upstreams |
| `VAULT_UPSTREAM_CA_CERT` | `""` | Optional CA bundle path for `proxy_ssl_trusted_certificate` |

### Offline Ed25519 Audit Verification

On `/audit` (**Offline Verifier** tab), operators can drop an exported `.jsonl` audit log and verify every event's `CanonicalAuditEvent` SHA-256 hash chain (including cross-boot `node_last_signed` continuity and unsigned `UnsealedPending` prefixes) and Ed25519 signature directly in the browser via native Web Crypto — using the public key auto-fetched from `GET /v1/sys/audit-pubkey` or pasted manually.

### Reverse-Proxy Rate Limiting & Audit `client_addr` Note

The default `server.trusted_proxies = []` ignores forwarded addresses.
When a controlled reverse proxy fronts the engine, set its exact address ranges
in the TOML configuration, for example `trusted_proxies = ["10.0.0.9/32", "fd00::9/128"]`
under `[server]`. Each trusted proxy must append the real socket peer to
`X-Forwarded-For`. REST and gRPC start at the immediate peer and walk right
to left until an untrusted address or malformed hop. Audit identity and rate
limits use the same IP. Avoid blanket trust of client networks.


## Rebranding

All internal crate names (`vault-*`), protobuf package/service definitions (`vault.v1.VaultService`), internal Rust types (`ServerConfig`, `GrpcVaultService`), and cryptographic domain separation strings (`"vault:v1:*"`, salts `"vault-audit-ed25519"` and `"vault-token"`) are intentionally brand-agnostic so future rebrands never require renaming crates or invalidating stored ciphertext, wrapped keys, or tokens.

To rebrand the product:

1. Update the constants in [crates/vault-core/src/brand.rs](../crates/vault-core/src/brand.rs) (`BRAND_NAME`, `BRAND_SLUG`, `DAEMON_NAME`, `CLI_NAME`, `ENV_PREFIX`, `METRIC_PREFIX`, `CIPHERTEXT_PREFIX`, `TOKEN_PREFIX`, `INVALIDATION_CHANNEL`, and default paths).
2. Update the two `[[bin]]` names in [crates/vault-server/Cargo.toml](../crates/vault-server/Cargo.toml) and [crates/vault-cli/Cargo.toml](../crates/vault-cli/Cargo.toml).
3. Update packaging, config, CI, and docs (`config/tirocrypt.example.toml`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `README.md`, `LICENSE`, `SECURITY.md`).

Note: changing `CIPHERTEXT_PREFIX`, `TOKEN_PREFIX`, or `INVALIDATION_CHANNEL` affects wire/token prefixes and Postgres `LISTEN/NOTIFY` channels for live deployments; keep them stable if backward compatibility with existing clients is required.

## Format-preserving tokens with AES-256 FF1 (experimental)

Create a separate key for each format and purpose. With the CLI authenticated,
try this synthetic SSN and save the returned ciphertext and key version.

```sh
tirocrypt-cli key create demo-ssn --algorithm ff1 --ff1-format ssn
tirocrypt-cli encrypt demo-ssn 123-45-6789 --aad tenant01
tirocrypt-cli decrypt demo-ssn "$TOKEN" --aad tenant01 --key-version "$VERSION"
```

Set TOKEN and VERSION from the encrypt response. In the Portal, select
FpeFf1 when creating the key and use the Playground. REST accepts
`{"name":"demo-ssn","algorithm":"FpeFf1","ff1_format":"ssn"}` at the
namespace keys endpoint. Encrypt with standard base64 plaintext and AAD.
The response contains raw ASCII ciphertext without an envelope. Send that
string, the original AAD and the returned key_version to decrypt or rewrap.
gRPC uses raw bytes. Only direct operations are supported.

| Format | Behavior |
| --- | --- |
| decimal (default) | Decimal digits including leading zeros |
| pan | 12–19 digits, validates and regenerates the Luhn digit |
| ssn | Nine digits, optionally formatted as 123-45-6789 |
| iban | 15–34 uppercase alphanumeric characters, retains letters and regenerates mod-97 check digits |
| custom:ABC012 | Uses the given ordered alphabet of distinct printable ASCII characters excluding space and colon |

Formats preserve syntax. They do not validate issuance or national account
rules. Only transformed positions count toward the minimum domain of one
million values. Input is limited to 64 bytes and each numeral half to a
radix power of at most 2^96. For decimal this allows 6–56 transformed digits.

**FF1 provides no authentication.** A wrong tweak, version or modified token
can yield plausible data. Protect the token and its metadata with an external
integrity check. AAD supplies a required 8–64 byte tweak. Reusing a tweak
under the same key version reveals equality. Keep the original tweak for
recovery and use distinct contexts for unrelated fields. Use synthetic data
during evaluation. Independent review is pending.

The primitive tests use [NIST FF1 examples 7–9](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/FF1samples.pdf).
