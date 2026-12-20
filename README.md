# Strongbox Core

Strongbox Core is a pure-Rust (`#![forbid(unsafe_code)]`, MIT-licensed) cryptographic vault and encryption-as-a-service daemon (`strongboxd`) with an administrative and data-plane CLI (`strongbox-cli`). It provides Shamir threshold sealing, multi-tenant namespace key isolation, versioned AEAD encryption, envelope data keys, RBAC policies, and tamper-evident Ed25519-signed hash-chained audit logs over REST (HTTP/HTTPS) and gRPC.

## Architecture

| Crate | Purpose |
| --- | --- |
| `strongbox-core` | Core domain types, `CoreError`, `SecretBytes`, and trait ports (`Seal`, `CipherEngine`, `StorageBackend`, `Authenticator`, `AuditSink`, `Clock`). |
| `strongbox-crypto` | Shamir threshold `ShamirSeal` with encrypted canary verification, HKDF-SHA-512 KDF, AEAD ciphers (`HkdfAes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`), `sbx:v1:`/`SBX1` ciphertext framing, and Ed25519 audit signing. |
| `strongbox-storage` | `InMemoryStorage`, `SqliteStorage` (WAL mode), and `PostgresStorage` (with `LISTEN/NOTIFY` cache invalidation). |
| `strongbox-audit` | `JsonFileAuditSink`, `StdoutAuditSink`, `PostgresAuditSink`, `CompositeAuditSink`, and offline hash-chain/signature verification (`verify_jsonl_file`). |
| `strongbox-auth` | `TokenAuthenticator` (HMAC-SHA-256 service tokens), `OidcAuthenticator` (JWKS/JWT), `MtlsAuthenticator`, `CompositeAuthenticator`, and `PolicyEngine`. |
| `strongbox-service` | `VaultService` orchestration, bounded zeroizing `KeyCache`, `AuditChainCoordinator`, `VaultMetrics`, and `RotationScheduler`. |
| `strongbox-api` | Axum REST transport, Tonic gRPC transport (`strongbox.v1.VaultService`), per-IP token-bucket rate limiting, Prometheus `/metrics`, K8s probes, and hot-reloadable `rustls` (`ring`) TLS 1.3 / mTLS helpers. |
| `strongboxd` | Vault daemon binary wiring storage, audit, auth, REST, gRPC, `SIGHUP` log/TLS reload, and `SIGINT`/`SIGTERM` shutdown sealing. |
| `strongbox-cli` | CLI binary for cluster lifecycle, Shamir rekey, namespace/key/policy/token administration, data-plane crypto, and offline audit verification. |

## Building & Testing

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

To include live PostgreSQL 16 integration tests, set `STRONGBOX_TEST_POSTGRES_URL`:

```bash
STRONGBOX_TEST_POSTGRES_URL="postgres://strongbox:strongbox@127.0.0.1:5432/strongbox_test" \
cargo test --workspace
```

## Running `strongboxd`

Production deployments use TLS 1.3 by default (configured in `[tls]`):

```bash
strongboxd --config config/strongbox.example.toml
```

See [config/strongbox.example.toml](config/strongbox.example.toml) for all configuration options (`[server]`, `[tls]`, `[rate_limit]`, `[storage]`, `[audit]`, `[auth.*]`, `[service]`) and `STRONGBOX_*` environment variable overrides:

- `STRONGBOX_CONFIG`
- `STRONGBOX_INSECURE_ALLOW_PLAINTEXT`
- `STRONGBOX_NODE_ID`
- `STRONGBOX_REST_LISTEN_ADDR` / `STRONGBOX_GRPC_LISTEN_ADDR`
- `STRONGBOX_METRICS_ENABLED` / `STRONGBOX_METRICS_LISTEN_ADDR`
- `STRONGBOX_TLS_CERT_PATH` / `STRONGBOX_TLS_KEY_PATH` / `STRONGBOX_TLS_CLIENT_CA_PATH` / `STRONGBOX_TLS_REQUIRE_CLIENT_CERT` / `STRONGBOX_TLS_RELOAD_INTERVAL_SECS`
- `STRONGBOX_RATE_LIMIT_ENABLED` / `STRONGBOX_RATE_LIMIT_REQUESTS_PER_SEC` / `STRONGBOX_RATE_LIMIT_BURST` / `STRONGBOX_RATE_LIMIT_UNSEAL_REQUESTS_PER_SEC` / `STRONGBOX_RATE_LIMIT_UNSEAL_BURST` / `STRONGBOX_RATE_LIMIT_MAX_TRACKED_IPS`
- `STRONGBOX_STORAGE_BACKEND` / `STRONGBOX_DATABASE_URL` / `STRONGBOX_STORAGE_MAX_CONNECTIONS`
- `STRONGBOX_AUDIT_MODE` / `STRONGBOX_AUDIT_JSON_FILE_ENABLED` / `STRONGBOX_AUDIT_JSON_FILE_PATH` / `STRONGBOX_AUDIT_JSON_FILE_FSYNC` / `STRONGBOX_AUDIT_STDOUT_ENABLED` / `STRONGBOX_AUDIT_POSTGRES_ENABLED`
- `STRONGBOX_AUTH_MTLS_ENABLED` / `STRONGBOX_ENABLE_SCHEDULER`

### Security Startup Guards & Operational Endpoints

- `strongboxd` refuses to start if `tls.cert_path` or `tls.key_path` is missing unless `--insecure-allow-plaintext` is explicitly passed.
- `strongboxd` refuses to start if `--insecure-allow-plaintext` is combined with `auth.mtls` (`enabled = true` or non-empty `auth.mtls.rules`).
- On `SIGINT` or `SIGTERM`, `strongboxd` immediately calls `system_seal_on_shutdown()` to zeroize the root key, caches, and audit signer before awaiting listener drain and exiting.
- On Unix `SIGHUP`, `strongboxd` hot-reloads the REST and gRPC TLS certificate/key (`ReloadableCertResolver`) and reopens file-backed audit sinks (`reopen_audit_sinks`) for seamless `logrotate` integration. When `tls.reload_interval_secs > 0` (default `60`), `strongboxd` also polls certificate/key mtimes for automatic reload.
- Health & observability endpoints:
  - `GET /v1/sys/health`: Vault seal status (`200` unsealed, `503` sealed/uninitialized).
  - `GET /v1/sys/health/live`: Kubernetes liveness probe (`200` whenever the daemon process is responsive).
  - `GET /v1/sys/health/ready`: Kubernetes readiness probe (`200` only when unsealed, `503` otherwise).
  - `GET /metrics`: Prometheus text exposition (`metrics_enabled = true` by default; optionally bind a dedicated listener via `server.metrics_listen_addr`).

### Docker Compose Quickstart (Local Dev)

Start PostgreSQL 16 and `strongboxd` locally using [docker-compose.yml](docker-compose.yml) (configured with `--insecure-allow-plaintext` for local dev only):

```bash
docker compose up --build
```

For production containers built with [Dockerfile](Dockerfile), mount TLS certificates into `/etc/strongbox/tls` and omit `--insecure-allow-plaintext`.

### Local Development Mode (Plaintext)

```bash
STRONGBOX_STORAGE_BACKEND=sqlite \
STRONGBOX_DATABASE_URL="sqlite:///tmp/strongbox-dev.db" \
STRONGBOX_AUDIT_JSON_FILE_PATH="/tmp/strongbox-audit.jsonl" \
cargo run --bin strongboxd -- --insecure-allow-plaintext
```

## Using `strongbox-cli`

Point the CLI at `strongboxd` using `--addr` (or `STRONGBOX_ADDR`), pass `--token` (or `STRONGBOX_TOKEN`), and optionally `--ca-cert`, `--client-cert`, `--client-key`, and `--namespace` (default `"default"`):

```bash
export STRONGBOX_ADDR="http://127.0.0.1:8200"

# 1. Initialize with 3-of-5 Shamir threshold
strongbox-cli init --threshold 3 --shares 5

# 2. Unseal (read shares from stdin so secrets do not appear in process args)
printf '%s' "$SHARE_1" | strongbox-cli unseal --stdin
printf '%s' "$SHARE_2" | strongbox-cli unseal --stdin
printf '%s' "$SHARE_3" | strongbox-cli unseal --stdin

export STRONGBOX_TOKEN="$BOOTSTRAP_TOKEN"
strongbox-cli status

# 3. Create a key spec, inspect versions, and encrypt/decrypt
strongbox-cli key create card-vault --algorithm hkdf-aes256-gcm
strongbox-cli key versions card-vault
printf 'hello strongbox' | strongbox-cli encrypt card-vault --stdin
strongbox-cli decrypt card-vault "sbx:v1:..."

# 4. Quorum Shamir rekey (replaces unseal shares without re-encrypting stored DEKs)
strongbox-cli rekey init --new-shares 5 --new-threshold 3
printf '%s' "$SHARE_1" | strongbox-cli rekey update --nonce "$REKEY_NONCE" --stdin
strongbox-cli rekey status

# 5. Update an RBAC policy and inspect bindings (actions accept kebab/snake/Pascal/lowercase)
strongbox-cli policy update app-policy --pattern "card-*" --actions encrypt,generate-data-key
strongbox-cli policy bindings app-policy

# 6. Verify the JSONL audit log completely offline
PUBKEY_B64=$(strongbox-cli audit-pubkey | jq -r .public_key)
strongbox-cli audit verify --pubkey "$PUBKEY_B64" /tmp/strongbox-audit.jsonl

# 7. Seal the node
strongbox-cli seal
```

### CLI Subcommands

- System: `init`, `unseal`, `seal`, `status`, `audit-pubkey`, `rekey {init, update, cancel, status}`
- Namespaces: `ns {create, list [--offset N --limit N], get}`
- Keys: `key {create, get, list [--offset N --limit N], versions, rotate, update, delete, cancel-delete, purge-versions}`
- Policies & bindings: `policy {create, update, get, list [--offset N --limit N], bindings, delete, bind, unbind}`
- Tokens: `token {create, list [--offset N --limit N], revoke}`
- Data plane: `encrypt`, `decrypt`, `rewrap`, `datakey {generate, decrypt}`
- Audit: `audit {query, verify --pubkey <b64> <file>}`

## License

Licensed under the [MIT License](LICENSE).
