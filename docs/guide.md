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
tirocrypt-cli policy update app-policy --pattern "card-*" --actions encrypt,generate-data-key
tirocrypt-cli policy bindings app-policy

# 6. Verify the JSONL audit log completely offline
PUBKEY_B64=$(tirocrypt-cli audit-pubkey | jq -r .public_key)
tirocrypt-cli audit verify --pubkey "$PUBKEY_B64" /tmp/tirocrypt-audit.jsonl

# 7. Seal the node
tirocrypt-cli seal
```

### CLI Subcommands

- System: `init`, `unseal`, `seal`, `status`, `audit-pubkey`, `rekey {init, update, cancel, status}`
- Namespaces: `ns {create, list [--offset N --limit N], get}`
- Keys: `key {create, get, list [--offset N --limit N], versions, rotate, update, delete, cancel-delete, purge-versions}`
- Policies & bindings: `policy {create, update, get, list [--offset N --limit N], bindings, delete, bind, unbind}`
- Tokens: `token {create, list [--offset N --limit N], revoke}`
- Data plane: `encrypt`, `decrypt`, `rewrap`, `datakey {generate, decrypt}`
- Audit: `audit {query, verify --pubkey <b64> <file>}`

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
