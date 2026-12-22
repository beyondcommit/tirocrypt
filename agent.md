# Working on TiroCrypt

[ROADMAP.md](ROADMAP.md) is the base for all features: sequence work by its
dependency gates, keep its checkboxes and gate statuses current with every
change, and do not represent gated items (FF1, ML-KEM) as cleared
until their recorded approvals land. Patent and legal review are out of
scope for this project: do not implement them or re-add them as gates.

TiroCrypt is a Rust key management service with a React and TypeScript admin
Portal. Older plans use Strongbox and `strongbox-*`. The ten workspace
crates now live under `crates/vault-*`. Start with the [hardening progress
log](docs/superpowers/plans/2026-12-20-pre-pilot-hardening.md) and the
[operator guide](docs/guide.md). Check `git status -sb` before editing.

## Follow a request

1. `vault-server/src/main.rs` parses daemon options. `config.rs` and
   `server.rs` configure storage, authentication, auditing, listeners and
   shutdown. The binaries are `tirocryptd`, `tirocrypt-cli`, `tirocrypt-kms`
   and `tirocrypt-pkcs11` (from the isolated `vault-pkcs11` crate).
2. `vault-api/src/rest.rs` and `grpc.rs` translate requests to service
   types. Keep authorization, seal checks, version selection, key policy
   and audit decisions in `vault-service/src/service.rs`. Check single
   and batch paths together. `vault-auth` handles authentication and policies.
3. `vault-core` owns domain types, errors, brand constants and traits.
   `vault-crypto` implements Shamir sealing, key derivation, AEAD envelopes,
   FF1 and audit signing. Keep core independent of transport, database and
   crypto implementations. Keep runtime and network code out of crypto
   and SQL and transport dependencies out of service.
4. `vault-storage` implements memory, SQLite and PostgreSQL backends.
   Add migrations for both SQL engines and exercise the shared contract
   tests. PostgreSQL emits `LISTEN/NOTIFY` invalidations including
   `SealMetadataChanged` for active-active replica seal sync. `vault-audit`
   owns sinks and offline verification.
5. `vault-cli/src/commands.rs` calls REST. The Portal uses
   `portal/src/api/`, `portal/src/auth/AuthContext.tsx` and
   `portal/src/pages/`. Keep credentials in memory. Login uses
   `GET /v1/auth/self` so ordinary users need no admin probe.

## Changes that cross boundaries

- Update [OpenAPI](docs/openapi.yaml), [vault protobuf](proto/vault/v1/vault.proto),
  transport mappings, clients and tests together. Preserve existing field
  numbers. The API build script generates Tonic bindings. The OpenAPI
  checker compares methods and paths, so test payloads separately.
- Preserve the workspace ban on unsafe code and the hardening plan's
  dependency budget. Keep existing ciphertext framing, KDF domains and
  signed audit serialization compatible. Test old records after changes.
- Keep tokens, shares, raw AAD, key material and payloads out of logs,
  metrics, errors, commits and test output. Use synthetic fixtures.
  Rekey must persist the generation change before switching in-memory state.
- FF1 is experimental and unauthenticated. REST returns raw formatted
  ciphertext. Retain the version and the original 8–64 byte tweak for
  recovery. AEAD uses the `tc:v1:` REST envelope.
- The [KMS plugin](crates/vault-server/src/bin/tirocrypt-kms/plugin.rs)
  serves [Kubernetes KMS v2](proto/kms/v2.proto) on a private Unix socket
  and calls the vault over TLS with a scoped token. It protects Kubernetes
  seeds. The vault still needs its own unseal procedure.
- `crates/vault-pkcs11` (`tirocrypt-pkcs11`) isolates `cryptoki` and vendor
  PKCS#11 `.so` drivers in a separate OS process (`Dockerfile.pkcs11` and
  `tirocrypt-pkcs11-linux-{arch}.tar.gz`). It is the **only** workspace crate
  permitted to depend on `cryptoki` — keep `cryptoki` out of root
  `[workspace.dependencies]` and all nine core crates (enforced by CI's
  per-manifest allowlist). Core `Dockerfile` must remain free of PKCS#11 deps.
  The `pkcs11-softhsm` CI job runs `scripts/check-pkcs11-softhsm.py` against
  live SoftHSM2 for both `aes-gcm` and `aes-key-wrap-pad`.

## Local checks

Use the versions in `rust-toolchain.toml`, `.python-version` and
`.node-version`. Run from the repository root.

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
(cd portal && npm ci && npm test && npm run build)
python3 scripts/check-openapi.py
```

Set `TIROCRYPT_TEST_POSTGRES_URL` to a disposable PostgreSQL 16 database
for live storage and audit tests. API tests bind loopback ports. The OpenAPI
check needs PyYAML and openapi-spec-validator. See [CI](.github/workflows/ci.yml)
for setup. Report skipped integrations separately from passed tests.

For an ephemeral evaluator vault, run
`cargo run --locked -p vault-server -- --dev` with ports 8200 and 8201 free.
The bootstrap token is printed once. Keep it private. Run `npm run dev`
inside `portal/` for the local UI on port 5173. Its `/api` proxy defaults
to the loopback vault on port 8200.

Use [Minikube on macOS](deploy/helm/tirocrypt/README.md) for Kubernetes work.
The Helm chart supports both single-node SQLite (default) and stateless
multi-replica HA against external cloud-managed PostgreSQL (`replicas >= 2`,
`storage.backend: postgres`, `PodDisruptionBudget`, anti-affinity, `http_kms`,
or native sidecar `pkcs11_uds`). PostgreSQL HA itself is out of scope and
delegated to cloud-managed PostgreSQL. `scripts/check-ha-backup.py` verifies
3-node Postgres HA, live node loss, and encrypted Postgres + SQLite backup/DR
(run in CI as `ha-backup-dr`).
`scripts/check-minikube.py --kms` tests Helm persistence and plugin RPCs.
`scripts/check-kms-etcd.py` builds a disposable control plane around the
prebuilt `tirocrypt:kms-lab` image and checks raw etcd storage and recovery
after rotation. Keep these tests separate from existing user clusters.
