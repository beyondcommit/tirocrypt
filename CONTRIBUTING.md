# Contributing to TiroCrypt

Discuss large changes in an issue first. For suspected security defects use
[private reporting](SECURITY.md). Use synthetic data for tests and examples.

## Local checks

Use stable Rust (tested with 1.100.1), Node.js 26.15.1, Python 3.15.3 and Helm 3. Run from the repository root.

```sh
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked -p vault-server
python3 scripts/check-dev.py
(cd portal && npm ci && npm test && npm run build)
python3 -m venv /tmp/tirocrypt-docs
/tmp/tirocrypt-docs/bin/pip install openapi-spec-validator==0.9.0 PyYAML==6.0.3
/tmp/tirocrypt-docs/bin/python scripts/check-openapi.py
helm lint deploy/helm/tirocrypt --set tlsSecret=test-tls
cargo audit
cargo deny --locked check
```

Set `TIROCRYPT_TEST_POSTGRES_URL` to a disposable PostgreSQL 16 database
before running tests for full storage coverage. The evaluator smoke test uses
loopback ports 8200 and 8201. The OpenAPI check covers paths and methods.
Review schema and error changes manually against REST types.

Include regression tests and describe migration and rollback implications.
Keep unsafe code forbidden, preserve crate boundaries and justify any new
dependency before changing the allowlist. Contributions use the repository Apache 2.0 license.
