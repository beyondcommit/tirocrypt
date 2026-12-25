# TiroCrypt

TiroCrypt is a self-hosted key management and encryption service written in Rust.
Applications can encrypt and decrypt data over REST or gRPC without handling the underlying encryption keys.

- Manage keys, rotate versions, and control access by namespace.
- Require multiple operators to unseal a vault with Shamir secret sharing.
- Verify signed audit logs offline.

## Quickstart

Install [Rust](https://rustup.rs/) and run a temporary vault locally.

```sh
git clone https://github.com/beyondcommit/tirocrypt.git
cd tirocrypt
cargo run --locked -p vault-server -- --dev
```

The server starts unsealed and prints a temporary admin token. In another terminal, check that it’s ready.

```sh
curl -fsS http://127.0.0.1:8200/v1/sys/health/ready
```

Look for `"status":"ready"`. Development mode uses plaintext on loopback and discards all data on exit. Use sample data only.

## Documentation

- [Website](website/README.md), marketing overview and hosted docs source for GitHub Pages (`website/`, deployed by `.github/workflows/pages.yml`)
- [OSS launch readiness](docs/oss-readiness.md)
- [Server and CLI guide](docs/guide.md) · [Admin Portal](docs/guide.md#admin-portal)
- [REST API](docs/openapi.yaml) · [gRPC API](proto/vault/v1/vault.proto)
- [Kubernetes deployment](deploy/helm/tirocrypt/README.md) · [Verify a release](docs/releases.md)

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Apache 2.0 license](LICENSE)
