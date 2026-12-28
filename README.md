# TiroCrypt

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-v0.1.0-informational.svg)](https://github.com/beyondcommit/tirocrypt/pkgs/container/tirocrypt)

TiroCrypt is an open-source, self-hosted key management and encryption service
written in Rust. Your applications encrypt and decrypt data over REST or gRPC;
the encryption keys never leave the vault, and the vault never leaves
infrastructure you control: AWS, Azure, Google Cloud, your own data centre, or
fully offline.

A stolen database, leaked backup, or curious insider gets ciphertext and
wrapped keys they cannot use. Unlocking the vault takes several operators
acting together, and every operation is recorded in a signed audit log you can
verify offline.

**Documentation: https://beyondcommit.github.io/tirocrypt/**

## Why TiroCrypt?

- **Your keys, your cloud.** No vendor ecosystem, no hosted control plane, no
  per-call pricing. TiroCrypt runs from Docker images on infrastructure you
  already operate, next to a standard PostgreSQL or a single SQLite file.
- **Quorum by default.** The vault starts sealed. Unsealing needs a threshold
  of Shamir shares (for example 3 of 5); rekeying replaces the shares without
  re-encrypting your data.
- **Proof, not promises.** Every encrypt, decrypt, and admin action lands in an
  Ed25519-signed, hash-chained audit log, verifiable completely offline in the
  CLI or in the browser.
- **Access that matches your architecture.** Namespaced key specs with
  versions and rotation, per-service scoped tokens, RBAC policies with
  algorithm restrictions, plus OIDC and mTLS authentication.

## Quickstart (Docker)

The supported distribution is the published Docker images on GHCR. This
Compose example runs PostgreSQL, the vault, and the Admin Portal locally:

```sh
docker compose -f examples/docker-compose.yml up

# Portal: http://localhost:8080
# REST:   http://localhost:8200
curl -fsS http://127.0.0.1:8200/v1/sys/health/live
```

In the Portal, initialize the vault with a 3-of-5 threshold, unseal it with
any three shares, create a key, and encrypt a sample value. This stack uses
plaintext on loopback for evaluation only; production uses TLS and signed,
digest-pinned images. See the
[production hosting guide](https://github.com/beyondcommit/tirocrypt/blob/main/website/deployment.html).

Published images (multi-platform, cosign-signed, with SBOM and provenance):

| Image | Purpose |
| --- | --- |
| `ghcr.io/beyondcommit/tirocrypt` | The vault daemon, plus `tirocrypt-cli` and the Kubernetes KMS plugin |
| `ghcr.io/beyondcommit/tirocrypt-portal` | The Admin Portal web console |
| `ghcr.io/beyondcommit/tirocrypt-pkcs11` | Optional HSM helper for hardware-backed unlocking |

## Try the ephemeral dev vault (from source)

For a two-minute look without Docker, install [Rust](https://rustup.rs/) and
run a temporary, in-memory vault:

```sh
git clone https://github.com/beyondcommit/tirocrypt.git
cd tirocrypt
cargo run --locked -p vault-server -- --dev
curl -fsS http://127.0.0.1:8200/v1/sys/health/ready
```

Look for `"status":"ready"`. Dev mode prints a temporary admin token, uses
plaintext on loopback, and discards all data on exit. Use sample data only.

## Documentation

**Documentation website: https://beyondcommit.github.io/tirocrypt/**

- [Website source](website/) · deployed to GitHub Pages by
  `.github/workflows/pages.yml`
- [Server and CLI guide](docs/guide.md) · [Admin Portal](docs/guide.md#admin-portal)
- [Getting started](website/getting-started.html) ·
  [Production deployment](website/deployment.html) ·
  [Developers and SDKs](website/developers.html)
- [REST API](docs/openapi.yaml) · [gRPC API](proto/vault/v1/vault.proto)
- [Kubernetes deployment](deploy/helm/tirocrypt/README.md) ·
  [Verify a release](docs/releases.md) ·
  [OSS launch readiness](docs/oss-readiness.md)

## Project status

TiroCrypt is **v0.1.0**: early, actively developed, and honest about its
limits. Format-preserving FF1 encryption ships behind an explicit experimental
label and is not cleared for production use. The data plane uses approved
algorithm constructions from RustCrypto crates, which are not CMVP-validated
modules, so TiroCrypt makes no FIPS or compliance certification claim; see
[docs/compliance.md](docs/compliance.md). An independent security assessment
is still open and tracked on the [readiness page](website/readiness.html).

## Contributing

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) first, discuss large changes in an issue,
and use synthetic data in tests and examples. For suspected security defects,
do not open a public issue; follow the private reporting process in
[SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
