# IP-001A: Intended implementation scope (factual record)

This document records the factual scope of the intended
implementation for the IP-001 freedom-to-operate workflow. It is
preparation for qualified patent counsel, not a legal opinion, and
nothing in it clears any feature. IP-001B through IP-001F remain
counsel and maintainer work; FF1 and other gated features stay gated
until that work records an approved scope.

## Algorithms in scope

| Family | Implementation | Status |
| --- | --- | --- |
| AES-256-GCM (with HKDF) | RustCrypto `aes-gcm`, `hkdf` | Shipped core |
| AES-256-GCM-SIV | RustCrypto `aes-gcm-siv` | Shipped |
| XChaCha20-Poly1305 | RustCrypto `chacha20poly1305` | Shipped |
| FF1 FPE | In-tree experimental provider over AES | Experimental only; G3 legal/security gate open |
| HMAC-SHA-256 blind index, pseudonyms, audit signing | RustCrypto `hmac`/`sha2`, `ed25519-dalek` | Shipped, research-scoped for search |
| Shamir sealing, envelope key wrapping | In-tree + standard key wrapping | Shipped |

No FF3/FF3-1 encryption, order-preserving/revealing encryption, or
novel primitives are implemented.

## Dependencies

Crates are restricted to the approved allowlist enforced in CI
(`.github/workflows/ci.yml`): RustCrypto primitives, `tokio`,
`axum`/`tonic` transport, `sqlx`, `rustls`, `serde`, and the other
listed crates, plus `cryptoki` isolated to the PKCS#11 helper crate.
Client SDKs add no third-party crypto beyond Go's standard library,
TypeScript WebCrypto plus Node built-ins, and Python's `cryptography`
package for the envelope mode. Exact versions and licenses are in
`Cargo.lock`, each crate's manifest, and the release SPDX SBOMs.

## Deployment models

- Central service: `tirocryptd` exposing REST and gRPC, via Docker
  images, release binaries, or the Helm chart (single-node SQLite or
  multi-replica PostgreSQL).
- SDK modes: remote API calls, and local envelope encryption with
  cached, TTL-bounded data keys (Rust, Go, TypeScript, Python).
- Compatibility and helper processes: Vault/OpenBao Transit-shaped
  API layer, Kubernetes KMS v2 plugin on a Unix socket, and the
  isolated PKCS#11 helper process for HSM-backed seal wrapping.
- Operator tooling: `tirocrypt-cli`, including file transforms, and
  the React admin Portal.

## Distribution models

Source under Apache 2.0; signed per-architecture release archives
with SPDX SBOMs and a cosign-signed checksum manifest; multi-platform
GHCR container images signed by digest; SDK packages in `sdks/`.
Managed hosting or support, if ever offered, is separate from the
software license.

## Open decisions for counsel and maintainers

- **Target distribution jurisdictions: not yet decided.** This is a
  maintainer decision that IP-001B/C needs as input; no jurisdiction
  is approved or excluded by this document.
- Approved FF1 scope, if any: undecided (G3 gate).
- Contributor process (DCO/CLA): not yet adopted.

## What this document does not do

It does not identify or analyze patent claims, assess infringement
or license compatibility, or approve implementation or distribution
of anything. Those determinations belong to IP-001B through IP-001F
with qualified patent counsel.
