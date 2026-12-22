# Changelog

## Unreleased

- Added `tirocrypt-cli transform csv`: bounded CSV file transformation (RFC 4180 subset, normalized quoting) sharing the JSON transform's atomic output and fail-closed behavior.

- Added `tirocrypt-cli transform json`: bounded JSON file transformation that encrypts or decrypts one selected field across every record, fails closed on missing or non-string fields before any transform call, and writes output atomically without changing existing file permissions.

- Documented an offline (air-gapped) upgrade procedure in `docs/releases.md`: verify on a connected machine, transfer images by digest, re-verify after transfer, and upgrade with digest-pinned Helm or verified binary archives.

- Added data lineage (`data_lineage`) to all SDKs: maps each PII-bearing field to its kind, evidence basis, and recommended transform from non-sensitive metadata, omitting already-protected fields.

- Added human review of scan findings (`review_scan_findings`) to all SDKs: applies one human decision per finding and returns only confirmed findings for remediation.

- Added `tirocrypt-cli key posture`: server-side key inventory by algorithm and state with experimental-FF1, rotation-overdue, pending-deletion, malformed-metadata, and opt-in stale-key findings (metadata only).

- Added database field inventory (`inventory_database_schema`) to all SDKs: classifies column names from caller-supplied schema metadata, reading no database and no values.

- Added protection evaluation (`evaluate_protection`) to all SDKs: aggregates missed entities and policy-left-exposed findings with recall over caller-labeled synthetic fixtures.

- Added training-dataset protection (`protect_json_dataset`) to all SDKs: applies the prompt-protection policy to every string in structured records with dataset-consistent pseudonyms and per-field findings, without mutating the input.

- Added expiry-aware token inspection (`inspect_token`/`inspect_tokens`) to all SDKs: reports key version and expiry without returning token values, reporting expired tokens instead of rejecting them.

- Added controlled re-identification (`reidentify_text`) to all SDKs: restores only caller-supplied pseudonym pairs in protected output text; unknown pseudonyms stay pseudonymous.

- Added schema-based PII classification (`classify_field_name` and `classify_schema`) to all SDKs: advisory field-name and `format` hints for discovery, at lower confidence than content recognizers.

- Made `tirocrypt-cli policy apply` atomic from the caller's view: full-plan pre-validation, and on any failure a verified compensating rollback (created policies deleted, updated policies restored to their pre-apply rules) that names any policy it could not restore.

- Added JSON Schema combinators (`allOf`, `anyOf`, `oneOf`, `not`) and local-only `$ref` (`#` and `#/...` pointers, cycle-guarded) to the schema validator in all SDKs.

- Added prompt protection (`protect_text`) with per-kind policy actions and conversation-scoped pseudonyms to all SDKs.

- Added data-posture reports and remediation plans over JSON documents to all SDKs.

- Added a scanner evaluation helper (`evaluate_scan`) with precision/recall against labeled synthetic corpora to all SDKs.

- Added token version parsing and authenticated expiring tokens (`tctokexp:v1:`) to all SDKs.

- Added dry-run PII discovery to the Rust SDK (mirrored to Go, TypeScript, and Python): configurable email, card, SSN, and phone recognizers over text and JSON with span and confidence findings that never include matched values.

- Added a scoped `tcidx:v1:` HMAC blind-index helper for exact-match lookup research to all SDKs, with documented leakage properties.

- Added a synthetic-data environment-policy guard to all SDKs, rejecting undeclared and recognized production environment names.

- Expanded the SDK JSON Schema subset across Rust, Go, TypeScript, and Python with length, numeric-range, enum/const, items, and additionalProperties validation.

- Mirrored reversible `tctok:v1:` tokenization across the Go, TypeScript, and Python SDKs, including the unified transform interface.

- Added Rust SDK reversible `tctok:v1:` tokenization backed by local envelope encryption.

- Mirrored JSON Schema subset validation across the Go, TypeScript, and Python SDKs.

- Added Rust SDK JSON Schema subset validation before structured field transforms.

- Mirrored the deterministic synthetic data generator across the Go, TypeScript, and Python SDKs.

- Added a deterministic Rust SDK synthetic data generator for non-production fixtures.

- Mirrored structured JSON selected-field protection across the Go, TypeScript, and Python SDKs.

- Added Rust SDK structured JSON selected-field protection with safe dotted selectors.

- Mirrored the unified transform interface across the Go, TypeScript, and Python SDKs.

- Added a unified Rust SDK transform interface with explicit reversible and irreversible output types.

- Added masking and scoped HMAC pseudonymization helpers to the Go, TypeScript, and Python SDKs, matching the Rust SDK test vector.

- Added Rust SDK redaction, partial masking, and scoped HMAC pseudonymization helpers.

- Added `tirocrypt-cli audit report` for formal access-review aggregation over queryable audit sinks.

- Added `tirocrypt-cli policy drift --file` for read-only create/update/unchanged/extra policy drift reports.

- Added `tirocrypt-cli policy apply --file` for validated, sequential declarative policy create/update with unchanged detection.

- Added `tirocrypt-cli policy plan --file` for dry-run validation of declarative JSON policy plans.

- Added dry-run policy validation across REST, gRPC, CLI, and OpenAPI without persisting policy changes.

- Relicensed the project from MIT to Apache License 2.0 (`LICENSE`, workspace `license = "Apache-2.0"`, SDK package metadata).

- Added Rust SDK (`crates/vault-sdk`) with remote encrypt/decrypt, local `tcsdk:v1:` envelope encryption, and a TTL-bounded zeroizing DEK cache; design in `docs/superpowers/specs/2026-12-20-sdk-transit-design.md`.
- Added Go, TypeScript, and Python SDKs (`sdks/`) with the same envelope format and DEK caching, plus a Vault/OpenBao Transit compatibility layer (`/v1/transit/*`, `[transit_compat]` config).
- Added `tirocrypt-cli audit bundle` evidence bundles and `scripts/check-benchmarks.py` throughput harness.
- Fixed `ha-backup-dr` CI failure by pinning `postgresql-client-16` to match the PostgreSQL 16 service (newer `pg_dump` output is rejected by PG16 `pg_restore`), and de-flaked `vault-pkcs11` socket tests.

- Added active-active cross-node `seal_metadata` synchronization over PostgreSQL `LISTEN/NOTIFY` (`InvalidationEvent::SealMetadataChanged`, `FullFlush` reconnect refresh, bounded peer auto-join preserving emergency `Sealed` state), multi-replica cloud-managed PostgreSQL HA support in the Helm chart (with PDB, anti-affinity, `TIROCRYPT_NODE_ID`, `http_kms`, and native sidecar `pkcs11_uds`), encrypted backup/restore operator runbook in `docs/guide.md`, and the `ha-backup-dr` CI suite (`scripts/check-ha-backup.py`).
- Added pluggable Auto-Unseal (`http_kms` supporting `generic` and Vault/OpenBao `transit` profiles, and `pkcs11_uds` backed by the isolated `tirocrypt-pkcs11` helper crate/binary and `Dockerfile.pkcs11`), additive `0003_auto_unseal.sql` migration, mandatory Shamir recovery shares, `POST /v1/sys/unseal/auto`, `POST /v1/sys/seal/migrate`, CLI commands, Admin Portal recovery UI, and a live SoftHSM2 CI smoke test (`scripts/check-pkcs11-softhsm.py`).
- Replaced `chrono` with `time`. Rust callers now use `OffsetDateTime`. REST timestamps, stored data and signed audit logs retain their existing formats.

- Added loopback-only ephemeral evaluator mode and an authenticated identity endpoint.
- Changed Portal token sign-in to verify identity independently of key-list permissions.
- Added trusted IPv4 and IPv6 proxy networks for REST and gRPC. Audit client addresses now contain an IP without the ephemeral port.
- Documented REST operations in OpenAPI 3.1 and added route coverage checks.
- Added single-node Helm packaging, release signing, provenance, SPDX inventories and security workflows.
