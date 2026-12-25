# Changelog

## Unreleased

- Added YAML policy files (POL-001, partial): `tirocrypt-cli policy` rules files (`--rules-file`) and plan files (`policy plan`/`apply`/`drift`, `audit inventory --plan`) with a `.yaml` or `.yml` extension now parse as YAML via the user-approved `serde_yaml` crate (added to the workspace dependency budget and CI allowlist; every other file keeps the historical JSON parsing, and `--rules-json` stays JSON-only). A YAML plan parses into the same typed rules as its JSON equivalent and produces the same canonical plan hash, so an `--approved-hash` binds either representation; the post-parse checks (non-empty plan, non-blank and unique policy names) and server-side rule validation are shared, and malformed, empty, multi-document, or unknown-enum YAML fails closed. One documented divergence: YAML scalars coerce to their text form for string fields (`name: 123` means the policy `123`), where JSON rejects non-string scalars — the coerced value is exactly what the plan hash binds, and the behavior is pinned by a test. Field/context policy fields remain open.

- Extended TRN-004 (still partial): the JSON Schema subset validated by all four SDKs before field transforms now includes `pattern` (unanchored search), with shared conformance cases covering anchored/unanchored matches, non-string values (keyword ignored for matching, but a malformed or non-string `pattern` still fails closed even then). The `regex` crate (user-approved) was added to the workspace dependency budget and CI allowlist for the Rust SDK; Go uses stdlib RE2, TypeScript native RegExp, and Python stdlib `re`. Engine note: Rust/Go reject backreferences and look-around as schema errors while TypeScript/Python accept them (pinned per SDK in each suite), and `\d`/`\w`/`\s`, `$`-anchor, and `.`-newline semantics also diverge, so portable schemas should use explicit ASCII classes such as `[0-9]` and `[a-z]`; external `$ref`s remain deliberately unsupported and TRN-004 stays partial while full JSON Schema does not ship.

- Completed POST-001: deprecated-algorithm findings now ship as an operator-declared list — `tirocrypt-cli key posture --deprecated-algorithms hkdf-aes256-gcm,...` (also on `audit inventory`, whose embedded posture report honors it) flags every key using an algorithm the operator's policy has retired, alongside the existing experimental-FF1, rotation-overdue, pending-deletion, malformed-metadata, and opt-in stale-key findings. Which algorithms count as deprecated is deliberately the operator's declaration, mirroring the opt-in stale-key threshold; an FF1 key declared deprecated carries both findings.

- Unified the DISC-003 scanner evaluation corpus into the shared cross-SDK conformance fixtures (INT-001, partial): the `evaluate_scan` corpus (6 labeled cases pinning precision/recall at 0.8) was hardcoded identically in the Go, TypeScript, and Python suites; it now lives once in `sdks/conformance/fixtures.json` and is asserted by all four SDK suites, including Rust, which had no conformance coverage of it. The four duplicated local tests were removed, and every suite pins the corpus size so a deleted case fails instead of silently shrinking coverage.

- Added explicit algorithm policy fields (POL-001, partial): policy rules may now carry an `algorithms` list restricting the rule to keys (or key-creation requests) using those algorithms — empty means any, and policies, plan files, and stored rules written before the field existed remain valid. Enforcement is two-phase in the service (a potential probe before key load — plausible grant or cluster admin, short-circuited by any unrestricted Deny — then exact evaluation against the key's algorithm) across encrypt, decrypt, rewrap, data-key, batch, key-create, and key-import paths; the probe deliberately still lets an algorithm-scoped caller distinguish a missing key from a denied one, a bounded existence signal accepted for scoped grants. Duplicate algorithms, and restrictions combined with actions they cannot apply to (anything outside Encrypt, Decrypt, Rewrap, RewrapDataKey, GenerateDataKey, DecryptDataKey, KeyCreate), are rejected at policy write. The field ships in REST/OpenAPI, gRPC (proto field 4, `Unspecified` rejected in restriction lists), the CLI (`--algorithms` on `policy create/validate/update` plus plan files, with drift treating an absent field and an empty list as equal), and the Terraform `tirocrypt_policy` resource. Two upgrade notes: an `--approved-hash` recorded by an older CLI for a plan that uses `algorithms` no longer matches (the old CLI ignored the unknown field when hashing), so re-review and re-approve such plans once — hashes of unrestricted plans are unchanged, and within this CLI an absent field, an empty list, and a reordered list all hash identically; and an old gRPC client that reads a policy and writes it back drops `algorithms`, widening the rule — upgrade gRPC clients before relying on restrictions. YAML policy files and field/context policy fields remain open.

- Completed AI-007: adversarial protection evaluation now ships as a synthetic labeled corpus (`protection_adversarial` in the shared conformance fixtures: malicious prompts, malicious documents, compromised-agent output, and model-generated text) asserted by all four SDK conformance suites through `evaluate_protection` with the default policy — missed=0, left_exposed=0 over 17 labeled entities — with a regenerable published benchmark in `docs/protection-benchmark.md` (`cargo run --locked -p vault-sdk --example protection_benchmark`). The corpus is synthetic only and the results are not a general privacy claim; obfuscated values remain known recognizer misses.

- Added a live SQLite connector for field inventory (DISC-002, partial): `tirocrypt-cli discovery sqlite --database <file> [--sample-rows <n>]` runs fully offline, opens the database read-only via sqlx, classifies tables/columns with the SDK's `inventory_database_schema`, and optionally content-scans up to n sampled text values per table — the report carries table/column metadata, classifications, kinds, and counts only, and sampled values never appear in it. SaaS and warehouse connectors remain open.

- Added a Terraform provider in `terraform-provider-tirocrypt/` (INT-006, partial): `tirocrypt_namespace`, `tirocrypt_key_spec`, `tirocrypt_policy`, and `tirocrypt_policy_binding` resources over the REST API with import support and a sensitive token setting. Key/policy resources were verified against a local dev server (apply, empty second plan, destroy); namespace and binding support is covered by local provider tests. Namespace destroy removes state only because the server has no namespace deletion API.

- Documented the security advisory publishing process in `SECURITY.md` (OPS-005, partial): private GHSA drafting, CVSS/CVE assessment, fix verification against CI gates, signed patch release followed by advisory publication, and embargo discipline. The independent assessment half of OPS-005 remains open.

- Completed KEY-009 (BYOK): new REST operations `POST /v1/namespaces/{ns}/keys/import-token` (single-use five-minute import token with an ephemeral wrap key, audited as `key.import_token`) and `POST /v1/namespaces/{ns}/keys/import` (consumes the token at the first unwrap attempt, re-wraps the DEK under the namespace KEK, audits `key.import`), plus `tirocrypt-cli key import --dek-file` which wraps the DEK locally and never prints key material. FF1 material cannot be imported; tokens live only in memory and are dropped on seal. OpenAPI now covers 58 operations.

- Completed AI-004: `protect_tool_calls` now ships in all four SDKs, applying the dataset protection pipeline to tool-call payloads (structured inputs, JSON-encoded argument strings, and plain-text outputs). Stringified arguments are protected as text, so they stay valid JSON and bytes outside replaced spans — including numeric literals — are preserved exactly; a shared conformance vector pins the behavior. (An earlier structural re-serialization design was dropped after review showed it normalized or corrupted numeric literals differently across SDKs.)

- Added redacted event tracking to all SDKs (AI-007, partial): `protection_events` summarizes finding kinds into count-only events (kind, policy action, count) in canonical kind order, asserted by a shared conformance vector. Events never carry values, spans, paths, or text, so they are safe to log where the protected content is not.

- Marked TRN-005 complete: the deterministic synthetic-data generator with reserved example ranges and the production-environment guard ship in all four SDKs with a shared conformance record vector; there is no server-side synthetic-data surface, so the SDK guard is the enforcement point.

- Marked SEARCH-001 complete: the scoped HMAC blind-index research helper and its documented leakage ship in all four SDKs with a shared conformance vector; server-side deployment remains SEARCH-002.

- Marked DISC-003 complete: dry-run detection, `evaluate_scan` false-positive/negative evaluation, `review_scan_findings` human review, and `remediation_plan` recommended actions ship in all four SDKs with a published detection-quality benchmark; no automatic destructive transformation exists.

- Extended the coordinated migration pass to `tirocrypt-cli transform csv` (MIG-006, partial): `--column` is now repeatable with the same guarantees as the JSON connector (all columns collected and validated before any transform call, duplicate columns rejected, one atomic write, per-column reconciliation), plus `--require-unique` on input values (empty cells count as values). Summary output reports `columns` and `total_values`; single-column invocations also keep the previous `column` key.

- Added coordinated multi-field migration to `tirocrypt-cli transform json` (MIG-006, partial): `--selector` is now repeatable (duplicate and overlapping selectors are rejected), every selected field of every record is validated before any transform call, and all fields are written in one atomic pass. New `--require-unique` fails closed on duplicate input values per field. Summary output now reports `selectors` and `total_values`; single-selector invocations also keep the previous `selector` key.

- Extended `tirocrypt-cli audit inventory` with `--plan <file>` (POST-001): the unified encryption inventory now also carries policy drift findings, computed exactly as `policy drift` (server-validated plan; nameless server policies fail closed). Without `--plan` the report is unchanged.

- Completed DIST-004: `docs/releases.md` now documents an air-gapped configuration profile (Shamir seal, single-node SQLite, loopback listeners, no outbound telemetry) and offline dependency mirroring for source builds (`cargo vendor` plus `--offline --locked`, verified against this workspace).

- Removed the patent/legal-review track (IP-001 freedom-to-operate workflow and legal gates) from the roadmap per owner decision; FF1 remains gated on independent cryptographic review only.

- Added `tirocrypt-cli audit inventory`: namespace encryption inventory combining key posture, policy names, and service-token status counts (metadata only, no residency claim).

- Added hash-bound plan approval to the CLI: `policy plan` prints a canonical `plan_hash`, and `policy apply --approved-hash <hash>` refuses to apply a plan that changed after review, before any server call.

- Extended the cross-SDK conformance suite with a fixed local-envelope vector that all four SDKs must open to the same plaintext, proving envelope-format compatibility across SDKs.

- Added batch properties to the file transform connectors: `--dry-run` (validate and count, no transform calls, no output), `--max-retries` for transient 429/5xx errors, and reconciliation of transformed values against server outputs before writing.

- Closed an SDK parity gap: recognizer-subset scans (`scan_json_kinds`, plus public `ScanJSONKinds`) now exist in the Go, TypeScript, and Python SDKs as they already did in Rust, with shared conformance vectors covering them.

- Added a shared cross-SDK conformance suite (`sdks/conformance/fixtures.json`) asserted by the Rust, Go, TypeScript, and Python SDK test suites.

- Documented vendor exit (`docs/vendor-exit.md`): compatibility limits and the authorized decrypt/re-encrypt procedure for leaving TiroCrypt or entering from Vault/OpenBao Transit.

- Added compliance-enabling documentation (`docs/compliance.md`): algorithm inventory and an explicit approved-algorithm vs. validated-module distinction, with no evaluated FIPS-capable configuration claimed.

- Published a reproducible detection-quality benchmark (`docs/detection-benchmark.md`, generated by the Rust SDK `detection_benchmark` example over a fixed synthetic corpus with labeled known misses).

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
