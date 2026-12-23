# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Use [GitHub Private Vulnerability Reporting](https://github.com/beyondcommit/tirocrypt/security/advisories/new).
If reporting is unavailable, ask a maintainer to enable it without disclosing the issue.
Use synthetic inputs and redact credentials, shares, keys and customer data.

Include as much of the following as possible:

- Affected component or crate (e.g. `vault-crypto`, `vault-api`, `vault-auth`).
- Version or commit SHA.
- Steps to reproduce or a minimal proof of concept.
- Security impact assessment (confidentiality, integrity, availability, tenant isolation).

## Response Timeline

- **Initial acknowledgment:** within 2 business days.
- **Triage and severity assessment:** within 5 business days.
- **Remediation plan or patch release:** coordinated with the reporter based on severity.

## Scope

In scope:

- Cryptographic flaws (AEAD misuse, nonce reuse, KDF domain separation, key commitment, Shamir threshold seal, `SK_gen` wrapping/rekey, Ed25519 audit chain verification).
- Authentication, authorization, RBAC policy evaluation, and namespace/tenant isolation bypasses.
- Secret leakage in logs, errors, debug formatting, metrics, or API responses.
- Memory hygiene issues involving key material (`SecretBytes`, `zeroize`).
- Storage integrity or SQL injection issues in SQLite/PostgreSQL backends.
- TLS/mTLS configuration and denial-of-service defects in REST/gRPC APIs.

Out of scope:

- Vulnerabilities requiring physical access to an already-compromised host with unsealed root memory.
- Denial of service requiring unauthenticated volumetric network saturation beyond application-level rate limiting.
- Issues in third-party dependencies with no reachable impact on TiroCrypt.

## Disclosure Policy

Please allow maintainers a reasonable window to investigate and release a fix before
publicly disclosing vulnerability details. We credit reporters in release notes unless
anonymity is requested.

## Publishing Security Advisories (maintainers)

When a report is confirmed, maintainers publish a GitHub Security Advisory
(GHSA) so downstream users can find affected and fixed versions in one place:

1. **Draft privately.** Open a draft advisory from the private report; keep
   discussion in the private fork or advisory thread. Never discuss
   unpatched details in public issues, commits, or release notes.
2. **Assess.** Record affected versions (from the supported-versions table
   above), the affected component, and a CVSS severity. Decide whether a
   CVE is warranted — request one through the GHSA draft for anything
   rated high or critical, or that affects the cryptographic core, auth,
   or tenant isolation.
3. **Fix and verify.** Land the fix on a private branch where possible,
   with a regression test. The fix must pass the full CI gates (workspace
   tests, clippy, dependency allowlist, OpenAPI check) before release.
4. **Release, then publish.** Cut a signed patch release (see
   `docs/releases.md` for signing and verification), then publish the
   advisory in the same window, listing: affected versions, the fixed
   version, severity, a description that lets operators assess exposure
   without enabling exploitation, mitigations if any, and reporter
   credit (unless anonymity was requested). Reference the advisory ID in
   the release notes and in `CHANGELOG.md`.
5. **Embargo discipline.** If a reporter or another maintainer requests
   an embargo date, no public mention — including commit messages,
   changelog entries, or version bumps that hint at the issue — lands
   before that date. Release-blocking findings from independent
   assessments follow this same path.

An advisory is only published for a fixed version that users can
actually deploy; if no fix can be shipped, publish the advisory with
mitigations instead of waiting indefinitely.
