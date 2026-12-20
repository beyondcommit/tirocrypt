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
