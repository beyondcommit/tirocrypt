# Compliance-enabling documentation

This page supports a customer's own compliance work. It is not a
compliance certification, and using TiroCrypt does not make any
deployment automatically compliant with any regulation or standard.

## Approved algorithms vs. validated modules

These are different things, and TiroCrypt claims only the first:

- An **approved algorithm** is a construction published by a standards
  body (for example AES-256-GCM in NIST SP 800-38D) that a FIPS 140-3
  validated module is permitted to implement.
- A **validated cryptographic module** is a specific implementation
  that has been tested and listed by the CMVP. Validation attaches to
  the module and its exact version and configuration, not to an
  algorithm name.

TiroCrypt's data-plane cryptography is implemented in-process with
RustCrypto crates. Those crates are **not** CMVP-validated modules.
Therefore no TiroCrypt configuration is currently a FIPS-validated
configuration, and none has been evaluated as one. Key wrapping and
seal protection can be anchored in an external KMS or HSM (HTTP-KMS
profiles or the PKCS#11 helper), but data-plane encryption still runs
in the `tirocryptd` process; anchoring the seal does not turn the
data plane into a validated module.

## Algorithm inventory

| Algorithm (key spec) | Construction | Provider | Standards status |
| --- | --- | --- | --- |
| `HkdfAes256Gcm` | HKDF + AES-256-GCM envelope AEAD | `hkdf`, `aes-gcm` | Approved constructions (SP 800-56C, SP 800-38D); module not validated |
| `Aes256GcmSiv` | AES-256-GCM-SIV AEAD | `aes-gcm-siv` | RFC 8452; not a FIPS-approved mode |
| `XChaCha20Poly1305` | XChaCha20-Poly1305 AEAD | `chacha20poly1305` | RFC 8439; not a FIPS-approved algorithm |
| `FpeFf1` | FF1 format-preserving encryption | in-tree experimental provider | SP 800-38G construction; experimental, G3 gate open, not cleared for production |

Supporting primitives: SHA-2 (`sha2`), HMAC (`hmac`, FIPS 198-1
construction), HKDF (`hkdf`), and Ed25519 audit signatures
(`ed25519-dalek`, FIPS 186-5 algorithm). Shamir secret sharing for
sealing is not a FIPS mechanism. TLS uses `rustls`.

Deployments that must avoid non-approved algorithms should restrict
key creation to `HkdfAes256Gcm` and treat the other algorithms as
opt-in exceptions. `tirocrypt-cli key posture` flags `FpeFf1` keys as
`experimental_algorithm` so the exception stays visible.

## What the project provides for compliance work

- Tamper-evident, Ed25519-signed audit chains with offline
  verification and evidence bundles (`tirocrypt-cli audit bundle`).
- Signed release artifacts, SPDX SBOMs, and build provenance (see
  [release verification](releases.md)).
- Key and policy posture reporting (`tirocrypt-cli key posture`,
  `tirocrypt-cli policy drift`) and SDK-side data posture,
  remediation plans, and data lineage that carry metadata only,
  never payload values.
- Documented backup, restore, and offline upgrade procedures
  ([guide](guide.md), [releases](releases.md)).

What it does not provide: a validated cryptographic module, an
evaluated FIPS-capable configuration, regulatory certifications, or
automatic compliance for any framework. Those remain deployment and
organizational responsibilities.
