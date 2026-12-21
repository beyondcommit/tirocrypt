# Hybrid ML-KEM Wrapping — Decision Record

Status: **deferred pending an explicit dependency-budget exception.**
No code shipped; this records the decision the roadmap item needs.

## Context

Hybrid wrapping would encapsulate the root/seal wrapping key with
ML-KEM-768 (FIPS 203) alongside the existing X25519/HKDF or AES-KW path,
so wrapped keys stay confidential against a future quantum adversary
(harvest-now/decrypt-later).

## Blocker

The workspace enforces **zero new external Cargo crates** (hardening plan
Global Constraints; CI `verify-deps-and-lint` allowlist). There is no
ML-KEM implementation among the approved crates, and hand-rolling ML-KEM
(NTT, CBD sampling, Fujisaki-Okamoto) without a vetted implementation
would be a cryptographic liability, not a differentiator.

## Options

| Option | Cost | Risk |
| --- | --- | --- |
| A. Approve `ml-kem` (RustCrypto) as a scoped exception, only in `vault-crypto` | One crate + audit of its `zeroize`/feature use; CI allowlist update | Lowest crypto risk; breaks the zero-deps rule by exception |
| B. Vendor a reviewed ML-KEM implementation into `vault-crypto` | Large review surface, ongoing maintenance | High — bespoke PQ crypto |
| C. Defer until the dependency budget is revisited for v0.2 | None now | Harvest-now exposure remains for wrapped keys at rest |

## Recommendation

Option A, gated on: (1) maintainer approval recorded here, (2) hybrid
combiner design (ML-KEM shared secret || existing KEK via HKDF with a
new domain separator, never ML-KEM alone), (3) ciphertext format version
bump with backward-compatible unwrap of v1 wraps, (4) test vectors from
the FIPS 203 / ACVP examples. Until (1) lands, Option C is the status quo
and this item stays open on the roadmap.
