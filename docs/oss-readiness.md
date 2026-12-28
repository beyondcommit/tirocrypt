# OSS launch readiness assessment

Assessed 2026-12-24 against the working tree at `cffa7f9` (74 commits ahead
of `origin/main`, tag `v0.1.0` present locally). Verdict first, evidence after.

## Verdict

**Ready to launch publicly as v0.1.0 (early / alpha-grade open source).**
Not ready to claim 1.0, production FF1, or any compliance certification:
and the project, to its credit, does not claim those today.

## What's in place

| Area | Evidence |
| --- | --- |
| License & community | Apache-2.0 `LICENSE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, issue/PR templates, `CODEOWNERS`, Dependabot |
| Security process | `SECURITY.md` with private GHSA reporting, 2-day ack / 5-day triage, maintainer advisory-publication runbook; `THREAT_MODEL.md` with residual risks stated plainly |
| Honest compliance posture | `docs/compliance.md`: approved algorithms ≠ validated modules; RustCrypto crates are **not** CMVP-validated, so no FIPS claim is made |
| CI gates | Clippy `-D warnings`, workspace tests on PostgreSQL 16, dependency allowlist (zero unapproved crates; `cryptoki` isolated to `vault-pkcs11`), OpenAPI/Helm contract check, SoftHSM2 PKCS#11, 3-node HA backup/DR |
| Security CI | `cargo audit`, `cargo deny`, `npm audit`, Trivy image scans, OpenSSF Scorecard |
| Release pipeline | Tag-driven: multi-arch binaries + GHCR images, cosign signatures, SPDX SBOMs, build provenance/attestations, verification steps in `docs/releases.md`, air-gapped upgrade path |
| Code health (checked locally) | Clippy clean; Portal 78/78 tests pass and builds; core crates (core, crypto, service, storage, audit, auth, SDK) all pass |
| Depth of product | REST + gRPC, CLI, Admin Portal, Rust/Python/TypeScript/Go SDKs with shared conformance fixtures, Terraform provider, Kubernetes KMS v2 plugin, Helm chart, Docker Compose |

## Blockers before flipping the switch (in order)

1. **Push and prove the release path.** The 74 local commits are unpushed.
   Push `main`, confirm CI + security workflows are green on that exact
   commit, then run the `docs/releases.md` pre-tag checklist: enable
   private vulnerability reporting, restrict release-tag creation, confirm
   GHCR publish permissions and whether the plan persists artifact
   attestations, and do one end-to-end `v0.1.0` release rehearsal.
2. **Keep the two open gates visibly open.** G3 (independent FF1 review)
   and OPS-005 (independent application/crypto assessment) are not passed.
   FF1 must ship labelled experimental/unauthenticated everywhere it
   appears, it already is in the guide, CLI posture output, and
   compliance doc; keep it that way in all launch copy.
3. **README is too thin for a launch page.** It has a quickstart but no
   feature overview, comparison, badges, or link to the documentation
   site. The website in `website/` now carries that material; link it
   from the README once Pages is enabled.

## Non-blockers worth fixing soon after launch

- No `examples/` directory, runnable samples live in the operator guide
  and `terraform-provider-tirocrypt/examples/`; a small examples folder
  would lower first-run friction.
- SDKs are source-only (Python/TypeScript/Go are not yet published to
  PyPI/npm/pkg.go.dev); say so plainly until they are.
- Portal production bundle is ~513 kB (gzip ~141 kB) with a Vite
  chunk-size warning, cosmetic, not a launch risk.
- Local-only test noise: `vault-api` e2e, `vault-server` seal, and
  `vault-pkcs11` socket tests fail under this machine's sandbox
  (loopback bind `PermissionDenied`, `SUN_LEN` from the long temp path).
  CI on Ubuntu runners is the authoritative signal for those suites.

## Launch checklist (one page)

- [x] Push `main` (done, `34bb556` and later); Docker Release `v0.1.0` run green with signed GHCR images
- [ ] Private vulnerability reporting enabled; tag creation restricted
- [x] Rehearse `v0.1.0` release (Docker Release run 51726325879; digests recorded in `docs/releases.md`)
- [ ] Enable GitHub Pages (source: GitHub Actions), `.github/workflows/pages.yml` deploys `website/`
- [ ] Link the site and add status badges in `README.md`
- [ ] Launch copy keeps FF1 experimental and makes no FIPS/compliance claim
