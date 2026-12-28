# Release and verification

The release workflow accepts stable tags of the form `vMAJOR.MINOR.PATCH`.
To publish only the three container images (`tirocrypt`, `tirocrypt-portal`,
`tirocrypt-pkcs11`) without binaries or the Helm chart, run the
**Docker Release** workflow (`.github/workflows/docker-release.yml`) from the
Actions tab with a stable tag; it builds multi-platform images, pushes them to
GHCR, signs each index digest with cosign, and attaches SBOM/provenance.

First Docker Release run (2026-12-25,
[run 51726325879](https://github.com/beyondcommit/tirocrypt/actions/runs/51726325879),
commit `34bb556`) published `v0.1.0` / `0.1.0` for `linux/amd64` and
`linux/arm64`. Index digests:

| Image | Digest |
| --- | --- |
| `ghcr.io/beyondcommit/tirocrypt` | `sha256:10412ad1e89be96935b92ca1de7eab3a1b3326d773e305956ad4be59b83dcb77` |
| `ghcr.io/beyondcommit/tirocrypt-portal` | `sha256:fe44eeee078280c63a851d02f914544dfd42918343c6329a2449a49ade1b9748` |
| `ghcr.io/beyondcommit/tirocrypt-pkcs11` | `sha256:610dabf0aad0b475b753eec83c571088e70ab13fb071514fe75f8101f4fb7c3b` |

Two operational notes from that run:

- **Attestations did not persist for the v0.1.0 run.** GitHub returned
  "Feature not available for the beyondcommit organization" because
  artifact attestations are not available for a private repository on
  this plan. The steps are `continue-on-error`, so the release is intact:
  cosign signatures and BuildKit SBOM/provenance attached to the images
  are present. The repository is going public before launch, so from the
  first post-launch release attestations should persist and
  `gh attestation verify` applies; for the v0.1.0 images, treat cosign
  verification as the signature check.
- **Image builds are slow under QEMU.** The main image took about 1h45m
  because the `linux/arm64` build is emulated. Before the next image
  release, split the matrix to build arm64 on a native `ubuntu-24.04-arm`
  runner, as the `binaries` job already does.
Before the first tag, enable private vulnerability reporting and GitHub Actions,
grant the repository permission to publish both GHCR packages, review the
CODEOWNERS account's write access, and restrict creation of release tags.
The workflow needs GitHub artifact attestations, an OIDC token for signing,
and Linux amd64 and arm64 runners. Check that these are available for the
repository's visibility and plan. Set the intended visibility of both packages.

CI and security jobs must pass before distribution. Native Linux builds bundle
the daemon and CLI together per architecture. GHCR publishes the engine and
Portal as multi-platform images with BuildKit SPDX inventories and provenance.
Cosign signs image index digests and the checksum manifest covering the Linux
archives, SPDX files and Helm package. GitHub attestations associate build
provenance with the archives and image digests and SBOMs with the Linux archives.
Scorecard runs separately on main and weekly.

Note: GitHub artifact attestations require a plan that offers them for
private repositories. On plans without that feature the attestation steps
are best-effort (`continue-on-error`) and the release still ships cosign
signatures plus BuildKit SBOM/provenance attached to the GHCR images. The
`gh attestation verify` commands below only succeed where attestations
were persisted.

## Verify a downloaded release

Set `TAG` to the reviewed release tag. Use an empty directory. These commands
expect GitHub CLI and Cosign. Stop at the first failure.

```bash
set -eu
repo=beyondcommit/tirocrypt
identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/${TAG:?Set TAG}"
issuer=https://token.actions.githubusercontent.com
gh release download "$TAG" -R "$repo"
cosign verify-blob --bundle SHA256SUMS.bundle --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" SHA256SUMS
sha256sum --check SHA256SUMS
for archive in *.tar.gz *.tgz; do
  gh attestation verify "$archive" --repo "$repo"
done
```

For containers, set `DIGEST` to the chosen image index digest including
`sha256:`. Verify each package separately, then deploy the verified digest.

```bash
image="ghcr.io/$repo@$DIGEST"
cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$image"
gh attestation verify "oci://$image" --repo "$repo"
```

Use `ghcr.io/beyondcommit/tirocrypt-portal` for the Portal image. A valid
signature establishes the workflow identity. It does not certify that a build
is free of defects.

## Offline (air-gapped) upgrade

Release assets are self-contained: per-architecture binary archives
(`tirocrypt-linux-{amd64,arm64}.tar.gz`, plus the PKCS#11 helper archive),
their SPDX SBOMs, the Helm chart package, and `SHA256SUMS` with its cosign
bundle (`SHA256SUMS.bundle`). No step below needs network access on the
air-gapped host. Building from source offline is not supported by the
release assets — deploy the prebuilt, verified artifacts.

1. **Verify on a connected machine.** Download the release and run the
   full verification above (cosign bundle, `sha256sum --check`, and
   attestations where the plan persisted them). Record the verified image
   index digest for each image. Pull each image **by that digest**, verify
   it with cosign, and export it for transfer:

   ```bash
   docker pull "ghcr.io/beyondcommit/tirocrypt@$DIGEST"
   cosign verify --certificate-identity "$identity" \
     --certificate-oidc-issuer "$issuer" "ghcr.io/beyondcommit/tirocrypt@$DIGEST"
   docker save "ghcr.io/beyondcommit/tirocrypt@$DIGEST" -o tirocrypt-image.tar
   sha256sum tirocrypt-image.tar >> TRANSFER-SHA256SUMS
   ```

   Add the release assets and `TRANSFER-SHA256SUMS` to the same approved
   transfer media. Bring the `cosign` and `sha256sum` tool binaries through
   the same verified transfer if the air-gapped host lacks them; never
   download tooling on the air-gapped host.

2. **Re-verify after transfer.** On the air-gapped host, before installing
   anything: `sha256sum --check SHA256SUMS` for the release assets and
   `sha256sum --check TRANSFER-SHA256SUMS` for the image archives. Load
   each image (`docker load -i tirocrypt-image.tar`) and confirm the
   loaded image digest equals the digest recorded in step 1
   (`docker image inspect`). A mismatch stops the upgrade.

3. **Back up first.** Follow the backup procedure in the
   [operator guide](guide.md) for the deployment's storage backend, and
   keep the previous release's verified assets available for rollback.

4. **Upgrade.** For Helm, install the transferred chart package with the
   image pinned by digest (`image.repository` plus `image.digest` from
   step 1, `image.tag` empty) so the cluster never resolves a tag. For
   binary installs, replace `tirocryptd`/`tirocrypt-cli` (and
   `tirocrypt-pkcs11` where used) from the verified archive. With
   `replicas >= 2`, upgrade one replica at a time and confirm `/health`
   and `/ready` plus a key list on each before continuing; single-node
   deployments restart once and are re-unsealed (or auto-unsealed) as
   usual. Check the release notes for storage-migration compatibility
   before upgrading; migrations so far are additive, but do not assume
   an older binary can read a store already migrated by a newer one —
   that is what the step-3 backup is for.

5. **Verify and retain.** Run `tirocrypt-cli key list` and
   `tirocrypt-cli key posture` against the upgraded node, and confirm the
   audit chain still verifies. Rollback is redeploying the previous
   verified digest or binary archive — keep those assets, plus this
   release's, until the upgraded deployment has passed its own backup
   cycle. Report the deployed version and digest through whatever
   change record the air-gapped environment uses; the artifacts carry
   no telemetry and phone nothing home.

## Offline source builds (dependency mirroring)

The prebuilt artifacts above are the supported air-gapped deployment
path. If a source build is required, mirror the dependencies on a
connected machine and transfer them with the source tree:

1. On the connected machine, from a clean checkout of the release tag:
   `cargo vendor vendor` and save the `.cargo/config.toml` snippet it
   prints (it replaces the crates.io source with the `vendor/`
   directory). Record `sha256sum Cargo.lock` in the transfer manifest.
2. Transfer the source tree, the `vendor/` directory, the snippet, and
   the toolchain installer for the version pinned in
   `rust-toolchain.toml` through the same verified transfer as the
   release assets.
3. On the air-gapped host, install the pinned toolchain, place the
   snippet at `.cargo/config.toml` in the checkout, and build with
   `cargo build --release --offline --locked`. The `--locked` flag
   refuses any dependency change, and `--offline` refuses any network
   fetch, so a build that starts has exactly the mirrored inputs.
   (Verified for this workspace: `cargo vendor` plus an
   `--offline --locked` check build against the vendored sources.)

## Air-gapped configuration profile

A single-node air-gapped deployment needs no external service:

- `TIROCRYPT_STORAGE_BACKEND=sqlite` with a local `TIROCRYPT_DATABASE_URL`;
  no database server is contacted.
- `TIROCRYPT_SEAL_TYPE=shamir` (the default): unsealing is a local
  operator action with recovery shares, so no KMS endpoint is needed.
  The `http_kms` and `pkcs11_uds` seal types contact an external
  endpoint or helper and are only for sites that provide one locally.
- Listeners default to loopback (`127.0.0.1:8200` REST, `127.0.0.1:8201`
  gRPC). Widen them only to the site's isolated network, and keep the
  metrics listener unset or loopback-only (`TIROCRYPT_METRICS_ENABLED`
  may also be set to `false`).
- No configuration option enables outbound telemetry; audit output is
  the local JSON file or PostgreSQL sinks described in the
  [operator guide](guide.md).
