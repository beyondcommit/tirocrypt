# Release and verification

The release workflow accepts stable tags of the form `vMAJOR.MINOR.PATCH`.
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
