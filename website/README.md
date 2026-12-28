# TiroCrypt website

Static documentation and marketing site for TiroCrypt, deployed to
GitHub Pages by `.github/workflows/pages.yml` (source: GitHub Actions).

- `index.html`: marketing overview: why TiroCrypt, features, comparison
- `getting-started.html`: dev vault, first encryption, Compose, manual unseal
- `deployment.html`: releases, containers, Helm, config, sealing, backup/HA, air-gap
- `developers.html`: REST/gRPC, CLI, SDKs, Terraform, Kubernetes KMS, Transit compat
- `sdk-python.html` / `sdk-typescript.html` / `sdk-go.html` / `sdk-rust.html`: per-SDK guides starting from installation
- `security.html`: threat model summary, key hierarchy, audit, algorithms
- `readiness.html`: OSS launch readiness summary (full text: `docs/oss-readiness.md`)

No build step. Preview locally with any static server, e.g.:

```sh
python3 -m http.server --directory website 8088
# open http://127.0.0.1:8088
```

Keep claims in sync with the canonical docs (`docs/guide.md`,
`docs/compliance.md`, `THREAT_MODEL.md`, `ROADMAP.md`). FF1 stays
labelled experimental and no FIPS/compliance certification is claimed.
