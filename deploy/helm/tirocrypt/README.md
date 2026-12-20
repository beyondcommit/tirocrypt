# TiroCrypt Helm chart

This chart runs one non-root engine with a retained ReadWriteOnce volume for
SQLite and the JSONL audit log. It needs a dynamic storage provisioner or a
matching volume. Do not scale this SQLite deployment. Back up and test restoration
of the volume, and store shares separately.

Create a TLS Secret named `vault-tls` in the target namespace with keys
`tls.crt` and `tls.key`. Include the client and operator service DNS names
in the certificate. For release name `pilot` in namespace `vault`, these
include `pilot-vault.vault.svc` and `pilot-vault-ops.vault.svc`.

```sh
helm upgrade --install pilot deploy/helm/tirocrypt -n vault \
  --set tlsSecret=vault-tls --set-string image.digest="$ENGINE_DIGEST"
```

Set `ENGINE_DIGEST` to the verified sha256 digest of a published engine image.
Alternatively set `image.tag` to an available release tag. Use `imagePullSecrets`
for private packages. The chart supports `storage.className`, `storage.size`,
`trustedProxies` and `resources` overrides.

Initialize once and submit shares through the internal operator service on
HTTPS port 8200. The ordinary service routes to ready pods only. Avoid Helm
`--wait` until operators can unseal the pod. After restarts, unseal again.
Restrict operator and workload traffic using cluster network policy. The
operator service provides discovery of unready pods, not access control.
