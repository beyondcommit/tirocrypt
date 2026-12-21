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
`--wait` until operators can unseal the pod. After restarts, unseal again
(unless auto-unseal is configured). Restrict operator and workload traffic
using cluster network policy. The operator service provides discovery of
unready pods, not access control.

## High availability (external cloud-managed PostgreSQL)

By default the chart installs a single-node SQLite `StatefulSet`. For active-active
multi-replica TiroCrypt HA, set `storage.backend: postgres` and `replicas >= 2`.

> **PostgreSQL HA is out of scope for this chart.** Database replication,
> primary failover, and automated snapshots are provided externally by your
> cloud-managed PostgreSQL service (for example AWS RDS Multi-AZ, Google Cloud
> SQL HA, or Azure Database for PostgreSQL Flexible Server). Do not expect this
> chart to deploy or manage PostgreSQL.

Create a Secret holding the PostgreSQL connection string (never put database
credentials in Helm values or ConfigMaps):

```sh
kubectl -n vault create secret generic tirocrypt-pg \
  --from-literal=database-url="postgres://tirocrypt:<password>@<managed-pg-host>:5432/tirocrypt?sslmode=require"
```

Key HA behaviors:

- **Stable pod identities:** The chart still uses a `StatefulSet` in Postgres
  mode and injects `TIROCRYPT_NODE_ID` from `metadata.name`
  (`<release>-vault-0`, `<release>-vault-1`, ...), preserving per-node Ed25519
  audit chains across pod restarts.
- **Stateless pods by default:** When `storage.backend=postgres`,
  `audit.postgres.enabled` defaults to `true` and `audit.jsonFile.enabled`
  defaults to `false`, so no `volumeClaimTemplates` or `/data` mount are
  created. Set `audit.jsonFile.enabled=true` only if you also want per-pod
  local JSONL audit logs backed by a PVC.
- **Disruption & placement resilience:** When `replicas > 1`, the chart
  auto-enables a `PodDisruptionBudget` (`pdb.enabled: null`,
  `pdb.minAvailable: 1`; set `pdb.maxUnavailable` to use `maxUnavailable`
  instead) and applies `podAntiAffinity` on `kubernetes.io/hostname`
  (`antiAffinity: soft` default; supports `soft`, `hard`, or `none`).
- **Validation guards:** The chart rejects `replicas > 1` with `sqlite`,
  `audit.postgres.enabled=true` with `sqlite`, missing Postgres Secret name or
  key, and `storage.postgres.maxConnections < 2` (the invalidation listener
  reserves 1 connection).

### Auto-unseal with `http_kms`

Create Secrets for the KMS bearer token (and optional CA cert or mTLS client
certificate/key pair). Secrets are mounted read-only at mode `0440` and never
rendered into `vault.toml`.

```sh
kubectl -n vault create secret generic tirocrypt-kms-token \
  --from-literal=token="$KMS_BEARER_TOKEN"
```

Example `values-ha-http-kms.yaml`:

```yaml
tlsSecret: vault-tls
replicas: 3
antiAffinity: soft
storage:
  backend: postgres
  postgres:
    databaseUrlSecret:
      name: tirocrypt-pg
      key: database-url
    maxConnections: 16
seal:
  type: http_kms
  startupRetries: 3
  startupRetryDelaySecs: 2
  httpKms:
    profile: generic # or transit
    endpoint: https://kms.internal:8443
    keyId: root-wrap-v2
    previousKeyIds: ["root-wrap-v1"]
    timeoutSecs: 10
    tokenSecret:
      name: tirocrypt-kms-token
      key: token
    # caCertSecret:
    #   name: tirocrypt-kms-ca
    #   key: ca.crt
    # clientTlsSecret:
    #   name: tirocrypt-kms-client-tls # standard kubernetes.io/tls Secret
```

```sh
helm upgrade --install pilot deploy/helm/tirocrypt -n vault \
  -f values-ha-http-kms.yaml --set-string image.digest="$ENGINE_DIGEST"
```

### Auto-unseal with `pkcs11_uds` (native sidecar)

`seal.type: pkcs11_uds` runs `tirocrypt-pkcs11` as a **Kubernetes native
sidecar** (`initContainers` with `restartPolicy: Always`) with a `startupProbe`
checking `test -S /run/tirocrypt-pkcs11/sock/pkcs11.sock` before `tirocryptd`
starts. This requires **Kubernetes ≥ 1.29** (the chart intentionally omits a
`kubeVersion` constraint in `Chart.yaml` so default SQLite installs remain
unrestricted).

Requirements:

- Set `seal.pkcs11.image.tag` or `seal.pkcs11.image.digest` explicitly (the
  chart never defaults to `:latest`).
- Set **exactly one** of `seal.pkcs11.slotId` (`0` is valid; quote values
  greater than `2^53` as strings to avoid YAML float precision loss) or
  `seal.pkcs11.tokenLabel`.
- Provide the HSM User PIN via `seal.pkcs11.pinSecret` (mounted only into the
  `pkcs11` sidecar container at mode `0440` and passed via `--pin-file`).
- Mount your vendor PKCS#11 library (`.so`) and any HSM client config via
  `seal.pkcs11.extraVolumes` / `seal.pkcs11.extraVolumeMounts`, and pass vendor
  environment variables via `seal.pkcs11.extraEnv`. Set
  `seal.pkcs11.tmpEmptyDir: true` if your vendor library needs a writable `/tmp`
  under `readOnlyRootFilesystem: true`.
- Both `vault` and `pkcs11` run as UID/GID `10001` with `fsGroup: 10001`,
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and
  `capabilities.drop: ["ALL"]`, sharing an `emptyDir` at `/run/tirocrypt-pkcs11`
  where `tirocrypt-pkcs11` creates `sock/` (`0700`) and `pkcs11.sock` (`0600`).

Example `values-ha-pkcs11.yaml`:

```yaml
tlsSecret: vault-tls
replicas: 3
storage:
  backend: postgres
  postgres:
    databaseUrlSecret:
      name: tirocrypt-pg
      key: database-url
seal:
  type: pkcs11_uds
  pkcs11:
    image:
      repository: ghcr.io/beyondcommit/tirocrypt-pkcs11
      digest: sha256:... # or tag: v0.1.0
    libraryPath: /opt/hsm/lib/libpkcs11.so
    slotId: 0 # or leave null and set tokenLabel
    keyLabel: root-wrap-v2
    previousKeyIds: ["root-wrap-v1"]
    mechanism: aes-key-wrap-pad # or aes-gcm
    pinSecret:
      name: tirocrypt-hsm-pin
      key: pin
    tmpEmptyDir: true
    extraEnv: []
    extraVolumeMounts:
      - name: hsm-lib
        mountPath: /opt/hsm
        readOnly: true
    extraVolumes:
      - name: hsm-lib
        hostPath:
          path: /opt/hsm
```

`previousKeyIds` is wired into both `vault.toml` (`previous_key_ids`) and
repeatable `--previous-key-label` flags on the `pkcs11` sidecar for zero-downtime
wrapping-key rotation. Keep retired wrapping key IDs in `previousKeyIds` until
all retained backups referencing those key IDs have aged out.

### Rolling upgrades & disaster recovery

- **Rolling upgrades:** `checksum/config` hashes the full rendered `vault.toml`,
  so configuration updates trigger deterministic `StatefulSet` rolling restarts.
  With `replicas > 1`, the `PodDisruptionBudget` preserves minimum availability
  (1 pod by default) during voluntary node drains. Note that setting
  `pdb.enabled: true` with `replicas: 1` and `minAvailable: 1` prevents
  voluntary drains until you lower `minAvailable`, set `maxUnavailable`, or
  disable the PDB. Auto-unseal replicas re-unseal automatically on restart;
  Shamir replicas must be unsealed manually before readiness passes.
- **Disaster recovery:** Back up the external cloud-managed PostgreSQL database
  (automated snapshots / PITR or `pg_dump -Fc`) with authenticated encryption
  and store Shamir recovery shares strictly out-of-band (never alongside backup
  archives or decryption keys). Three-node PostgreSQL HA/DR and SQLite online
  encrypted backup/restore are verified live by `scripts/check-ha-backup.py`;
  live Minikube KMS v2 vault-loss recovery (`scripts/check-kms-etcd.py --vault-loss`)
  requires `minikube` and `kubectl` on the operator's host. See `docs/guide.md`
  for full backup/restore procedures and verification checklists.

## Local macOS test with Minikube

Install Docker, Minikube, kubectl, Helm, OpenSSL 3 and Python 3. Run from
the repository root with Docker running. Keep the test profile and
kubeconfig separate from your usual cluster contexts.

```sh
export MINIKUBE_HOME="$(mktemp -d)"
export KUBECONFIG="$MINIKUBE_HOME/config"
minikube start -p tiro-local --driver=docker --cpus=2 --memory=3072
docker build -t tirocrypt:minikube-test .
minikube -p tiro-local image load tirocrypt:minikube-test
python3 scripts/check-minikube.py
minikube stop -p tiro-local
```

The script installs the chart in a temporary namespace, checks TLS and sealed
readiness, submits two of three shares, and uses the bootstrap token to encrypt
synthetic data. It restarts the test pod, repeats unseal, verifies AEAD and
FF1 recovery from persistent storage, then requests namespace deletion.
This exercises the vault workload. It does not configure the Kubernetes
API server to encrypt etcd through a KMS provider.

### Experimental Kubernetes KMS v2 plugin

For the local integration test, install grpcurl, build the plugin on macOS
and run the following while the profile and test image above are available.

```sh
cargo build --locked --bin tirocrypt-kms
python3 scripts/check-minikube.py --kms
```

The test uses a short-lived scoped token, a local Unix socket, and a TLS
port forward to the vault in Minikube. It calls the three
[KMS v2 RPCs](https://github.com/kubernetes/kms/blob/master/apis/v2/api.proto)
with grpcurl. It checks old and new key versions across rotation, rejects
a mismatched ID and verifies that restoring a missing credential restores
access. The cluster's API server and etcd configuration stay unchanged.

For a control-plane evaluation, run the plugin alongside each API server
and keep the backing vault independently reachable during cluster startup.
Use a dedicated HkdfAes256Gcm key per cluster. Allow Encrypt and Decrypt
on the key and require AAD. Grant the plugin token only KeyRead, Encrypt
and Decrypt for that exact key. Store the raw token in a private file and
replace it atomically before expiry. Use a trusted, private socket directory
(mode 0700) accessible to the plugin and API server. Anyone with socket
access can use the plugin. The socket has mode 0600.

```sh
tirocrypt-kms --socket /run/tirocrypt/kms.sock \
  --endpoint "$VAULT_GRPC_HTTPS_URL" --ca "$CA_PEM_FILE" \
  --token-file "$TOKEN_FILE" --namespace default \
  --key kubernetes --key-id "$KEY_SPEC_UUID"
```

The key ID combines the immutable key spec UUID with the version. Retain
old versions for reads, including recovery from backups. The plugin only
accepts 32-byte seeds and emits no annotations. If it crashes, confirm
the old process is gone before removing a stale socket.

For an isolated fresh cluster the provider entry under
`resources[].providers` would be

```yaml
- kms:
    apiVersion: v2
    name: tirocrypt
    endpoint: unix:///run/tirocrypt/kms.sock
    timeout: 5s
```

This fragment alone cannot migrate existing data. Follow the
[Kubernetes encryption configuration guide](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
for reader ordering, migration and verification. Three-node PostgreSQL HA/DR
and SQLite encrypted backup/restore are verified via
`scripts/check-ha-backup.py`; live Minikube KMS v2 vault-loss recovery is
scripted via `scripts/check-kms-etcd.py --vault-loss` and requires running with
`minikube` and `kubectl` on the operator's host before rollout.

### End-to-end Secret encryption on Minikube

Run from the repository root with Python 3, local Docker, Minikube and kubectl
on PATH. The test creates its own single-node Kubernetes v1.37.0 profile
with two CPUs and 2304 MiB of memory. It uses a temporary kubeconfig and
deletes the generated profile on exit.

```sh
docker build -t tirocrypt:kms-lab .
python3 scripts/check-kms-etcd.py
```

The test starts the vault and plugin directly on the disposable node so
they remain available while kubelet replaces the API server. It adds KMS
v2 as the first provider for Secrets, retaining an identity reader for
objects written before the test. It then performs four checks.

1. Create a synthetic Secret through the Kubernetes API.
2. Read its raw etcd record and verify the `k8s:enc:kms:v2:tirocrypt:`
   prefix and absence of both plaintext and base64 payloads.
3. Rotate the vault key and replace the API server container to clear
   the in-process seed cache.
4. Read the Secret through Kubernetes, compare every byte and check
   for a fresh vault decrypt audit event.

The default mode uses an in-memory vault, one-share initialization and
node-local credentials to cover API server restarts while the vault remains
available. It does not test loss of the vault or node.

To test total backing-vault, database, and audit-log loss with encrypted backup
restoration on the disposable node (requires `sqlite3` or `python3` inside the
Minikube node for online `VACUUM INTO`):

```sh
python3 scripts/check-kms-etcd.py --vault-loss
```

In `--vault-loss` mode the test runs the backing vault on SQLite with Shamir
2-of-3 and an fsynced JSONL audit log, verifies the encrypted Secret in etcd,
captures an online `VACUUM INTO` snapshot plus a `SIGHUP`-rotated audit
snapshot, wraps them in an authenticated `TCBK1` Encrypt-then-MAC archive
(checking for absent plaintext markers and rejecting single-byte tampering),
destroys `tirocryptd`, the database, and the audit log, replaces
`kube-apiserver` to drop its seed cache, confirms cold Secret reads fail,
restores and unseals with 2-of-3 shares, and verifies exact Secret recovery,
a fresh `data.decrypt` audit event, and `tirocrypt-cli audit verify` chain
integrity. It still runs on a single disposable node and does not test loss of
the Kubernetes node or etcd itself.

If interrupted during cleanup, use the printed random profile name with
`minikube delete -p PROFILE` after verifying the name.
