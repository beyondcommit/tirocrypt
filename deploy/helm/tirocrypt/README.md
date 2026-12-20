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
for reader ordering, migration and verification. Encrypted backup recovery
and high availability still need validation before rollout.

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

The in-memory vault, one-share initialization and node-local credentials
are disposable test fixtures. This test covers API server restarts while
the vault remains available. It does not test loss of the vault or node.
If interrupted during cleanup, use the printed random profile name with
`minikube delete -p PROFILE` after verifying the name.
