"""Exercise real kube-apiserver KMS v2 writes and cold reads in a throwaway node."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

IMAGE = "tirocrypt:kms-lab"
MANIFEST = "/etc/kubernetes/manifests/kube-apiserver.yaml"
ROOT = "/opt/tiro-test"
SOCKET = ROOT + "/shared/kms.sock"
CERTS = "/var/lib/minikube/certs"
PREFIX = b"k8s:enc:kms:v2:tirocrypt:"


def run(*args, data=None, timeout=60, quiet=False):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True,
                          stderr=subprocess.PIPE if quiet else None, timeout=timeout).stdout


def wait_for(label, check, timeout=150):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            last = error
        time.sleep(2)
    raise RuntimeError("Timed out waiting for " + label) from last


def configure(manifest):
    replacements = {
        "    - kube-apiserver\n": "    - kube-apiserver\n    - --encryption-provider-config=/kms/config.json\n",
        "    volumeMounts:\n": """    volumeMounts:
    - mountPath: /kms
      name: tiro-kms
      readOnly: true
""",
        "  volumes:\n": """  volumes:
  - hostPath:
      path: /opt/tiro-test/shared
      type: Directory
    name: tiro-kms
""",
    }
    if "--encryption-provider-config" in manifest:
        raise RuntimeError("unexpected existing encryption configuration")
    for old, new in replacements.items():
        if manifest.count(old) != 1:
            raise RuntimeError("unexpected kubeadm manifest layout")
        manifest = manifest.replace(old, new)
    return manifest


def test(profile):
    def node(*args, data=None):
        return run("docker", "exec", "-i", profile, *args, data=data)

    def kubectl(*args, quiet=False):
        return run("kubectl", "--context", profile, "--request-timeout=5s", *args, quiet=quiet)

    def write(path, data):
        node("sh", "-ec", 'umask 077; cat > "$1"', "write", path, data=data)

    def container(name):
        return node("crictl", "ps", "--name", name, "-q").decode().strip()

    def activate(manifest):
        previous = container("kube-apiserver")
        if not previous:
            raise RuntimeError("API server is not running")
        staged = "/etc/kubernetes/tiro-apiserver.next"
        write(staged, manifest.encode())
        node("mv", staged, MANIFEST)

        def replaced():
            current = container("kube-apiserver")
            return (current and current != previous and
                    kubectl("get", "--raw=/readyz", quiet=True).strip() == b"ok")
        wait_for("replacement API server", replaced)

    if kubectl("get", "nodes", "-o", "name").strip() != ("node/" + profile).encode():
        raise RuntimeError("unexpected Kubernetes node")
    manifest = configure(node("cat", MANIFEST).decode())
    node("mkdir", "-m", "700", ROOT, ROOT + "/shared")
    source = run("docker", "create", IMAGE).decode().strip()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for binary in ["tirocryptd", "tirocrypt-kms"]:
                run("docker", "cp", source + ":/usr/local/bin/" + binary, tmp)
                write(ROOT + "/" + binary, (Path(tmp) / binary).read_bytes())
                node("chmod", "700", ROOT + "/" + binary)
    finally:
        run("docker", "rm", source)
    node("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
         "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", ROOT + "/key", "-out", ROOT + "/crt")
    write(ROOT + "/vault.toml", b"""[storage]
backend="memory"
[tls]
cert_path="/opt/tiro-test/crt"
key_path="/opt/tiro-test/key"
[audit.json_file]
path="/opt/tiro-test/audit"
""")
    run("docker", "exec", "-d", profile, ROOT + "/tirocryptd", "--config", ROOT + "/vault.toml")

    def api(path, body=None, token=None):
        # Pass authorization and request bodies over stdin, never in argv.
        config = 'url = "https://127.0.0.1:8200/v1/' + path + '"\n'
        if token:
            config += 'header = "Authorization: Bearer ' + token + '"\n'
        if body is not None:
            config += 'header = "Content-Type: application/json"\n'
            config += "data = " + json.dumps(json.dumps(body)) + "\n"
        return json.loads(node("curl", "-fsS", "--max-time", "5", "--cacert", ROOT + "/crt",
                               "-K", "-", data=config.encode()))

    wait_for("vault", lambda: api("sys/health/live"), 20)
    init = api("sys/init", {"shares": 1, "threshold": 1})
    api("sys/unseal", {"share": init["shares"][0]})
    admin = init["bootstrap_token"]
    ns = "namespaces/default/"
    key = api(ns + "keys", {"name": "kubernetes", "require_aad": True, "allowed_ops": 3}, admin)
    policy = api(ns + "policies", {"name": "kms", "rules": [{"effect": "Allow",
        "key_spec_pattern": "kubernetes", "actions": ["KeyRead", "Encrypt", "Decrypt"]}]}, admin)
    token = api(ns + "tokens", {"name": "kms", "policy_ids": [policy["id"]], "ttl_secs": 900}, admin)
    write(ROOT + "/token", token["token"].encode())
    run("docker", "exec", "-d", profile, ROOT + "/tirocrypt-kms", "--socket", SOCKET,
        "--endpoint", "https://127.0.0.1:8201", "--ca", ROOT + "/crt",
        "--token-file", ROOT + "/token", "--key", "kubernetes", "--key-id", key["id"])
    wait_for("KMS socket", lambda: node("test", "-S", SOCKET) == b"", 15)
    config = {"kind": "EncryptionConfiguration", "apiVersion": "apiserver.config.k8s.io/v1",
              "resources": [{"resources": ["secrets"], "providers": [
                  {"kms": {"name": "tirocrypt", "apiVersion": "v2",
                           "endpoint": "unix:///kms/kms.sock", "timeout": "5s"}},
                  {"identity": {}}]}]}
    write(ROOT + "/shared/config.json", json.dumps(config).encode())
    activate(manifest)
    print("KMS-enabled API server ready", flush=True)
    marker = secrets.token_hex(32).encode()
    probe = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kms-probe"},
             "data": {"payload": base64.b64encode(marker).decode()}}
    run("kubectl", "--context", profile, "-n", "default", "create", "-f", "-",
        data=json.dumps(probe).encode())
    raw = node("crictl", "exec", container("etcd"), "etcdctl", "--endpoints=https://127.0.0.1:2379",
               "--cacert=" + CERTS + "/etcd/ca.crt", "--cert=" + CERTS + "/etcd/server.crt",
               "--key=" + CERTS + "/etcd/server.key", "get", "/registry/secrets/default/kms-probe",
               "--print-value-only")
    if not raw.startswith(PREFIX) or marker in raw or base64.b64encode(marker) in raw:
        raise RuntimeError("etcd record failed KMS v2 framing or plaintext check")
    print("Verified etcd prefix", PREFIX.decode(), "and no raw or base64 marker", flush=True)
    rotated = api(ns + "keys/kubernetes/rotate", {}, admin)
    if rotated["current_version"] != 2:
        raise RuntimeError("vault key did not rotate")
    before = node("cat", ROOT + "/audit").count(b"data.decrypt")
    # Change the static pod spec so kubelet replaces the process and its seed cache.
    activate(manifest.replace("    - kube-apiserver\n", "    - kube-apiserver\n    - --v=1\n"))
    stored = kubectl("-n", "default", "get", "secret", "kms-probe", "-o", "jsonpath={.data.payload}")
    if base64.b64decode(stored, validate=True) != marker:
        raise RuntimeError("cold read did not match")
    if node("cat", ROOT + "/audit").count(b"data.decrypt") <= before:
        raise RuntimeError("missing vault decrypt audit event")
    print("Verified cold Secret read after key rotation and fresh vault decrypt audit event")


def main():
    profile = "tiro-kms-" + secrets.token_hex(4)
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["KUBECONFIG"] = str(Path(tmp) / "config")
        run("docker", "image", "inspect", IMAGE)
        profiles = json.loads(run("minikube", "profile", "list", "-o", "json", quiet=True))
        if any(p.get("Name") == profile for values in profiles.values() for p in (values or [])):
            raise RuntimeError("profile already exists")
        print("Starting isolated profile", profile, flush=True)
        try:
            run("minikube", "start", "-p", profile, "--driver=docker", "--cpus=2",
                "--memory=2304", "--kubernetes-version=v1.37.0", timeout=600)
            test(profile)
        finally:
            run("minikube", "delete", "-p", profile, timeout=180)


if __name__ == "__main__":
    main()
