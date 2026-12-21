"""Exercise real kube-apiserver KMS v2 writes and cold reads in a throwaway node."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time

IMAGE = "tirocrypt:kms-lab"
MANIFEST = "/etc/kubernetes/manifests/kube-apiserver.yaml"
ROOT = "/opt/tiro-test"
SOCKET = ROOT + "/shared/kms.sock"
CERTS = "/var/lib/minikube/certs"
PREFIX = b"k8s:enc:kms:v2:tirocrypt:"

ARCHIVE_MAGIC = b"TCBK1"
ARCHIVE_IV_LEN = 16
ARCHIVE_TAG_LEN = 32
ARCHIVE_HEADER_LEN = len(ARCHIVE_MAGIC) + ARCHIVE_IV_LEN + ARCHIVE_TAG_LEN
CHUNK_SIZE = 65536
ALLOWED_BACKUP_MEMBERS = frozenset(("vault.db", "audit"))


def derive_subkeys(master_key):
    if len(master_key) < 16:
        raise ValueError("backup encryption key must be at least 16 bytes")
    enc_key = hashlib.sha256(master_key + b"enc").digest()
    mac_key = hashlib.sha256(master_key + b"mac").digest()
    return enc_key, mac_key


def _create_mode_0600(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)


def encrypt_backup(src_path, dst_path, key_bytes):
    """Encrypt src_path into dst_path with AES-256-CTR + HMAC-SHA256 (TCBK1 Encrypt-then-MAC)."""
    enc_key, mac_key = derive_subkeys(key_bytes)
    iv = secrets.token_bytes(ARCHIVE_IV_LEN)
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    tmp_ct = dst_path.parent / (".%s.ct.%s" % (dst_path.name, secrets.token_hex(6)))
    tmp_out = dst_path.parent / (".%s.tmp.%s" % (dst_path.name, secrets.token_hex(6)))
    try:
        _create_mode_0600(tmp_ct)
        res = subprocess.run(
            [
                "openssl",
                "enc",
                "-e",
                "-aes-256-ctr",
                "-nosalt",
                "-K",
                enc_key.hex(),
                "-iv",
                iv.hex(),
                "-in",
                str(src_path),
                "-out",
                str(tmp_ct),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError("openssl encrypt failed: " + res.stderr.decode("utf-8", errors="replace").strip())

        _create_mode_0600(tmp_out)
        with open(tmp_ct, "rb") as ct_in:
            mac = hmac.new(mac_key, ARCHIVE_MAGIC + iv, hashlib.sha256)
            while True:
                chunk = ct_in.read(CHUNK_SIZE)
                if not chunk:
                    break
                mac.update(chunk)
            tag = mac.digest()

            ct_in.seek(0)
            with open(tmp_out, "wb") as out_f:
                out_f.write(ARCHIVE_MAGIC)
                out_f.write(iv)
                out_f.write(tag)
                shutil.copyfileobj(ct_in, out_f, length=CHUNK_SIZE)
        os.replace(tmp_out, dst_path)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        raise
    finally:
        tmp_ct.unlink(missing_ok=True)


def decrypt_backup(src_path, dst_path, key_bytes):
    """Verify TCBK1 header and HMAC-SHA256 using a single file handle BEFORE decrypting."""
    enc_key, mac_key = derive_subkeys(key_bytes)
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    tmp_out = dst_path.parent / (".%s.tmp.%s" % (dst_path.name, secrets.token_hex(6)))
    try:
        with open(src_path, "rb") as in_f:
            magic = in_f.read(len(ARCHIVE_MAGIC))
            iv = in_f.read(ARCHIVE_IV_LEN)
            expected_tag = in_f.read(ARCHIVE_TAG_LEN)
            if (
                magic != ARCHIVE_MAGIC
                or len(iv) != ARCHIVE_IV_LEN
                or len(expected_tag) != ARCHIVE_TAG_LEN
            ):
                raise ValueError("invalid backup archive header")

            mac = hmac.new(mac_key, magic + iv, hashlib.sha256)
            while True:
                chunk = in_f.read(CHUNK_SIZE)
                if not chunk:
                    break
                mac.update(chunk)
            if not hmac.compare_digest(mac.digest(), expected_tag):
                raise ValueError("backup archive HMAC verification failed")

            in_f.seek(ARCHIVE_HEADER_LEN)
            _create_mode_0600(tmp_out)
            proc = subprocess.Popen(
                [
                    "openssl",
                    "enc",
                    "-d",
                    "-aes-256-ctr",
                    "-nosalt",
                    "-K",
                    enc_key.hex(),
                    "-iv",
                    iv.hex(),
                    "-out",
                    str(tmp_out),
                ],
                stdin=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdin is not None
            try:
                while True:
                    chunk = in_f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    proc.stdin.write(chunk)
                proc.stdin.close()
            except BrokenPipeError:
                pass
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            if proc.wait() != 0:
                raise RuntimeError("openssl decrypt failed: " + stderr.strip())
        os.replace(tmp_out, dst_path)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        raise


def safe_extract_backup(archive_tar, dst_dir, allowed_members=ALLOWED_BACKUP_MEMBERS):
    """Extract only expected regular files from archive_tar into dst_dir with mode 0600."""
    dst_dir = Path(dst_dir)
    expected = set(allowed_members)
    seen = set()
    with tarfile.open(archive_tar, "r") as tf:
        members = tf.getmembers()
        for member in members:
            if member.name not in expected or not member.isfile():
                raise ValueError("unexpected tar member: " + member.name)
            if member.name in seen:
                raise ValueError("duplicate tar member: " + member.name)
            seen.add(member.name)
        if seen != expected:
            missing = sorted(expected - seen)
            raise ValueError("missing backup tar members: " + ", ".join(missing))
        for member in members:
            src = tf.extractfile(member)
            if src is None:
                raise ValueError("unreadable tar member: " + member.name)
            target = dst_dir / member.name
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with src, os.fdopen(fd, "wb") as out_f:
                    shutil.copyfileobj(src, out_f, length=CHUNK_SIZE)
            except Exception:
                target.unlink(missing_ok=True)
                raise
    return sorted(seen)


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


def test(profile, vault_loss=False):
    def node(*args, data=None):
        return run("docker", "exec", "-i", profile, *args, data=data)

    def kubectl(*args, quiet=False):
        return run("kubectl", "--context", profile, "--request-timeout=5s", *args, quiet=quiet)

    def write(path, data):
        node("sh", "-ec", 'umask 077; cat > "$1"', "write", path, data=data)

    def container(name):
        return node("crictl", "ps", "--name", name, "-q").decode().strip()

    def activate(manifest, health_path="/readyz"):
        previous = container("kube-apiserver")
        if not previous:
            raise RuntimeError("API server is not running")
        staged = "/etc/kubernetes/tiro-apiserver.next"
        write(staged, manifest.encode())
        node("mv", staged, MANIFEST)

        def replaced():
            current = container("kube-apiserver")
            return (current and current != previous and
                    kubectl("get", "--raw=" + health_path, quiet=True).strip() == b"ok")
        wait_for("replacement API server", replaced)

    def start_vault():
        if vault_loss:
            run("docker", "exec", "-d", profile, "sh", "-ec",
                'umask 077; echo $$ > "$1"; shift; exec "$@"', "start-vault",
                ROOT + "/vault.pid", ROOT + "/tirocryptd", "--config", ROOT + "/vault.toml")
        else:
            run("docker", "exec", "-d", profile, ROOT + "/tirocryptd", "--config", ROOT + "/vault.toml")

    def stop_vault():
        pid = node("cat", ROOT + "/vault.pid").decode().strip()
        if not pid.isdigit():
            raise RuntimeError("unexpected vault pid")
        node("kill", "-TERM", pid)

        def exited():
            return node("sh", "-c", 'kill -0 "$1" 2>/dev/null || echo gone',
                        "check-pid", pid).strip() == b"gone"
        try:
            wait_for("vault exit", exited, 15)
        except RuntimeError:
            node("kill", "-KILL", pid)
            wait_for("vault forced exit", exited, 10)

    if kubectl("get", "nodes", "-o", "name").strip() != ("node/" + profile).encode():
        raise RuntimeError("unexpected Kubernetes node")
    manifest = configure(node("cat", MANIFEST).decode())
    node("mkdir", "-m", "700", ROOT, ROOT + "/shared")
    binaries = ["tirocryptd", "tirocrypt-kms", "tirocrypt-cli"] if vault_loss else ["tirocryptd", "tirocrypt-kms"]
    source = run("docker", "create", IMAGE).decode().strip()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for binary in binaries:
                run("docker", "cp", source + ":/usr/local/bin/" + binary, tmp)
                write(ROOT + "/" + binary, (Path(tmp) / binary).read_bytes())
                node("chmod", "700", ROOT + "/" + binary)
    finally:
        run("docker", "rm", source)
    node("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
         "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", ROOT + "/key", "-out", ROOT + "/crt")
    if vault_loss:
        vault_toml = b"""[storage]
backend="sqlite"
database_url="sqlite:///opt/tiro-test/vault.db?mode=rwc"
[tls]
cert_path="/opt/tiro-test/crt"
key_path="/opt/tiro-test/key"
[audit.json_file]
enabled=true
path="/opt/tiro-test/audit"
fsync=true
"""
    else:
        vault_toml = b"""[storage]
backend="memory"
[tls]
cert_path="/opt/tiro-test/crt"
key_path="/opt/tiro-test/key"
[audit.json_file]
path="/opt/tiro-test/audit"
"""
    write(ROOT + "/vault.toml", vault_toml)
    start_vault()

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
    if vault_loss:
        init = api("sys/init", {"shares": 3, "threshold": 2})
        api("sys/unseal", {"share": init["shares"][0]})
        api("sys/unseal", {"share": init["shares"][1]})
        audit_pubkey = api("sys/audit-pubkey")["public_key"]
    else:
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
    if not vault_loss:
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
        return

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        snap_db_node = ROOT + "/vault-snap.db"
        snap_audit_node = ROOT + "/audit-snap"
        node("rm", "-f", snap_db_node, snap_audit_node)
        node(
            "sh", "-ec",
            'if command -v sqlite3 >/dev/null 2>&1; then '
            '  escaped=$(printf "%s" "$2" | sed "s/\'/\'\'/g"); '
            '  sqlite3 "$1" "VACUUM INTO \'$escaped\';"; '
            'elif command -v python3 >/dev/null 2>&1; then '
            '  python3 -c \'import sqlite3, sys; c = sqlite3.connect(sys.argv[1], timeout=30, isolation_level=None); c.execute("VACUUM INTO ?", (sys.argv[2],)); c.close()\' "$1" "$2"; '
            'else '
            '  echo "neither sqlite3 nor python3 is installed inside the Minikube node for online VACUUM INTO" >&2; exit 1; '
            'fi',
            "snapshot-db",
            ROOT + "/vault.db",
            snap_db_node,
        )
        # Rotate audit file and signal SIGHUP so the captured snapshot is immutable.
        node("mv", ROOT + "/audit", snap_audit_node)
        pid = node("cat", ROOT + "/vault.pid").decode().strip()
        if not pid.isdigit():
            raise RuntimeError("unexpected vault pid")
        node("kill", "-HUP", pid)
        wait_for("audit log reopen", lambda: node("test", "-f", ROOT + "/audit") == b"", 10)

        snap_db = stage / "vault.db"
        snap_audit = stage / "audit"
        snap_tar = stage / "vault-backup.tar"
        enc_arc = stage / "vault-backup.tar.tcbk"
        for path, remote in ((snap_db, snap_db_node), (snap_audit, snap_audit_node)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out_f:
                out_f.write(node("cat", remote))
        node("rm", "-f", snap_db_node, snap_audit_node)

        with tarfile.open(snap_tar, "w") as tf:
            tf.add(snap_db, arcname="vault.db")
            tf.add(snap_audit, arcname="audit")
        snap_db.unlink()
        snap_audit.unlink()

        backup_key = secrets.token_bytes(32)
        encrypt_backup(snap_tar, enc_arc, backup_key)
        snap_tar.unlink()

        encrypted_bytes = enc_arc.read_bytes()
        for forbidden in (b"seal_metadata", b"sys.init"):
            if forbidden in encrypted_bytes:
                raise RuntimeError("encrypted backup leaked plaintext marker " + forbidden.decode())
        if len(encrypted_bytes) <= ARCHIVE_HEADER_LEN + 8:
            raise RuntimeError("encrypted backup unexpectedly small")
        tamper_out = stage / "tamper.out"
        sentinel = b"preserve-me"
        tamper_out.write_bytes(sentinel)
        for label, pos in (
            ("header", 0),
            ("iv", len(ARCHIVE_MAGIC) + 1),
            ("tag", len(ARCHIVE_MAGIC) + ARCHIVE_IV_LEN + 1),
            ("ciphertext", ARCHIVE_HEADER_LEN + len(encrypted_bytes[ARCHIVE_HEADER_LEN:]) // 2),
        ):
            mutated = bytearray(encrypted_bytes)
            mutated[pos] ^= 0x01
            bad_arc = stage / ("tamper-" + label + ".tcbk")
            bad_arc.write_bytes(mutated)
            try:
                decrypt_backup(bad_arc, tamper_out, backup_key)
            except ValueError:
                if tamper_out.read_bytes() != sentinel:
                    raise RuntimeError("failed decrypt overwrote destination file for " + label)
            else:
                raise RuntimeError("tampered backup was not rejected: " + label)
        print("Verified encrypted backup contains no plaintext markers and rejects tampering", flush=True)

        # Destroy the backing vault, SQLite DB (+ WAL/SHM), and audit log, then drop kube-apiserver seed cache.
        stop_vault()
        node("rm", "-f", ROOT + "/vault.db", ROOT + "/vault.db-wal", ROOT + "/vault.db-shm",
             ROOT + "/audit", ROOT + "/vault.pid")
        # Wait for /livez (not /readyz) because the KMS provider is intentionally down.
        activate(manifest.replace("    - kube-apiserver\n", "    - kube-apiserver\n    - --v=1\n"),
                 health_path="/livez")
        try:
            kubectl("-n", "default", "get", "secret", "kms-probe", "-o", "jsonpath={.data.payload}", quiet=True)
        except subprocess.CalledProcessError:
            print("Verified cold Secret read fails while vault and database are lost", flush=True)
        else:
            raise RuntimeError("cold Secret read unexpectedly succeeded while vault was lost")

        # Restore from encrypted backup into a fresh staging directory and restart the vault.
        restore_dir = stage / "restore"
        restore_dir.mkdir(mode=0o700)
        restored_tar = stage / "vault-restored.tar"
        decrypt_backup(enc_arc, restored_tar, backup_key)
        safe_extract_backup(restored_tar, restore_dir)
        restored_tar.unlink()

        write(ROOT + "/vault.db", (restore_dir / "vault.db").read_bytes())
        write(ROOT + "/audit", (restore_dir / "audit").read_bytes())
        node("chmod", "600", ROOT + "/vault.db", ROOT + "/audit")
        before = node("cat", ROOT + "/audit").count(b"data.decrypt")

        start_vault()
        wait_for("restored vault", lambda: api("sys/health/live"), 20)
        if api("sys/seal-status")["state"] != "Sealed":
            raise RuntimeError("restored vault did not boot Sealed")
        api("sys/unseal", {"share": init["shares"][1]})
        api("sys/unseal", {"share": init["shares"][2]})
        if api("sys/seal-status")["state"] != "Unsealed":
            raise RuntimeError("restored vault did not unseal with 2-of-3 Shamir shares")

        wait_for("API server ready after vault restore",
                 lambda: kubectl("get", "--raw=/readyz", quiet=True).strip() == b"ok", 60)
        stored = wait_for(
            "recovered Secret read",
            lambda: kubectl("-n", "default", "get", "secret", "kms-probe",
                            "-o", "jsonpath={.data.payload}", quiet=True),
            30,
        )
        if base64.b64decode(stored, validate=True) != marker:
            raise RuntimeError("recovered Secret did not match original bytes")
        if node("cat", ROOT + "/audit").count(b"data.decrypt") <= before:
            raise RuntimeError("missing fresh vault decrypt audit event after restore")

        verify_raw = node(ROOT + "/tirocrypt-cli", "audit", "verify",
                          "--pubkey", audit_pubkey, ROOT + "/audit")
        verify_report = json.loads(verify_raw)
        if not verify_report.get("verified") or verify_report.get("signed_events", 0) <= 0:
            raise RuntimeError("restored audit chain verification failed: " + verify_raw.decode())
        print("Verified Secret recovery, fresh decrypt audit event, and valid audit chain after vault loss",
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vault-loss",
        action="store_true",
        help="Test total vault, SQLite DB, and audit-log loss with encrypted backup restoration",
    )
    args = parser.parse_args()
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
            test(profile, vault_loss=args.vault_loss)
        finally:
            run("minikube", "delete", "-p", profile, timeout=180)


if __name__ == "__main__":
    main()
