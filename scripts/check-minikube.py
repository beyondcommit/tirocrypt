"""Test the Helm chart on a local Docker-backed Minikube without storing vault secrets."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def run(*args):
    return subprocess.check_output(args, text=True, timeout=180).strip()


@contextmanager
def forwarded(k, cert):
    process = subprocess.Popen([*k, "port-forward", "pod/pilot-vault-0", ":8200",
                                "--address", "127.0.0.1", "--pod-running-timeout=120s"],
                               stdout=subprocess.PIPE, text=True)
    try:
        line = process.stdout.readline()
        if " -> " not in line:
            raise RuntimeError("port-forward failed")
        base = "https://" + line.split()[2] + "/v1/"
        context = ssl.create_default_context(cafile=cert)

        def call(path, body=None, status=200, token=None):
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            req = Request(base + path, None if body is None else json.dumps(body).encode(), headers)
            try:
                response = urlopen(req, context=context, timeout=5)
            except HTTPError as error:
                response = error
            with response:
                if response.status != status:
                    raise RuntimeError(f"{path} returned HTTP {response.status}, expected {status}")
                return json.load(response)
        call("sys/health/live")
        call("sys/health/ready", status=503)
        yield call
    finally:
        process.terminate()
        process.wait(timeout=10)


def test(profile, tag):
    profiles = json.loads(run("minikube", "profile", "list", "-o", "json"))
    if not any(p["Name"] == profile and p["Config"]["Driver"] == "docker" for p in profiles["valid"]):
        raise RuntimeError("expected a local Docker-backed Minikube profile")
    ns = "tiro-smoke-" + secrets.token_hex(5)
    k = ["kubectl", "--context", profile, "-n", ns]
    run(*k, "create", "namespace", ns)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp)/"tls.crt", Path(tmp)/"tls.key"
            run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext",
                f"subjectAltName=IP:127.0.0.1,DNS:pilot-vault.{ns}.svc,DNS:pilot-vault-ops.{ns}.svc",
                "-keyout", key, "-out", cert)
            run(*k, "create", "secret", "tls", "vault-tls", "--cert", cert, "--key", key)
            run("helm", "install", "pilot", "deploy/helm/tirocrypt", "--kube-context", profile,
                "-n", ns, "--set", "tlsSecret=vault-tls,image.repository=tirocrypt",
                "--set-string", "image.tag=" + tag)
            for cycle in range(2):
                run(*k, "wait", "--for=create", "pod/pilot-vault-0", "--timeout=90s")
                run(*k, "wait", "--for=jsonpath={.status.phase}=Running", "pod/pilot-vault-0", "--timeout=120s")
                with forwarded(k, cert) as call:
                    if cycle == 0:
                        init = call("sys/init", {"shares": 3, "threshold": 2})
                    for share in init["shares"][:2]:
                        call("sys/unseal", {"share": share})
                    call("sys/health/ready")
                    admin = init["bootstrap_token"]
                    call("auth/self", token=admin)
                    path = "namespaces/default/keys"
                    if cycle == 0:
                        call(path, {"name": "sample"}, 201, admin)
                        encrypted = call(path + "/sample/encrypt", {"plaintext": "aGVsbG8="}, token=admin)
                        call(path, {"name": "tokens", "algorithm": "FpeFf1", "ff1_format": "ssn"}, 201, admin)
                        source = {"plaintext": "MTIzLTQ1LTY3ODk=", "aad": "dGVuYW50MDE="}
                        token = call(path + "/tokens/encrypt", source, token=admin)
                        value = token["ciphertext"]
                        if len(value) != 11 or value[3] != "-" or value[6] != "-":
                            raise RuntimeError("FF1 lost SSN formatting")
                    else:
                        token["aad"] = source["aad"]
                        recovered = call(path + "/tokens/decrypt", token, token=admin)
                        if recovered["plaintext"] != source["plaintext"]:
                            raise RuntimeError("FF1 recovery failed")
                        plain = call(path + "/sample/decrypt", encrypted, token=admin)
                        if plain["plaintext"] != "aGVsbG8=":
                            raise RuntimeError("data did not survive restart")
                    run(*k, "wait", "--for=condition=Ready", "pod/pilot-vault-0", "--timeout=60s")
                if cycle == 0:
                    run(*k, "delete", "pod", "pilot-vault-0", "--wait=true")
            print("Passed TLS, probes, quorum unseal, authentication and persistent AEAD and FF1 decryption after restart")
    except Exception:
        print(run(*k, "get", "pod,pvc"))
        raise
    finally:
        run(*k[:3], "delete", "namespace", ns, "--wait=false")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="tiro-local")
    parser.add_argument("--tag", default="minikube-test")
    args = parser.parse_args()
    test(args.profile, args.tag)
