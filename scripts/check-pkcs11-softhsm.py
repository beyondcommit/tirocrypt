#!/usr/bin/env python3
"""End-to-end SoftHSM2 smoke test for tirocrypt-pkcs11 <-> tirocryptd auto-unseal."""

import argparse
import base64
import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from time import monotonic, sleep

DEFAULT_SOFTHSM_PATHS = (
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    "/usr/local/lib/softhsm/libsofthsm2.so",
)

TEST_USER_PIN = "123456"
TEST_SO_PIN = "654321"
KEY_LABEL = "tirocrypt-root-wrap"


def find_softhsm_lib(explicit: str | None) -> str:
    if explicit:
        if not Path(explicit).is_file():
            raise RuntimeError(f"SoftHSM2 library not found: {explicit}")
        return explicit
    env_lib = os.environ.get("SOFTHSM2_LIB")
    if env_lib and Path(env_lib).is_file():
        return env_lib
    for candidate in DEFAULT_SOFTHSM_PATHS:
        if Path(candidate).is_file():
            return candidate
    raise RuntimeError(
        "libsofthsm2.so not found; install softhsm2 or set SOFTHSM2_LIB/--softhsm-lib"
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_json(
    method: str,
    url: str,
    body: dict | None = None,
    token: str | None = None,
    expected_status: int | tuple[int, ...] = 200,
) -> dict:
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    allowed = (expected_status,) if isinstance(expected_status, int) else expected_status
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        status = err.code
        raw = err.read().decode("utf-8", errors="replace")
    if status not in allowed:
        raise RuntimeError(f"{method} {url} returned HTTP {status} (expected {allowed}): {raw}")
    return json.loads(raw) if raw else {}


def wait_for_helper(sock_path: Path, proc: subprocess.Popen, expected_mech: str) -> None:
    deadline = monotonic() + 15
    last_mode: str | None = None
    while monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"tirocrypt-pkcs11 exited early with code {proc.returncode}")
        if sock_path.exists():
            mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
            if mode != 0o600:
                last_mode = oct(mode)
                sleep(0.05)
                continue
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(sock_path))
                client.sendall(b'{"op":"ping"}\n')
                data = b""
                while not data.endswith(b"\n"):
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            resp = json.loads(data.decode("utf-8"))
            assert resp["ok"] is True, f"ping failed: {resp}"
            assert resp["key_id"] == KEY_LABEL, f"unexpected key_id: {resp}"
            assert resp["mechanism"] == expected_mech, f"unexpected mechanism: {resp}"
            return
        sleep(0.1)
    detail = f" (last observed mode: {last_mode})" if last_mode is not None else ""
    raise RuntimeError(f"Timed out waiting for tirocrypt-pkcs11 socket {sock_path}{detail}")


def wait_for_daemon(base_url: str, proc: subprocess.Popen) -> dict:
    deadline = monotonic() + 20
    while monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"tirocryptd exited early with code {proc.returncode}")
        try:
            return http_json("GET", f"{base_url}/v1/sys/seal-status")
        except Exception:
            sleep(0.15)
    raise RuntimeError(f"Timed out waiting for tirocryptd at {base_url}")


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def write_daemon_config(
    cfg_path: Path,
    rest_port: int,
    grpc_port: int,
    db_path: Path,
    audit_path: Path,
    sock_path: Path,
) -> None:
    cfg_path.write_text(
        f"""
[server]
node_id = "softhsm-test"
rest_listen_addr = "127.0.0.1:{rest_port}"
grpc_listen_addr = "127.0.0.1:{grpc_port}"
metrics_enabled = false

[seal]
type = "pkcs11_uds"
startup_retries = 1
startup_retry_delay_secs = 1

[seal.pkcs11_uds]
socket_path = "{sock_path}"
key_id = "{KEY_LABEL}"
previous_key_ids = []
timeout_secs = 10

[storage]
backend = "sqlite"
database_url = "sqlite://{db_path}?mode=rwc"
max_connections = 4

[audit]
mode = "all_must_succeed"

[audit.json_file]
enabled = true
path = "{audit_path}"
fsync = false

[audit.stdout]
enabled = false

[audit.postgres]
enabled = false

[service]
enable_scheduler = false
""".lstrip(),
        encoding="utf-8",
    )


def print_log_tail(label: str, path: Path, max_lines: int = 40) -> None:
    if not path.exists():
        return
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if lines:
        print(f"--- {label} (last {min(len(lines), max_lines)} lines) ---")
        print("\n".join(lines[-max_lines:]))


def run_mechanism_test(tirocryptd: str, helper_bin: str, softhsm_lib: str, mechanism: str) -> None:
    print(f"=== Testing mechanism: {mechanism} ===")
    tmpdir = Path(tempfile.mkdtemp(prefix=f"tc-softhsm-{mechanism}-"))
    os.chmod(tmpdir, 0o700)
    helper_log = tmpdir / "helper.log"
    daemon_log = tmpdir / "daemon.log"
    helper_proc = None
    daemon_proc = None
    try:
        tokens_dir = tmpdir / "tokens"
        tokens_dir.mkdir(mode=0o700)
        sock_dir = tmpdir / "sock"
        sock_dir.mkdir(mode=0o700)
        sock_path = sock_dir / "pkcs11.sock"
        softhsm_conf = tmpdir / "softhsm2.conf"
        softhsm_conf.write_text(
            f"directories.tokendir = {tokens_dir}\nobjectstore.backend = file\nlog.level = ERROR\n",
            encoding="utf-8",
        )
        pin_file = tmpdir / "pin"
        pin_file.write_text(f"{TEST_USER_PIN}\n", encoding="utf-8")
        os.chmod(pin_file, 0o600)

        env = dict(os.environ, SOFTHSM2_CONF=str(softhsm_conf))
        token_label = f"tc-{mechanism}"

        subprocess.run(
            [
                "softhsm2-util",
                "--init-token",
                "--free",
                "--label",
                token_label,
                "--so-pin",
                TEST_SO_PIN,
                "--pin",
                TEST_USER_PIN,
            ],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "pkcs11-tool",
                "--module",
                softhsm_lib,
                "--token-label",
                token_label,
                "--login",
                "--pin",
                TEST_USER_PIN,
                "--keygen",
                "--key-type",
                "AES:32",
                "--label",
                KEY_LABEL,
                "--id",
                "01",
            ],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        with open(helper_log, "ab") as hf:
            helper_proc = subprocess.Popen(
                [
                    helper_bin,
                    "--socket",
                    str(sock_path),
                    "--library",
                    softhsm_lib,
                    "--token-label",
                    token_label,
                    "--pin-file",
                    str(pin_file),
                    "--key-label",
                    KEY_LABEL,
                    "--mechanism",
                    mechanism,
                ],
                env=env,
                stdout=hf,
                stderr=hf,
            )
        wait_for_helper(sock_path, helper_proc, mechanism)

        rest_port = free_port()
        grpc_port = free_port()
        base_url = f"http://127.0.0.1:{rest_port}"
        db_path = tmpdir / "vault.db"
        audit_path = tmpdir / "audit.jsonl"
        cfg_path = tmpdir / "tirocrypt.toml"
        write_daemon_config(cfg_path, rest_port, grpc_port, db_path, audit_path, sock_path)

        daemon_env = dict(os.environ, TIROCRYPT_CONFIG=str(cfg_path))
        with open(daemon_log, "ab") as df:
            daemon_proc = subprocess.Popen(
                [tirocryptd, "--insecure-allow-plaintext", "--config", str(cfg_path)],
                env=daemon_env,
                stdout=df,
                stderr=df,
            )
        status = wait_for_daemon(base_url, daemon_proc)
        assert status["state"] == "Uninitialized", status

        # 1. Init -> immediately auto-unsealed with mandatory Shamir recovery shares.
        init_resp = http_json(
            "POST", f"{base_url}/v1/sys/init", body={"threshold": 2, "shares": 3}
        )
        assert init_resp["auto_unseal_warning"] is None, init_resp.get("auto_unseal_warning")
        assert init_resp["metadata"]["seal_type"] == "pkcs11_uds", init_resp["metadata"]
        shares = init_resp["shares"]
        token = init_resp["bootstrap_token"]
        assert len(shares) == 3

        status = http_json("GET", f"{base_url}/v1/sys/seal-status")
        assert status["state"] == "Unsealed", status
        assert status["auto_unseal_enabled"] is True, status

        # 2. Create key and encrypt synthetic payload.
        http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys",
            body={"name": "demo", "algorithm": "HkdfAes256Gcm"},
            token=token,
            expected_status=201,
        )
        pt_b64 = base64.b64encode(b"softhsm-round-trip-payload").decode("ascii")
        enc = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/demo/encrypt",
            body={"plaintext": pt_b64},
            token=token,
        )
        ct = enc["ciphertext"]

        # 3. Restart daemon -> auto-unseals automatically and decrypts payload.
        stop_proc(daemon_proc)
        with open(daemon_log, "ab") as df:
            daemon_proc = subprocess.Popen(
                [tirocryptd, "--insecure-allow-plaintext", "--config", str(cfg_path)],
                env=daemon_env,
                stdout=df,
                stderr=df,
            )
        status = wait_for_daemon(base_url, daemon_proc)
        assert status["state"] == "Unsealed", status
        dec = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/demo/decrypt",
            body={"ciphertext": ct},
            token=token,
        )
        assert dec["plaintext"] == pt_b64, "decrypt mismatch after restart auto-unseal"

        # 4. Emergency seal stays Sealed; Shamir recovery shares unseal.
        http_json("POST", f"{base_url}/v1/sys/seal", token=token)
        assert http_json("GET", f"{base_url}/v1/sys/seal-status")["state"] == "Sealed"
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": shares[0]})
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": shares[1]})
        assert http_json("GET", f"{base_url}/v1/sys/seal-status")["state"] == "Unsealed"

        # 5. Re-seal and retry explicit auto-unseal endpoint.
        http_json("POST", f"{base_url}/v1/sys/seal", token=token)
        retry = http_json("POST", f"{base_url}/v1/sys/unseal/auto")
        assert retry["state"] == "Unsealed", retry

        # 6. Quorum rekey rotates recovery shares AND external auto-seal blob.
        rekey_init = http_json(
            "POST",
            f"{base_url}/v1/sys/rekey/init",
            body={"new_shares": 3, "new_threshold": 2},
            token=token,
        )
        nonce = rekey_init["nonce"]
        r1 = http_json(
            "POST", f"{base_url}/v1/sys/rekey/update", body={"nonce": nonce, "share": shares[0]}
        )
        assert r1["complete"] is False
        r2 = http_json(
            "POST", f"{base_url}/v1/sys/rekey/update", body={"nonce": nonce, "share": shares[1]}
        )
        assert r2["complete"] is True
        new_shares = r2["shares"]
        assert len(new_shares) == 3

        # Prove the rekeyed generation's auto-seal blob unwraps cleanly via SoftHSM2.
        http_json("POST", f"{base_url}/v1/sys/seal", token=token)
        retry_rekey = http_json("POST", f"{base_url}/v1/sys/unseal/auto")
        assert retry_rekey["state"] == "Unsealed", retry_rekey
        dec_rekey = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/demo/decrypt",
            body={"ciphertext": ct},
            token=token,
        )
        assert dec_rekey["plaintext"] == pt_b64, "decrypt mismatch after rekey auto-unseal"

        # 7. Migrate pkcs11_uds -> shamir -> pkcs11_uds without re-encrypting DEKs.
        mig_shamir = http_json(
            "POST",
            f"{base_url}/v1/sys/seal/migrate",
            body={"target": "shamir", "shares": new_shares[:2]},
            token=token,
        )
        assert mig_shamir["seal_type"] == "shamir", mig_shamir
        assert mig_shamir["auto_unseal_enabled"] is False, mig_shamir
        mig_auto = http_json(
            "POST",
            f"{base_url}/v1/sys/seal/migrate",
            body={"target": "auto", "shares": new_shares[:2]},
            token=token,
        )
        assert mig_auto["seal_type"] == "pkcs11_uds", mig_auto
        assert mig_auto["auto_unseal_enabled"] is True, mig_auto

        # Prove the migrated generation's auto-seal blob unwraps cleanly via SoftHSM2.
        http_json("POST", f"{base_url}/v1/sys/seal", token=token)
        retry_mig = http_json("POST", f"{base_url}/v1/sys/unseal/auto")
        assert retry_mig["state"] == "Unsealed", retry_mig
        dec2 = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/demo/decrypt",
            body={"ciphertext": ct},
            token=token,
        )
        assert dec2["plaintext"] == pt_b64, "decrypt mismatch after migration auto-unseal"

        # 8. Stop helper, restart daemon -> fails closed to Sealed (does not crash-loop).
        stop_proc(daemon_proc)
        stop_proc(helper_proc)
        helper_proc = None
        with open(daemon_log, "ab") as df:
            daemon_proc = subprocess.Popen(
                [tirocryptd, "--insecure-allow-plaintext", "--config", str(cfg_path)],
                env=daemon_env,
                stdout=df,
                stderr=df,
            )
        status = wait_for_daemon(base_url, daemon_proc)
        assert status["state"] == "Sealed", f"expected fail-closed Sealed, got {status}"
        assert daemon_proc.poll() is None, "daemon crash-looped when helper was down"
        # Shamir recovery still works even while helper is offline!
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": new_shares[0]})
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": new_shares[1]})
        assert http_json("GET", f"{base_url}/v1/sys/seal-status")["state"] == "Unsealed"
        dec3 = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/demo/decrypt",
            body={"ciphertext": ct},
            token=token,
        )
        assert dec3["plaintext"] == pt_b64, "decrypt mismatch after offline Shamir recovery"

        print(f"PASS: {mechanism}")
    except Exception:
        print_log_tail("tirocrypt-pkcs11", helper_log)
        print_log_tail("tirocryptd", daemon_log)
        raise
    finally:
        stop_proc(daemon_proc)
        stop_proc(helper_proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tirocryptd", default="target/debug/tirocryptd")
    parser.add_argument("--pkcs11-helper", default="target/debug/tirocrypt-pkcs11")
    parser.add_argument("--softhsm-lib", default=None)
    parser.add_argument(
        "--mechanism",
        choices=("both", "aes-gcm", "aes-key-wrap-pad"),
        default="both",
    )
    args = parser.parse_args()

    softhsm_lib = find_softhsm_lib(args.softhsm_lib)
    mechanisms = (
        ("aes-gcm", "aes-key-wrap-pad") if args.mechanism == "both" else (args.mechanism,)
    )
    for mech in mechanisms:
        run_mechanism_test(args.tirocryptd, args.pkcs11_helper, softhsm_lib, mech)


if __name__ == "__main__":
    main()
