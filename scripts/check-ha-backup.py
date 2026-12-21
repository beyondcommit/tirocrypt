#!/usr/bin/env python3
"""End-to-end 3-node PostgreSQL HA, node-loss, and encrypted backup/restore suite."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from time import monotonic, sleep

ARCHIVE_MAGIC = b"TCBK1"
ARCHIVE_IV_LEN = 16
ARCHIVE_TAG_LEN = 32
ARCHIVE_HEADER_LEN = len(ARCHIVE_MAGIC) + ARCHIVE_IV_LEN + ARCHIVE_TAG_LEN
CHUNK_SIZE = 65536


def derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    if len(master_key) < 16:
        raise ValueError("backup encryption key must be at least 16 bytes")
    enc_key = hashlib.sha256(master_key + b"enc").digest()
    mac_key = hashlib.sha256(master_key + b"mac").digest()
    return enc_key, mac_key


def _write_mode_0600(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        if path.exists():
            path.unlink(missing_ok=True)
        raise


def encrypt_backup(src_path: Path, dst_path: Path, key_bytes: bytes) -> None:
    """Encrypts src_path into dst_path using AES-256-CTR + HMAC-SHA256 (Encrypt-then-MAC)."""
    enc_key, mac_key = derive_subkeys(key_bytes)
    iv = secrets.token_bytes(ARCHIVE_IV_LEN)
    dst_path = Path(dst_path)
    tmp_ct = dst_path.parent / f".{dst_path.name}.ct.{secrets.token_hex(6)}"
    tmp_out = dst_path.parent / f".{dst_path.name}.tmp.{secrets.token_hex(6)}"
    try:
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
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"openssl encrypt failed: {res.stderr.strip()}")

        mac = hmac.new(mac_key, ARCHIVE_MAGIC + iv, hashlib.sha256)
        with open(tmp_ct, "rb") as ct_in:
            while True:
                chunk = ct_in.read(CHUNK_SIZE)
                if not chunk:
                    break
                mac.update(chunk)
        tag = mac.digest()

        fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as out_f, open(tmp_ct, "rb") as ct_in:
            out_f.write(ARCHIVE_MAGIC)
            out_f.write(iv)
            out_f.write(tag)
            shutil.copyfileobj(ct_in, out_f, length=CHUNK_SIZE)
        os.replace(tmp_out, dst_path)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        dst_path.unlink(missing_ok=True)
        raise
    finally:
        tmp_ct.unlink(missing_ok=True)


def decrypt_backup(src_path: Path, dst_path: Path, key_bytes: bytes) -> None:
    """Verifies header and HMAC-SHA256 tag BEFORE decrypting src_path into dst_path."""
    enc_key, mac_key = derive_subkeys(key_bytes)
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    tmp_out = dst_path.parent / f".{dst_path.name}.tmp.{secrets.token_hex(6)}"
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
            actual_tag = mac.digest()
            if not hmac.compare_digest(actual_tag, expected_tag):
                raise ValueError("backup archive HMAC verification failed")

        fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        with open(src_path, "rb") as in_f:
            in_f.seek(ARCHIVE_HEADER_LEN)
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
                raise RuntimeError(f"openssl decrypt failed: {stderr.strip()}")
        os.replace(tmp_out, dst_path)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        dst_path.unlink(missing_ok=True)
        raise


def _prf_ctr(key: bytes, iv: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(key, iv + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


class MockHttpKmsServer:
    """Loopback generic-profile HTTP/KMS mock with authenticated AAD-bound wrapping."""

    def __init__(self, active_key_id: str, previous_key_ids: list[str] | None = None) -> None:
        self.active_key_id = active_key_id
        self.previous_key_ids = list(previous_key_ids or [])
        self.token = secrets.token_urlsafe(24)
        self.online = True
        self._keys: dict[str, bytes] = {
            kid: secrets.token_bytes(32) for kid in [active_key_id, *self.previous_key_ids]
        }
        self._lock = threading.Lock()

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                with parent._lock:
                    online = parent.online
                if not online:
                    self._send_json(503, {"error": "kms unavailable"})
                    return

                auth = self.headers.get("Authorization", "")
                expected_auth = f"Bearer {parent.token}"
                if not hmac.compare_digest(auth, expected_auth):
                    self._send_json(401, {"error": "unauthorized"})
                    return

                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "invalid content length"})
                    return
                if length <= 0 or length > 65536:
                    self._send_json(400, {"error": "invalid body size"})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))

                if self.path == "/wrap":
                    kid = body.get("key_id")
                    if kid != parent.active_key_id or kid not in parent._keys:
                        self._send_json(400, {"error": "unknown active key_id"})
                        return
                    pt = base64.b64decode(body["plaintext_b64"])
                    aad = base64.b64decode(body["aad_b64"])
                    wrapped = parent.wrap_bytes(kid, pt, aad)
                    self._send_json(
                        200,
                        {
                            "ciphertext_b64": base64.b64encode(wrapped).decode("ascii"),
                            "key_id": kid,
                            "mechanism": "mock-hmac-ctr",
                        },
                    )
                elif self.path == "/unwrap":
                    kid = body.get("key_id")
                    if kid not in parent._keys:
                        self._send_json(403, {"error": "disallowed key_id"})
                        return
                    blob = base64.b64decode(body["ciphertext_b64"])
                    aad = base64.b64decode(body["aad_b64"])
                    try:
                        pt = parent.unwrap_bytes(kid, blob, aad)
                    except ValueError:
                        self._send_json(400, {"error": "unwrap authentication failed"})
                        return
                    self._send_json(200, {"plaintext_b64": base64.b64encode(pt).decode("ascii")})
                else:
                    self._send_json(404, {"error": "not found"})

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def _key_subkeys(self, key_id: str) -> tuple[bytes, bytes]:
        master = self._keys[key_id]
        return (
            hashlib.sha256(master + b"wrap-enc").digest(),
            hashlib.sha256(master + b"wrap-mac").digest(),
        )

    def wrap_bytes(self, key_id: str, pt: bytes, aad: bytes) -> bytes:
        enc_key, mac_key = self._key_subkeys(key_id)
        iv = secrets.token_bytes(16)
        stream = _prf_ctr(enc_key, iv, len(pt))
        ct = bytes(a ^ b for a, b in zip(pt, stream))
        kid_b = key_id.encode("utf-8")
        mac_input = (
            len(kid_b).to_bytes(2, "big")
            + kid_b
            + len(aad).to_bytes(4, "big")
            + aad
            + iv
            + ct
        )
        tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
        return iv + tag + ct

    def unwrap_bytes(self, key_id: str, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < 48:
            raise ValueError("truncated wrapped blob")
        enc_key, mac_key = self._key_subkeys(key_id)
        iv = blob[:16]
        expected_tag = blob[16:48]
        ct = blob[48:]
        kid_b = key_id.encode("utf-8")
        mac_input = (
            len(kid_b).to_bytes(2, "big")
            + kid_b
            + len(aad).to_bytes(4, "big")
            + aad
            + iv
            + ct
        )
        actual_tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
        if not hmac.compare_digest(actual_tag, expected_tag):
            raise ValueError("wrapped blob MAC mismatch")
        stream = _prf_ctr(enc_key, iv, len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream))

    def set_online(self, online: bool) -> None:
        with self._lock:
            self.online = online

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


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
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        status = err.code
        raw = err.read().decode("utf-8", errors="replace")
    if status not in allowed:
        raise RuntimeError(f"{method} {url} returned HTTP {status} (expected {allowed}): {raw}")
    return json.loads(raw) if raw else {}


def wait_for_daemon(base_url: str, proc: subprocess.Popen, timeout_secs: float = 25) -> dict:
    deadline = monotonic() + timeout_secs
    last_err: Exception | None = None
    while monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"tirocryptd exited early with code {proc.returncode}")
        try:
            return http_json("GET", f"{base_url}/v1/sys/seal-status")
        except Exception as err:
            last_err = err
            sleep(0.15)
    raise RuntimeError(f"Timed out waiting for tirocryptd at {base_url}: {last_err}")


def wait_for_seal_status(
    base_url: str,
    proc: subprocess.Popen,
    predicate,
    desc: str,
    timeout_secs: float = 20,
) -> dict:
    deadline = monotonic() + timeout_secs
    last = None
    while monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"tirocryptd exited early with code {proc.returncode} waiting for {desc}")
        last = http_json("GET", f"{base_url}/v1/sys/seal-status")
        if predicate(last):
            return last
        sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {desc} on {base_url}; last={last}")


def stop_proc(proc: subprocess.Popen | None, sig: int | None = None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if sig is not None:
        proc.send_signal(sig)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def print_log_tail(label: str, path: Path, max_lines: int = 50) -> None:
    if not path.exists():
        return
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if lines:
        print(f"--- {label} (last {min(len(lines), max_lines)} lines) ---")
        print("\n".join(lines[-max_lines:]))


def replace_db_name(pg_url: str, db_name: str) -> str:
    parsed = urllib.parse.urlsplit(pg_url)
    return urllib.parse.urlunsplit(parsed._replace(path=f"/{db_name}"))


def run_psql(pg_url: str, sql: str) -> str:
    res = subprocess.run(
        ["psql", pg_url, "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"psql failed: {res.stderr.strip()}")
    return res.stdout.strip()


def format_pg_timestamp(ts_base: str, ts_us: str) -> str:
    us = int(ts_us)
    if us == 0:
        return f"{ts_base}Z"
    if us % 1000 == 0:
        return f"{ts_base}.{us // 1000:03d}Z"
    return f"{ts_base}.{us:06d}Z"


def export_pg_audit_jsonl(pg_url: str, out_path: Path) -> list[dict]:
    sql = """
SELECT json_build_object(
    'event_id', event_id,
    'node_id', node_id,
    'boot_id', boot_id,
    'seq', seq,
    'ts_base', to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS'),
    'ts_us', to_char(timestamp AT TIME ZONE 'UTC', 'US'),
    'request_id', request_id,
    'namespace_id', namespace_id,
    'principal_id', principal_id,
    'auth_method', auth_method,
    'action', action,
    'resource_key_spec', resource_key_spec,
    'resource_key_version', resource_key_version,
    'outcome', outcome,
    'error_code', error_code,
    'aad_sha256', aad_sha256,
    'client_addr', client_addr,
    'details_json', details_json,
    'chain_status', chain_status,
    'prev_hash', prev_hash,
    'event_hash', event_hash,
    'signature', signature
)::text
FROM audit_events
ORDER BY node_id ASC, seq ASC, timestamp ASC;
""".strip()
    raw = run_psql(pg_url, sql)
    events: list[dict] = []
    with open(out_path, "w", encoding="utf-8") as fh:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            ts_base = row.pop("ts_base")
            ts_us = row.pop("ts_us")
            details = row.pop("details_json")
            row["timestamp"] = format_pg_timestamp(ts_base, ts_us)
            if details is not None:
                row["details"] = details
            events.append(row)
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    return events


def run_cli_audit_verify(cli_bin: str, pubkey_b64: str, jsonl_path: Path) -> dict:
    res = subprocess.run(
        [cli_bin, "audit", "verify", "--pubkey", pubkey_b64, str(jsonl_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"tirocrypt-cli audit verify failed (rc={res.returncode}):\n"
            f"stdout: {res.stdout}\nstderr: {res.stderr}"
        )
    return json.loads(res.stdout)


def assert_no_plaintext_markers(archive_path: Path, markers: tuple[bytes, ...]) -> None:
    data = archive_path.read_bytes()
    for marker in markers:
        if marker in data:
            raise AssertionError(f"encrypted backup leaked plaintext marker {marker!r}")


def assert_tampered_archives_rejected(archive_path: Path, key_bytes: bytes, tmpdir: Path) -> None:
    raw = bytearray(archive_path.read_bytes())
    assert len(raw) > ARCHIVE_HEADER_LEN + 8, "archive unexpectedly small"
    positions = {
        "header": 0,
        "iv": len(ARCHIVE_MAGIC) + 1,
        "tag": len(ARCHIVE_MAGIC) + ARCHIVE_IV_LEN + 1,
        "ciphertext": ARCHIVE_HEADER_LEN + len(raw[ARCHIVE_HEADER_LEN:]) // 2,
    }
    for label, pos in positions.items():
        bad_arc = tmpdir / f"tampered-{label}.tcbk"
        bad_out = tmpdir / f"tampered-{label}.out"
        mutated = bytearray(raw)
        mutated[pos] ^= 0x01
        bad_arc.write_bytes(mutated)
        try:
            decrypt_backup(bad_arc, bad_out, key_bytes)
        except ValueError:
            assert not bad_out.exists(), f"partial output left behind for {label} tamper"
        else:
            raise AssertionError(f"tampered archive ({label}) was not rejected")


def write_pg_config(
    cfg_path: Path,
    rest_port: int,
    grpc_port: int,
    db_url: str,
    kms_endpoint: str,
    token_file: Path,
    key_id: str,
) -> None:
    text = f"""
[server]
node_id = "default-overridden-by-env"
rest_listen_addr = "127.0.0.1:{rest_port}"
grpc_listen_addr = "127.0.0.1:{grpc_port}"
metrics_enabled = false

[rate_limit]
enabled = true
requests_per_sec = 500
burst = 1000
unseal_requests_per_sec = 50
unseal_burst = 100

[seal]
type = "http_kms"
startup_retries = 3
startup_retry_delay_secs = 1

[seal.http_kms]
profile = "generic"
endpoint = "{kms_endpoint}"
key_id = "{key_id}"
previous_key_ids = []
token_file = "{token_file}"
timeout_secs = 5
allow_insecure_http = true

[storage]
backend = "postgres"
database_url = "{db_url}"
max_connections = 8

[audit]
mode = "all_must_succeed"

[audit.json_file]
enabled = false

[audit.stdout]
enabled = false

[audit.postgres]
enabled = true

[service]
enable_scheduler = true
scheduler_poll_secs = 1
min_rotation_interval_secs = 2
""".lstrip()
    _write_mode_0600(cfg_path, text.encode("utf-8"))


def write_sqlite_config(
    cfg_path: Path,
    node_id: str,
    rest_port: int,
    grpc_port: int,
    db_path: Path,
    audit_path: Path,
) -> None:
    text = f"""
[server]
node_id = "{node_id}"
rest_listen_addr = "127.0.0.1:{rest_port}"
grpc_listen_addr = "127.0.0.1:{grpc_port}"
metrics_enabled = false

[rate_limit]
enabled = true
requests_per_sec = 500
burst = 1000
unseal_requests_per_sec = 50
unseal_burst = 100

[seal]
type = "shamir"

[storage]
backend = "sqlite"
database_url = "sqlite://{db_path}?mode=rwc"
max_connections = 4

[audit]
mode = "all_must_succeed"

[audit.json_file]
enabled = true
path = "{audit_path}"
fsync = true

[audit.stdout]
enabled = false

[audit.postgres]
enabled = false

[service]
enable_scheduler = false
""".lstrip()
    _write_mode_0600(cfg_path, text.encode("utf-8"))


def spawn_node(
    tirocryptd: str,
    cfg_path: Path,
    log_path: Path,
    node_id: str,
) -> subprocess.Popen:
    env = dict(os.environ, TIROCRYPT_CONFIG=str(cfg_path), TIROCRYPT_NODE_ID=node_id)
    with open(log_path, "ab") as lf:
        return subprocess.Popen(
            [tirocryptd, "--insecure-allow-plaintext", "--config", str(cfg_path)],
            env=env,
            stdout=lf,
            stderr=lf,
        )


def test_backup_helper_self_check(tmpdir: Path) -> None:
    src = tmpdir / "helper-src.bin"
    enc = tmpdir / "helper-enc.tcbk"
    dec = tmpdir / "helper-dec.bin"
    sample = b"seal_metadata key_specs sys.init audit_events " + secrets.token_bytes(4096)
    src.write_bytes(sample)
    key = secrets.token_bytes(32)
    encrypt_backup(src, enc, key)
    assert_no_plaintext_markers(enc, (b"seal_metadata", b"key_specs", b"sys.init", b"audit_events"))
    assert_tampered_archives_rejected(enc, key, tmpdir)
    decrypt_backup(enc, dec, key)
    assert dec.read_bytes() == sample, "backup helper round-trip mismatch"


def run_postgres_ha_dr(tirocryptd: str, cli_bin: str, admin_pg_url: str) -> None:
    print("=== Running postgres-ha-dr (3-node HA + node loss + encrypted backup/DR) ===")
    tmpdir = Path(tempfile.mkdtemp(prefix="tc-pg-ha-dr-"))
    os.chmod(tmpdir, 0o700)
    suffix = secrets.token_hex(4)
    ha_db = f"tc_ha_{suffix}"
    dr_db = f"tc_dr_{suffix}"
    ha_url = replace_db_name(admin_pg_url, ha_db)
    dr_url = replace_db_name(admin_pg_url, dr_db)
    key_id = "tirocrypt-root-wrap"
    kms = MockHttpKmsServer(active_key_id=key_id)
    procs: dict[str, tuple[subprocess.Popen, str, Path]] = {}
    logs: dict[str, Path] = {}
    try:
        test_backup_helper_self_check(tmpdir)
        kms.start()
        token_file = tmpdir / "kms.token"
        _write_mode_0600(token_file, f"{kms.token}\n".encode("utf-8"))

        run_psql(admin_pg_url, f'DROP DATABASE IF EXISTS "{ha_db}" WITH (FORCE);')
        run_psql(admin_pg_url, f'CREATE DATABASE "{ha_db}";')

        # 1. Start 3 nodes sharing the same Postgres DB.
        def start_pg_node(node_id: str, db_url: str) -> tuple[subprocess.Popen, str]:
            rest_port = free_port()
            grpc_port = free_port()
            cfg_path = tmpdir / f"{node_id}.toml"
            log_path = tmpdir / f"{node_id}.log"
            logs[node_id] = log_path
            write_pg_config(cfg_path, rest_port, grpc_port, db_url, kms.endpoint, token_file, key_id)
            proc = spawn_node(tirocryptd, cfg_path, log_path, node_id)
            url = f"http://127.0.0.1:{rest_port}"
            procs[node_id] = (proc, url, log_path)
            return proc, url

        p0, u0 = start_pg_node("node-0", ha_url)
        p1, u1 = start_pg_node("node-1", ha_url)
        p2, u2 = start_pg_node("node-2", ha_url)

        for nid, (proc, url, _) in list(procs.items()):
            st = wait_for_daemon(url, proc)
            assert st["state"] == "Uninitialized", f"{nid} expected Uninitialized, got {st}"

        # 2. Init on node-0 -> peers auto-join to Unsealed without restart.
        init = http_json("POST", f"{u0}/v1/sys/init", body={"threshold": 2, "shares": 3})
        assert init["auto_unseal_warning"] is None, init.get("auto_unseal_warning")
        assert init["metadata"]["seal_type"] == "http_kms", init["metadata"]
        shares = init["shares"]
        boot_token = init["bootstrap_token"]
        assert len(shares) == 3

        assert http_json("GET", f"{u0}/v1/sys/seal-status")["state"] == "Unsealed"
        for nid, proc, url in (("node-1", p1, u1), ("node-2", p2, u2)):
            st = wait_for_seal_status(
                url,
                proc,
                lambda s: s["state"] == "Unsealed" and s["seal_type"] == "http_kms",
                f"{nid} auto-join Unsealed",
            )
            assert st["generation"] == 1, st

        # 3. Cross-node LISTEN/NOTIFY: namespace, AEAD, FF1, policy, scoped token, rotate, disable, revoke.
        ns = "app-ha"
        http_json("POST", f"{u0}/v1/namespaces", body={"name": ns}, token=boot_token, expected_status=201)
        http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys",
            body={"name": "aead-k", "algorithm": "HkdfAes256Gcm"},
            token=boot_token,
            expected_status=201,
        )
        http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys",
            body={"name": "ff1-ssn", "algorithm": "FpeFf1", "ff1_format": "ssn"},
            token=boot_token,
            expected_status=201,
        )
        pol = http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/policies",
            body={
                "name": "app-pol",
                "rules": [
                    {
                        "effect": "Allow",
                        "key_spec_pattern": "*",
                        "actions": ["Encrypt", "Decrypt"],
                    }
                ],
            },
            token=boot_token,
            expected_status=201,
        )
        tok_resp = http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/tokens",
            body={"name": "app-tok", "policy_ids": [pol["id"]], "ttl_secs": 3600},
            token=boot_token,
            expected_status=201,
        )
        app_tok = tok_resp["token"]
        app_tok_id = tok_resp["metadata"]["id"]

        aead_pt = base64.b64encode(b"ha-aead-synthetic-payload").decode("ascii")
        ff1_pt = base64.b64encode(b"123-45-6789").decode("ascii")
        ff1_aad = base64.b64encode(b"tenant01").decode("ascii")

        aead_enc = http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys/aead-k/encrypt",
            body={"plaintext": aead_pt},
            token=app_tok,
        )
        aead_ct = aead_enc["ciphertext"]
        assert aead_enc["key_version"] == 1

        ff1_enc = http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys/ff1-ssn/encrypt",
            body={"plaintext": ff1_pt, "aad": ff1_aad},
            token=app_tok,
        )
        ff1_ct = ff1_enc["ciphertext"]
        ff1_ver = ff1_enc["key_version"]

        for nid, url in (("node-1", u1), ("node-2", u2)):
            d1 = http_json(
                "POST",
                f"{url}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                body={"ciphertext": aead_ct},
                token=app_tok,
            )
            assert d1["plaintext"] == aead_pt, f"{nid} AEAD decrypt mismatch"
            d2 = http_json(
                "POST",
                f"{url}/v1/namespaces/{ns}/keys/ff1-ssn/decrypt",
                body={"ciphertext": ff1_ct, "aad": ff1_aad, "key_version": ff1_ver},
                token=app_tok,
            )
            assert d2["plaintext"] == ff1_pt, f"{nid} FF1 decrypt mismatch"

        # Rotate AEAD key on node-1 -> node-2 encrypts at v2.
        rot = http_json("POST", f"{u1}/v1/namespaces/{ns}/keys/aead-k/rotate", token=boot_token)
        assert rot["current_version"] == 2, rot
        # Give LISTEN/NOTIFY a brief moment to propagate (poll up to 5s).
        deadline = monotonic() + 5
        while monotonic() < deadline:
            v2_enc = http_json(
                "POST",
                f"{u2}/v1/namespaces/{ns}/keys/aead-k/encrypt",
                body={"plaintext": aead_pt},
                token=app_tok,
            )
            if v2_enc["key_version"] == 2:
                break
            sleep(0.1)
        assert v2_enc["key_version"] == 2, f"node-2 did not observe rotation to v2: {v2_enc}"

        # Policy update on node-0 denies Decrypt on node-1 & node-2.
        http_json(
            "PUT",
            f"{u0}/v1/namespaces/{ns}/policies/app-pol",
            body={
                "rules": [
                    {
                        "effect": "Allow",
                        "key_spec_pattern": "aead-k",
                        "actions": ["Encrypt"],
                    }
                ]
            },
            token=boot_token,
        )
        for nid, url in (("node-1", u1), ("node-2", u2)):
            deadline = monotonic() + 5
            denied = False
            while monotonic() < deadline:
                try:
                    http_json(
                        "POST",
                        f"{url}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                        body={"ciphertext": aead_ct},
                        token=app_tok,
                        expected_status=403,
                    )
                    denied = True
                    break
                except RuntimeError:
                    sleep(0.1)
            assert denied, f"{nid} did not reject decrypt after policy update"

        # Disable key on node-0 -> node-1 & node-2 reject Encrypt with app/boot token.
        http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys",
            body={"name": "toggle-k", "algorithm": "HkdfAes256Gcm"},
            token=boot_token,
            expected_status=201,
        )
        http_json(
            "POST",
            f"{u1}/v1/namespaces/{ns}/keys/toggle-k/encrypt",
            body={"plaintext": aead_pt},
            token=boot_token,
        )
        http_json(
            "PATCH",
            f"{u0}/v1/namespaces/{ns}/keys/toggle-k",
            body={"state": "Disabled"},
            token=boot_token,
        )
        for nid, url in (("node-1", u1), ("node-2", u2)):
            deadline = monotonic() + 5
            rejected = False
            while monotonic() < deadline:
                try:
                    http_json(
                        "POST",
                        f"{url}/v1/namespaces/{ns}/keys/toggle-k/encrypt",
                        body={"plaintext": aead_pt},
                        token=boot_token,
                        expected_status=(400, 403, 409, 412),
                    )
                    rejected = True
                    break
                except RuntimeError:
                    sleep(0.1)
            assert rejected, f"{nid} did not reject disabled key"

        # Revoke token on node-0 -> node-1 & node-2 reject immediately with 401.
        http_json("DELETE", f"{u0}/v1/namespaces/{ns}/tokens/{app_tok_id}", token=boot_token)
        for nid, url in (("node-1", u1), ("node-2", u2)):
            deadline = monotonic() + 5
            unauth = False
            while monotonic() < deadline:
                try:
                    http_json(
                        "POST",
                        f"{url}/v1/namespaces/{ns}/keys/aead-k/encrypt",
                        body={"plaintext": aead_pt},
                        token=app_tok,
                        expected_status=401,
                    )
                    unauth = True
                    break
                except RuntimeError:
                    sleep(0.1)
            assert unauth, f"{nid} did not reject revoked token"

        # 4. Multi-node scheduler contention: 3 schedulers sweep auto-rot (interval=2s).
        http_json(
            "POST",
            f"{u0}/v1/namespaces/{ns}/keys",
            body={
                "name": "auto-rot",
                "algorithm": "HkdfAes256Gcm",
                "rotation_policy": {"auto_rotate": True, "interval_secs": 2},
            },
            token=boot_token,
            expected_status=201,
        )
        deadline = monotonic() + 12
        auto_ver = 1
        while monotonic() < deadline:
            spec = http_json("GET", f"{u2}/v1/namespaces/{ns}/keys/auto-rot", token=boot_token)
            auto_ver = int(spec["current_version"])
            if auto_ver >= 2:
                break
            sleep(0.25)
        assert auto_ver >= 2, f"auto-rot did not rotate under scheduler; version={auto_ver}"
        # Disable further auto-rotation so version assertions stay deterministic.
        spec_final = http_json(
            "PATCH",
            f"{u0}/v1/namespaces/{ns}/keys/auto-rot",
            body={"rotation_policy": {"auto_rotate": False}},
            token=boot_token,
        )
        final_auto_ver = int(spec_final["current_version"])
        versions_meta = http_json(
            "GET", f"{u1}/v1/namespaces/{ns}/keys/auto-rot/versions", token=boot_token
        )
        ver_nums = sorted(int(v["version"]) for v in versions_meta)
        assert ver_nums == list(range(1, final_auto_ver + 1)), f"unexpected auto-rot versions: {ver_nums}"
        # Wait briefly for winning node's audit row to commit.
        deadline = monotonic() + 5
        expected_rot_versions = list(range(2, final_auto_ver + 1))
        rot_audit_versions: list[int] = []
        while monotonic() < deadline:
            raw_rot = run_psql(
                ha_url,
                "SELECT COALESCE(string_agg(resource_key_version::text || ':' || outcome, ',' "
                "ORDER BY resource_key_version), '') "
                "FROM audit_events WHERE action = 'key.auto_rotate' AND resource_key_spec = 'auto-rot';",
            )
            entries = [e for e in raw_rot.split(",") if e]
            if entries:
                outcomes = [e.split(":")[1] for e in entries]
                assert all(o == "Success" for o in outcomes), f"unexpected auto-rotate outcomes: {entries}"
                rot_audit_versions = [int(e.split(":")[0]) for e in entries]
                if rot_audit_versions == expected_rot_versions:
                    break
            sleep(0.2)
        assert rot_audit_versions == expected_rot_versions, (
            f"expected unique sequential auto-rotate audit versions {expected_rot_versions}, "
            f"got {rot_audit_versions}"
        )

        # 5. Cross-node rekey on node-0 and migrate (auto -> shamir -> auto) on node-1.
        rk1_init = http_json(
            "POST",
            f"{u0}/v1/sys/rekey/init",
            body={"new_shares": 3, "new_threshold": 2},
            token=boot_token,
        )
        n1 = rk1_init["nonce"]
        assert not http_json("POST", f"{u0}/v1/sys/rekey/update", body={"nonce": n1, "share": shares[0]})["complete"]
        rk1_done = http_json("POST", f"{u0}/v1/sys/rekey/update", body={"nonce": n1, "share": shares[1]})
        assert rk1_done["complete"] is True
        shares_g2 = rk1_done["shares"]

        wait_for_seal_status(u2, p2, lambda s: s["generation"] == 2 and s["state"] == "Unsealed", "node-2 gen 2")

        mig_shamir = http_json(
            "POST",
            f"{u1}/v1/sys/seal/migrate",
            body={"target": "shamir", "shares": shares_g2[:2]},
            token=boot_token,
        )
        assert mig_shamir["seal_type"] == "shamir" and mig_shamir["generation"] == 3, mig_shamir
        wait_for_seal_status(
            u2,
            p2,
            lambda s: s["generation"] == 3 and s["seal_type"] == "shamir" and s["auto_unseal_enabled"] is False,
            "node-2 migrated to shamir",
        )

        mig_auto = http_json(
            "POST",
            f"{u1}/v1/sys/seal/migrate",
            body={"target": "auto", "shares": shares_g2[:2]},
            token=boot_token,
        )
        assert mig_auto["seal_type"] == "http_kms" and mig_auto["generation"] == 4, mig_auto
        wait_for_seal_status(
            u2,
            p2,
            lambda s: s["generation"] == 4 and s["seal_type"] == "http_kms" and s["auto_unseal_enabled"] is True,
            "node-2 migrated back to http_kms",
        )

        # Emergency seal on node-2 must stay Sealed even across a peer rekey (SealMetadataChanged).
        http_json("POST", f"{u2}/v1/sys/seal", token=boot_token)
        assert http_json("GET", f"{u2}/v1/sys/seal-status")["state"] == "Sealed"

        rk2_init = http_json(
            "POST",
            f"{u0}/v1/sys/rekey/init",
            body={"new_shares": 3, "new_threshold": 2},
            token=boot_token,
        )
        n2 = rk2_init["nonce"]
        assert not http_json("POST", f"{u0}/v1/sys/rekey/update", body={"nonce": n2, "share": shares_g2[0]})["complete"]
        rk2_done = http_json("POST", f"{u0}/v1/sys/rekey/update", body={"nonce": n2, "share": shares_g2[1]})
        assert rk2_done["complete"] is True
        final_shares = rk2_done["shares"]

        wait_for_seal_status(u2, p2, lambda s: s["generation"] == 5, "node-2 synced gen 5 while Sealed")
        sleep(1.5)
        st2 = http_json("GET", f"{u2}/v1/sys/seal-status")
        assert st2["state"] == "Sealed", f"manually sealed node-2 auto-unsealed on SealMetadataChanged: {st2}"

        # Explicit auto-unseal recovers node-2 at generation 5.
        rec2 = http_json("POST", f"{u2}/v1/sys/unseal/auto")
        assert rec2["state"] == "Unsealed" and rec2["generation"] == 5, rec2

        # 6. Live vault node loss (SIGKILL node-1) + surviving traffic + replacement node-3.
        stop_proc(p1, sig=signal.SIGKILL)
        procs.pop("node-1", None)
        for nid, url in (("node-0", u0), ("node-2", u2)):
            enc_live = http_json(
                "POST",
                f"{url}/v1/namespaces/{ns}/keys/aead-k/encrypt",
                body={"plaintext": aead_pt},
                token=boot_token,
            )
            dec_live = http_json(
                "POST",
                f"{url}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                body={"ciphertext": enc_live["ciphertext"]},
                token=boot_token,
            )
            assert dec_live["plaintext"] == aead_pt, f"{nid} failed live traffic during node-1 outage"

        p3, u3 = start_pg_node("node-3", ha_url)
        wait_for_daemon(u3, p3)
        st3 = wait_for_seal_status(
            u3, p3, lambda s: s["state"] == "Unsealed" and s["generation"] == 5, "node-3 auto-unseal"
        )
        assert st3["seal_type"] == "http_kms", st3
        assert (
            http_json(
                "POST",
                f"{u3}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                body={"ciphertext": aead_ct},
                token=boot_token,
            )["plaintext"]
            == aead_pt
        )
        assert (
            http_json(
                "POST",
                f"{u3}/v1/namespaces/{ns}/keys/ff1-ssn/decrypt",
                body={"ciphertext": ff1_ct, "aad": ff1_aad, "key_version": ff1_ver},
                token=boot_token,
            )["plaintext"]
            == ff1_pt
        )

        audit_pubkey = http_json("GET", f"{u0}/v1/sys/audit-pubkey")["public_key"]

        # 7. Encrypted Postgres backup & total DR into fresh database.
        dump_path = tmpdir / "ha-backup.dump"
        arc_path = tmpdir / "ha-backup.dump.tcbk"
        restored_dump = tmpdir / "ha-restored.dump"
        backup_key = secrets.token_bytes(32)

        res = subprocess.run(
            ["pg_dump", "-Fc", "-f", str(dump_path), ha_url],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"pg_dump failed: {res.stderr.strip()}")

        encrypt_backup(dump_path, arc_path, backup_key)
        dump_path.unlink()
        assert_no_plaintext_markers(
            arc_path, (b"seal_metadata", b"key_specs", b"sys.init", b"audit_events")
        )
        assert_tampered_archives_rejected(arc_path, backup_key, tmpdir)

        # Stop all nodes before destroying DB and restoring.
        for _, (proc, _, _) in list(procs.items()):
            stop_proc(proc)
        procs.clear()

        run_psql(admin_pg_url, f'DROP DATABASE IF EXISTS "{ha_db}" WITH (FORCE);')
        run_psql(admin_pg_url, f'DROP DATABASE IF EXISTS "{dr_db}" WITH (FORCE);')
        run_psql(admin_pg_url, f'CREATE DATABASE "{dr_db}";')

        decrypt_backup(arc_path, restored_dump, backup_key)
        res = subprocess.run(
            [
                "pg_restore",
                "--no-owner",
                "--no-privileges",
                "-d",
                dr_url,
                str(restored_dump),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"pg_restore failed: {res.stderr.strip()}")
        restored_dump.unlink()

        # Boot fresh node-dr against restored DB -> auto-unseals & decrypts.
        p_dr, u_dr = start_pg_node("node-dr", dr_url)
        wait_for_daemon(u_dr, p_dr)
        wait_for_seal_status(
            u_dr, p_dr, lambda s: s["state"] == "Unsealed" and s["generation"] == 5, "node-dr auto-unseal"
        )
        assert (
            http_json(
                "POST",
                f"{u_dr}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                body={"ciphertext": aead_ct},
                token=boot_token,
            )["plaintext"]
            == aead_pt
        )
        assert (
            http_json(
                "POST",
                f"{u_dr}/v1/namespaces/{ns}/keys/ff1-ssn/decrypt",
                body={"ciphertext": ff1_ct, "aad": ff1_aad, "key_version": ff1_ver},
                token=boot_token,
            )["plaintext"]
            == ff1_pt
        )

        # Offline Shamir recovery using post-rekey shares with http_kms offline (503).
        http_json("POST", f"{u_dr}/v1/sys/seal", token=boot_token)
        kms.set_online(False)
        http_json("POST", f"{u_dr}/v1/sys/unseal", body={"share": final_shares[0]})
        http_json("POST", f"{u_dr}/v1/sys/unseal", body={"share": final_shares[1]})
        assert http_json("GET", f"{u_dr}/v1/sys/seal-status")["state"] == "Unsealed"
        assert (
            http_json(
                "POST",
                f"{u_dr}/v1/namespaces/{ns}/keys/aead-k/decrypt",
                body={"ciphertext": aead_ct},
                token=boot_token,
            )["plaintext"]
            == aead_pt
        )
        assert (
            http_json(
                "POST",
                f"{u_dr}/v1/namespaces/{ns}/keys/ff1-ssn/decrypt",
                body={"ciphertext": ff1_ct, "aad": ff1_aad, "key_version": ff1_ver},
                token=boot_token,
            )["plaintext"]
            == ff1_pt
        )

        # Export full multi-node audit history and verify via tirocrypt-cli.
        audit_jsonl = tmpdir / "pg-audit-restored.jsonl"
        events = export_pg_audit_jsonl(dr_url, audit_jsonl)
        seen_nodes = {ev["node_id"] for ev in events}
        expected_nodes = {"node-0", "node-1", "node-2", "node-3", "node-dr"}
        assert expected_nodes.issubset(seen_nodes), f"missing audit nodes: {expected_nodes - seen_nodes}"
        verify_report = run_cli_audit_verify(cli_bin, audit_pubkey, audit_jsonl)
        assert verify_report["verified"] is True, verify_report
        assert verify_report["nodes_verified"] >= 5, verify_report
        assert verify_report["signed_events"] > 0, verify_report

        print(
            f"PASS: postgres-ha-dr (nodes={verify_report['nodes_verified']}, "
            f"signed_events={verify_report['signed_events']})"
        )
    except Exception:
        for nid, path in logs.items():
            print_log_tail(nid, path)
        raise
    finally:
        for _, (proc, _, _) in list(procs.items()):
            stop_proc(proc)
        kms.stop()
        for db in (ha_db, dr_db):
            try:
                run_psql(admin_pg_url, f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE);')
            except Exception as err:
                print(f"warning: failed to drop database {db}: {err}")
        shutil.rmtree(tmpdir, ignore_errors=True)


def run_sqlite_backup_dr(tirocryptd: str, cli_bin: str) -> None:
    print("=== Running sqlite-backup-dr (online VACUUM INTO + encrypted DR) ===")
    tmpdir = Path(tempfile.mkdtemp(prefix="tc-sqlite-dr-"))
    os.chmod(tmpdir, 0o700)
    log_path = tmpdir / "sqlite-node.log"
    proc: subprocess.Popen | None = None
    try:
        live_dir = tmpdir / "live"
        live_dir.mkdir(mode=0o700)
        db_path = live_dir / "vault.db"
        audit_path = live_dir / "audit.jsonl"
        cfg_path = tmpdir / "sqlite.toml"
        rest_port = free_port()
        grpc_port = free_port()
        base_url = f"http://127.0.0.1:{rest_port}"
        write_sqlite_config(cfg_path, "sqlite-node", rest_port, grpc_port, db_path, audit_path)

        proc = spawn_node(tirocryptd, cfg_path, log_path, "sqlite-node")
        st = wait_for_daemon(base_url, proc)
        assert st["state"] == "Uninitialized", st

        init = http_json("POST", f"{base_url}/v1/sys/init", body={"threshold": 2, "shares": 3})
        shares = init["shares"]
        boot_token = init["bootstrap_token"]
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": shares[0]})
        http_json("POST", f"{base_url}/v1/sys/unseal", body={"share": shares[1]})
        assert http_json("GET", f"{base_url}/v1/sys/seal-status")["state"] == "Unsealed"

        audit_pubkey = http_json("GET", f"{base_url}/v1/sys/audit-pubkey")["public_key"]

        http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys",
            body={"name": "aead-k", "algorithm": "HkdfAes256Gcm"},
            token=boot_token,
            expected_status=201,
        )
        http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys",
            body={"name": "ff1-ssn", "algorithm": "FpeFf1", "ff1_format": "ssn"},
            token=boot_token,
            expected_status=201,
        )
        aead_pt = base64.b64encode(b"sqlite-aead-synthetic-payload").decode("ascii")
        ff1_pt = base64.b64encode(b"123-45-6789").decode("ascii")
        ff1_aad = base64.b64encode(b"tenant02").decode("ascii")

        aead_ct = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/aead-k/encrypt",
            body={"plaintext": aead_pt},
            token=boot_token,
        )["ciphertext"]
        ff1_enc = http_json(
            "POST",
            f"{base_url}/v1/namespaces/default/keys/ff1-ssn/encrypt",
            body={"plaintext": ff1_pt, "aad": ff1_aad},
            token=boot_token,
        )
        ff1_ct = ff1_enc["ciphertext"]
        ff1_ver = ff1_enc["key_version"]

        # Take online VACUUM INTO snapshot while tirocryptd is running!
        snap_db = tmpdir / "vault-snap.db"
        snap_tar = tmpdir / "sqlite-bundle.tar"
        arc_path = tmpdir / "sqlite-bundle.tar.tcbk"
        conn = sqlite3.connect(str(db_path), timeout=30)
        try:
            escaped = str(snap_db).replace("'", "''")
            conn.execute(f"VACUUM INTO '{escaped}'")
        finally:
            conn.close()
        assert proc.poll() is None, "daemon exited during online VACUUM INTO"

        with tarfile.open(snap_tar, "w") as tf:
            tf.add(snap_db, arcname="vault.db")
            tf.add(audit_path, arcname="audit.jsonl")
        snap_db.unlink()

        backup_key = secrets.token_bytes(32)
        encrypt_backup(snap_tar, arc_path, backup_key)
        snap_tar.unlink()
        assert_no_plaintext_markers(arc_path, (b"seal_metadata", b"sys.init"))
        assert_tampered_archives_rejected(arc_path, backup_key, tmpdir)

        # Destroy daemon, live DB (+ WAL/SHM), and audit log.
        stop_proc(proc)
        proc = None
        shutil.rmtree(live_dir)

        # Decrypt and restore to a fresh directory.
        restore_dir = tmpdir / "restored"
        restore_dir.mkdir(mode=0o700)
        restored_tar = tmpdir / "sqlite-restored.tar"
        decrypt_backup(arc_path, restored_tar, backup_key)
        with tarfile.open(restored_tar, "r") as tf:
            for member in tf.getmembers():
                if member.name not in ("vault.db", "audit.jsonl") or not member.isfile():
                    raise RuntimeError(f"unexpected tar member: {member.name}")
                if hasattr(tarfile, "data_filter"):
                    tf.extract(member, path=restore_dir, filter="data")
                else:
                    tf.extract(member, path=restore_dir)
        restored_tar.unlink()

        restored_db = restore_dir / "vault.db"
        restored_audit = restore_dir / "audit.jsonl"
        restored_cfg = tmpdir / "sqlite-restored.toml"
        rest_port2 = free_port()
        grpc_port2 = free_port()
        base_url2 = f"http://127.0.0.1:{rest_port2}"
        write_sqlite_config(restored_cfg, "sqlite-node", rest_port2, grpc_port2, restored_db, restored_audit)

        proc = spawn_node(tirocryptd, restored_cfg, log_path, "sqlite-node")
        st2 = wait_for_daemon(base_url2, proc)
        assert st2["state"] == "Sealed", st2
        http_json("POST", f"{base_url2}/v1/sys/unseal", body={"share": shares[0]})
        http_json("POST", f"{base_url2}/v1/sys/unseal", body={"share": shares[1]})
        assert http_json("GET", f"{base_url2}/v1/sys/seal-status")["state"] == "Unsealed"

        assert (
            http_json(
                "POST",
                f"{base_url2}/v1/namespaces/default/keys/aead-k/decrypt",
                body={"ciphertext": aead_ct},
                token=boot_token,
            )["plaintext"]
            == aead_pt
        )
        assert (
            http_json(
                "POST",
                f"{base_url2}/v1/namespaces/default/keys/ff1-ssn/decrypt",
                body={"ciphertext": ff1_ct, "aad": ff1_aad, "key_version": ff1_ver},
                token=boot_token,
            )["plaintext"]
            == ff1_pt
        )

        verify_report = run_cli_audit_verify(cli_bin, audit_pubkey, restored_audit)
        assert verify_report["verified"] is True, verify_report
        assert verify_report["signed_events"] > 0, verify_report

        print(
            f"PASS: sqlite-backup-dr (nodes={verify_report['nodes_verified']}, "
            f"signed_events={verify_report['signed_events']})"
        )
    except Exception:
        print_log_tail("sqlite-node", log_path)
        raise
    finally:
        stop_proc(proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tirocryptd", default="target/debug/tirocryptd")
    parser.add_argument("--tirocrypt-cli", default="target/debug/tirocrypt-cli")
    parser.add_argument(
        "--postgres-url",
        default=os.environ.get("TIROCRYPT_TEST_POSTGRES_URL"),
        help="Admin PostgreSQL URL used to create/drop disposable test databases",
    )
    parser.add_argument("--mode", choices=("all", "postgres", "sqlite"), default="all")
    args = parser.parse_args()

    if args.mode in ("all", "postgres"):
        if not args.postgres_url:
            raise RuntimeError("--postgres-url (or TIROCRYPT_TEST_POSTGRES_URL) is required for postgres mode")
        run_postgres_ha_dr(args.tirocryptd, args.tirocrypt_cli, args.postgres_url)
    if args.mode in ("all", "sqlite"):
        run_sqlite_backup_dr(args.tirocryptd, args.tirocrypt_cli)


if __name__ == "__main__":
    main()
