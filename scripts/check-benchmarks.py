#!/usr/bin/env python3
"""Local throughput benchmark for TiroCrypt REST crypto (dev vault).

Measures remote encrypt/decrypt ops/sec and p50/p95 latency against an
ephemeral --dev daemon. Comparative Vault/OpenBao numbers require those
binaries on the host and are out of scope for this harness; the JSON
output shape leaves room for them (`comparative` stays null here).
"""
import argparse
import base64
import json
import os
import statistics
import subprocess
import time
import urllib.request
from tempfile import TemporaryFile


def call(base, token, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base + path, data=data, method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b"{}")


def bench(fn, iterations):
    lat = []
    start = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        lat.append((time.perf_counter() - t0) * 1000)
    elapsed = time.perf_counter() - start
    lat.sort()
    return {
        "iterations": iterations,
        "ops_per_sec": round(iterations / elapsed, 1),
        "p50_ms": round(statistics.median(lat), 3),
        "p95_ms": round(lat[int(0.95 * (len(lat) - 1))], 3),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=100)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    env = dict(os.environ, TIROCRYPT_CONFIG="/missing")
    out = TemporaryFile()
    server = subprocess.Popen(
        ["target/debug/tirocryptd", "--dev"], stdout=subprocess.DEVNULL, stderr=out, env=env
    )
    try:
        token = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            log = os.pread(out.fileno(), 65536, 0).decode()
            toks = [l.split()[-1] for l in log.splitlines()
                    if l.startswith("Development bootstrap token")]
            if toks:
                token = toks[0]
                break
            time.sleep(0.1)
        assert token, "no bootstrap token"
        base = "http://127.0.0.1:8200"
        call(base, token, "POST", "/v1/namespaces", {"name": "bench"})
        call(base, token, "POST", "/v1/namespaces/bench/keys",
             {"name": "k", "algorithm": "HkdfAes256Gcm"})
        pt = base64.b64encode(b"benchmark-payload-32-bytes-padd!").decode()
        aad = base64.b64encode(b"bench").decode()

        last = {}

        def do_encrypt():
            last.update(call(base, token, "POST", "/v1/namespaces/bench/keys/k/encrypt",
                             {"plaintext": pt, "aad": aad}))

        enc = bench(do_encrypt, args.iterations)
        ct, kv = last["ciphertext"], last["key_version"]

        def do_decrypt():
            call(base, token, "POST", "/v1/namespaces/bench/keys/k/decrypt",
                 {"ciphertext": ct, "aad": aad, "key_version": kv})

        dec = bench(do_decrypt, args.iterations)
        comparative = None
        vault_url = os.environ.get("VAULT_BENCH_URL")
        if vault_url:
            vtoken = os.environ.get("VAULT_BENCH_TOKEN", "")
            vbase = vault_url.rstrip("/")
            vpt = pt

            def vcall(path, body):
                req = urllib.request.Request(
                    vbase + path, data=json.dumps(body).encode(), method="POST",
                    headers={"X-Vault-Token": vtoken, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    return json.loads(r.read() or b"{}")

            vlast = {}
            venc = bench(lambda: vlast.update(
                vcall("/v1/transit/encrypt/k", {"plaintext": vpt})), args.iterations)
            vct = vlast["data"]["ciphertext"]
            vdec = bench(lambda: vcall(
                "/v1/transit/decrypt/k", {"ciphertext": vct}), args.iterations)
            comparative = {"engine": "vault-transit", "encrypt": venc, "decrypt": vdec}
        report = {
            "engine": "tirocrypt",
            "mode": "rest-remote",
            "encrypt": enc,
            "decrypt": dec,
            "comparative": comparative,
            "note": "Set VAULT_BENCH_URL/VAULT_BENCH_TOKEN (Transit key 'k') for comparative rows.",
        }
        text = json.dumps(report, indent=2)
        print(text)
        if args.out:
            with open(args.out, "w") as f:
                f.write(text + "\n")
    finally:
        server.terminate()
        server.wait(timeout=10)


if __name__ == "__main__":
    main()
