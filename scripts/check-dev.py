"""Exercise a standalone development daemon without writing credentials to logs."""
import json
import os
import subprocess
import urllib.request
from tempfile import TemporaryFile
from time import monotonic, sleep

env = dict(os.environ, TIROCRYPT_CONFIG="/missing", TIROCRYPT_REST_LISTEN_ADDR="0.0.0.0:9999")
with TemporaryFile() as output:
    server = subprocess.Popen(["target/debug/tirocryptd", "--dev"], env=env,
                              stdout=subprocess.DEVNULL, stderr=output)
    try:
        deadline = monotonic() + 10
        while monotonic() < deadline:
            if server.poll() is not None:
                raise RuntimeError("Development server exited before startup")
            log = os.pread(output.fileno(), 65536, 0).decode()
            tokens = [line.split()[-1] for line in log.splitlines()
                      if line.startswith("Development bootstrap token")]
            if tokens:
                break
            sleep(0.1)
        else:
            raise RuntimeError("Development startup timed out")
        base = "http://127.0.0.1:8200/v1/"
        with urllib.request.urlopen(base + "sys/seal-status", timeout=3) as response:
            status = json.load(response)
            assert status["state"] == "Unsealed" and status["threshold"] == status["shares"] == 1
        req = urllib.request.Request(base + "auth/self", headers={"Authorization": "Bearer " + tokens[0]})
        with urllib.request.urlopen(req, timeout=3) as response:
            body = response.read().decode()
            assert tokens[0] not in body and json.loads(body)["id"]
    finally:
        server.terminate()
        server.wait(timeout=10)
