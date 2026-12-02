"""Capture one private wire response from the isolated JAN stage loopback listener."""
import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_directory", type=Path, help="new directory on private storage")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.private_directory
    directory.mkdir(mode=0o700)
    nonce = secrets.token_bytes(32)
    start = int(time.time())
    (directory / "nonce").write_bytes(nonce)
    (directory / "started").write_text(str(start))
    body = json.dumps({"nonce": base64.b64encode(nonce).decode("ascii")})
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=10)
    try:
        conn.request("POST", "/tee-report", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"collector returned HTTP {response.status}")
        wire = response.read(16 * 1024 * 1024 + 1)
        if len(wire) > 16 * 1024 * 1024 or time.time() > start + 15:
            raise SystemExit("capture exceeded size or time limit")
        (directory / "wire.json").write_bytes(wire)
        (directory / "finished").write_text(str(int(time.time())))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
