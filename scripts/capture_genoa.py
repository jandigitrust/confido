"""Capture one private wire response from the isolated JAN stage loopback listener."""
import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import time


# Half of the independently retained 120-second attempt remains for appraisal.
CAPTURE_SECONDS = 60
MAX_BYTES = 16 * 1024 * 1024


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
    deadline = time.monotonic() + CAPTURE_SECONDS
    body = json.dumps({"nonce": base64.b64encode(nonce).decode("ascii")})
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=CAPTURE_SECONDS)
    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise SystemExit("capture exceeded its execution budget")
        return seconds

    try:
        conn.connect()
        transport = conn.sock
        transport.settimeout(remaining())
        conn.request("POST", "/tee-report", body, {"Content-Type": "application/json"})
        transport.settimeout(remaining())
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"collector returned HTTP {response.status}")
        wire = bytearray()
        while len(wire) <= MAX_BYTES and not response.isclosed():
            transport.settimeout(remaining())
            chunk = response.read1(min(65536, MAX_BYTES + 1 - len(wire)))
            if not chunk:
                break
            wire.extend(chunk)
        if len(wire) > MAX_BYTES or time.monotonic() > deadline:
            raise SystemExit("capture exceeded size or time limit")
        (directory / "wire.json").write_bytes(wire)
        (directory / "finished").write_text(str(int(time.time())))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
