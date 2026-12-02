"""Compare JAN wire-v1 fields to the selected kernel's binary ima-ng template data."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys


def check(wire, binary):
    events = json.loads(wire)["evidence"]["ima_measurements"]
    if not 1 <= len(events) <= 4096:
        raise ValueError
    cursor = 0

    def take(size):
        nonlocal cursor
        if size > len(binary) - cursor:
            raise ValueError
        field = binary[cursor:cursor + size]
        cursor += size
        return field

    def u32():
        return struct.unpack("<I", take(4))[0]

    for entry in events:
        if u32() != entry["PCR"] or take(20).hex() != entry["template_hash"]:
            raise ValueError
        if take(u32()) != b"ima-ng" or entry["ima_template"] != "ima-ng":
            raise ValueError
        end = u32() + cursor
        digest = take(u32())
        name = take(u32())
        if (end != cursor or entry["filedata_alg"] != "sha256" or
                digest != b"sha256:\x00" + bytes.fromhex(entry["filedata_hash"]) or
                name != entry["filename_hint"].encode("ascii") + b"\x00"):
            raise ValueError
    if cursor != len(binary):
        raise ValueError
    return {"matched_entries": len(events), "binary_sha256": hashlib.sha256(binary).hexdigest(),
            "wire_sha256": hashlib.sha256(wire).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wire", type=Path)
    parser.add_argument("binary", help="binary_runtime_measurements file, or - for stdin")
    args = parser.parse_args()
    limit = 16 * 1024 * 1024
    try:
        with args.wire.open("rb") as source:
            wire = source.read(limit + 1)
        with (sys.stdin.buffer if args.binary == "-" else open(args.binary, "rb")) as source:
            binary = source.read(limit + 1)
        if max(len(wire), len(binary)) > limit:
            raise ValueError
        print(json.dumps(check(wire, binary)))
    except (ValueError, TypeError, KeyError, OSError, struct.error):
        sys.exit("IMA binary/wire comparison failed")
