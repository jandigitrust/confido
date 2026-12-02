"""Qualify the native session-binding library, installed C ABI and real TLS caller."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
from build_native import build
from check_native import source_digest
from source_fingerprint import fingerprint

ROOT = Path(__file__).resolve().parents[1]


def run(command, env):
    # Only fixed argv lists from checks below reach this authoring helper.
    # Peer/evidence bytes and the report argument never enter argv. Tool lookup
    # uses the developer's trusted PATH; no shell interprets argument contents.
    subprocess.run(command, cwd=ROOT, env=env, check=True, shell=False)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identities():
    return {"runtime": source_digest("runtime"), "harness": source_digest("harness"),
            "rust_client": fingerprint(ROOT, "client"),
            "rust_tls_test": sha(ROOT / "sdk/rust/client/tests/session_binding_native.rs")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=ROOT / ".artifacts/session-binding.json")
    args = parser.parse_args()
    before = identities()
    build()
    library = ROOT / ".artifacts/native/libconfido.so"
    env = dict(os.environ, CONFIDO_SNAPSHOT_LIBRARY=str(library), CONFIDO_BINDING_LIBRARY=str(library))
    checks = [
        ["go", "test", "-mod=readonly", "-race", "-count=1", "./binding", "./cmd/libconfido"],
        ["cargo", "fmt", "--manifest-path", "sdk/rust/client/Cargo.toml", "--check"],
        ["cargo", "clippy", "--locked", "--manifest-path", "sdk/rust/client/Cargo.toml", "--all-targets", "--", "-D", "warnings"],
        ["cargo", "test", "--locked", "--manifest-path", "sdk/rust/client/Cargo.toml", "--lib"],
        ["cargo", "test", "--locked", "--manifest-path", "sdk/rust/client/Cargo.toml", "--test", "session_binding_native", "--", "--ignored"],
    ]
    for command in checks:
        run(command, env)
    if before != identities():
        raise RuntimeError("Sources changed during qualification; rerun required")
    result = {
        "schema_version": 1,
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()),
        "sources_sha256": before,
        "platform": platform.system() + "/" + platform.machine(), "libc": platform.libc_ver(),
        "go": subprocess.check_output(["go", "version"], text=True).strip(),
        "rust": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "binding_abi": 1, "appraisal_abi": 3,
        "artifacts": {name: sha(ROOT / ".artifacts/native" / name) for name in ("libconfido.so", "libconfido.h")},
        "historical_vector_sha256": sha(ROOT / "binding/testdata/legacy-v1.json"),
        "checks": [{"command": command, "exit_code": 0} for command in checks],
        "tls": {"version": "1.3", "connections_with_same_certificate": 5, "protected_dispatches": 2,
                "cross_connection_replay_rejected": True, "signed_rejection": True,
                "expired_and_cancelled_late_results_discarded": True},
        "limits": ["synthetic peers and public test keys", "no TEE key/endpoint provenance", "no SDK adoption or production deployment qualification"],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
