"""Build native stages and an independent baseline oracle; exercise real VTS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from prepare import prepare, REVISION
from build import build_native

BASELINE = "8132d90b5720a5bee140552d835586aa923a40c6"
ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]


def run(args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def source_digest():
    """Hash maintained host/core build inputs without traversing generated trees."""
    bridge = ROOT / "testdata/oracle"
    core = REPO / "verifier"
    paths = [
        *ROOT.glob("*.go"), *ROOT.glob("cmd/**/*.go"),
        ROOT / "build.py", ROOT / "go.mod", ROOT / "go.sum", ROOT / "prepare.py", ROOT / "check.py",
        bridge / "Cargo.toml", bridge / "Cargo.lock", bridge / "src/main.rs",
        *(ROOT.parent / "native/src").glob("*.rs"), ROOT.parent / "native/Cargo.toml", ROOT.parent / "native/Cargo.lock",
        *core.glob("src/**/*.rs"), core / "Cargo.toml", core / "Cargo.lock", core / "build.rs",
        REPO / "build_support.rs", REPO / "scripts/source_fingerprint.py", REPO / "rust-toolchain.toml",
    ]
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(REPO)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write metadata only; no evidence or payloads")
    args = parser.parse_args()
    tested_sources = source_digest()
    prepare()
    build_native()
    baseline = ROOT / ".deps/baseline"
    if not baseline.exists():
        run(["git", "clone", "--quiet", "--no-checkout", str(REPO), str(baseline)])
        run(["git", "-C", str(baseline), "checkout", "--quiet", "--detach", BASELINE])
    head = subprocess.check_output(["git", "-C", str(baseline), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(baseline), "status", "--porcelain", "--untracked-files=all"])
    if head != BASELINE or dirty:
        raise SystemExit("baseline source differs from the pinned clean revision")
    harness = ROOT / ".deps/baseline-bridge"
    (harness / "src").mkdir(parents=True, exist_ok=True)
    source = ROOT / "testdata/oracle"
    manifest = (source / "Cargo.toml").read_text().replace('"../../.deps/baseline/verifier"', '"../baseline/verifier"')
    (harness / "Cargo.toml").write_text(manifest)
    shutil.copyfile(source / "Cargo.lock", harness / "Cargo.lock")
    shutil.copyfile(source / "src/main.rs", harness / "src/main.rs")
    run(["cargo", "build", "--locked", "--manifest-path", str(harness / "Cargo.toml")])
    env = dict(os.environ,
        CONFIDO_BASELINE_BRIDGE=str(harness / "target/debug/confido-veraison-bridge"))
    # Tests only emit case names, categories, counts and digests. Keep the
    # machine report limited to metadata even if a compiler/test fails.
    process = subprocess.Popen(["go", "test", "-mod=readonly", "-race", "-count=1", "-json", "./..."], cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
    passed, failed = [], []
    for line in process.stdout:
        event = json.loads(line)
        if event.get("Action") == "pass" and "Test" in event:
            passed.append(event["Test"])
        if event.get("Action") == "fail" and "Test" in event:
            failed.append(event["Test"])
        if event.get("Action") == "output":
            sys.stdout.write(event.get("Output", ""))
    status = process.wait()
    if tested_sources != source_digest():
        raise SystemExit("host/core sources changed during verification; rerun required")
    if args.report:
        fixture = REPO / "verifier/tests/fixtures/sdk-synthetic-request.json"
        go_version = subprocess.check_output(["go", "version"], text=True).strip()
        rust_version = subprocess.check_output(["rustc", "--version"], text=True).strip()
        report = {"baseline": BASELINE, "veraison": REVISION, "sources_sha256": tested_sources,
            "go": go_version, "rust": rust_version,
            "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(), "passed": passed,
            "failed": failed, "exit_code": status, "hardware_tested": False}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
