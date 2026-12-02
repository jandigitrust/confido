"""Exercise native SNP/CoRIM-store/OPA/EAR, race checks and installed artifacts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from prepare_veraison import prepare, REVISION

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT


def source_digest(scope):
    """Hash maintained native inputs without traversing caches or fixtures."""
    if scope == "runtime":
        paths = [ROOT/name for name in ("go.mod", "go.sum", "scripts/prepare_veraison.py", "scripts/build_native.py")]
        paths += [p for pattern in ("verifier/*.go", "binding/*.go", "internal/**/*.go", "internal/**/*.in", "internal/**/*.rego",
                                    "cmd/*/*.go", "contracts/*.go", "contracts/*.json") for p in ROOT.glob(pattern)
                  if not p.name.endswith("_test.go")]
    else:
        paths = [*ROOT.glob("verifier/*_test.go"), *ROOT.glob("binding/*_test.go"), *ROOT.glob("binding/testdata/*.json"), *ROOT.glob("examples/*.c"), *ROOT.glob("cmd/**/*_test.go"), *ROOT.glob("contracts/*_test.go"), *ROOT.glob("contracts/schemas/*.json"),
                 *ROOT.glob("contracts/examples/*.json"), *ROOT.glob("tests/**/*.py"), *ROOT.glob("tests/integration/*.mjs"),
                 *ROOT.glob("scripts/*.py"), *ROOT.glob("sdk/python/tests/*.py"), *ROOT.glob(".github/workflows/*.yml")]
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(REPO)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write metadata only")
    args = parser.parse_args()
    tested_sources = {scope:source_digest(scope) for scope in ("runtime","harness")}
    env = dict(os.environ)
    if not (env.get("CONFIDO_SNAPSHOT_LIBRARY") and env.get("CONFIDO_SNAPSHOT_SERVICE")):
        from build_native import build
        build()
        env.update(CONFIDO_SNAPSHOT_SERVICE=str(ROOT/".artifacts/native/confido-verifier"),
                   CONFIDO_SNAPSHOT_LIBRARY=str(ROOT/".artifacts/native/libconfido.so"))
    else:
        prepare()
    process = subprocess.Popen(["go", "test", "-mod=readonly", "-race", "-count=1", "-timeout=20m", "-json", "./..."],
                               cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
    passed, failed, skipped = [], [], []
    for line in process.stdout:
        event = json.loads(line)
        if event.get("Action") in ("pass", "fail") and "Test" in event:
            name = event["Test"]
            (passed if event["Action"] == "pass" else failed).append(name)
            print(f'{event["Action"]}: {name}', flush=True)
        if event.get("Action") == "skip" and "Test" in event:
            skipped.append(event["Test"])
        # Only emit fixed, data-free boundary categories for cross-runtime diagnosis.
        if event.get("Action") == "output":
            for category in ("Rust producer collection failed", "Rust independent expectation failed", "Rust backend consumer failed", "Python native/remote consumer failed", "compiled WASM browser SDK admission failed"):
                if category in event.get("Output", ""):
                    print("diagnostic: " + category)
        # Do not forward arbitrary upstream diagnostics or test payloads.
    status = process.wait()
    if tested_sources != {scope:source_digest(scope) for scope in tested_sources}:
        raise SystemExit("native sources changed during verification; rerun required")
    if args.report:
        report = {"veraison": REVISION, "sources_sha256": tested_sources,
                  "go": subprocess.check_output(["go", "version"], text=True).strip(),
                  "passed": passed, "failed": failed, "skipped": skipped, "exit_code": status,
                  "live_hardware_tested": False}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
