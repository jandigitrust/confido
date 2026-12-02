"""Exercise native SNP/CoRIM-store/OPA/EAR, race checks and installed artifacts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from prepare import prepare, REVISION

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]


def source_digest():
    """Hash maintained native inputs without traversing caches or fixtures."""
    paths = [*ROOT.glob("*.go"), *ROOT.glob("cmd/**/*.go"),
             *ROOT.glob("*.py"), ROOT / "go.mod", ROOT / "go.sum",
             ROOT / "capabilities.json"]
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(str(path.relative_to(REPO)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write metadata only")
    args = parser.parse_args()
    tested_sources = source_digest()
    prepare()
    process = subprocess.Popen(["go", "test", "-mod=readonly", "-race", "-count=1", "-json", "./..."],
                               cwd=ROOT, stdout=subprocess.PIPE, text=True)
    passed, failed = [], []
    for line in process.stdout:
        event = json.loads(line)
        if event.get("Action") in ("pass", "fail") and "Test" in event:
            name = event["Test"]
            (passed if event["Action"] == "pass" else failed).append(name)
            print(f'{event["Action"]}: {name}')
        # Only emit fixed, data-free boundary categories for cross-runtime diagnosis.
        if event.get("Action") == "output":
            for category in ("Rust producer collection failed", "Rust independent expectation failed", "Rust backend consumer failed", "Python native/remote consumer failed", "compiled WASM browser SDK admission failed"):
                if category in event.get("Output", ""):
                    print("diagnostic: " + category)
        # Do not forward arbitrary upstream diagnostics or test payloads.
    status = process.wait()
    if tested_sources != source_digest():
        raise SystemExit("native sources changed during verification; rerun required")
    if args.report:
        report = {"veraison": REVISION, "sources_sha256": tested_sources,
                  "go": subprocess.check_output(["go", "version"], text=True).strip(),
                  "passed": passed, "failed": failed, "exit_code": status,
                  "live_hardware_tested": False, "legacy_equality_required": False}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
