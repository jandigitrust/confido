"""Prepare the exact upstream VTS source; its perf filenames prevent Go module ZIPs."""

import subprocess
from pathlib import Path

REVISION = "9648cd9649df6283ad7eba3fbde11960620d2aac"
ROOT = Path(__file__).resolve().parents[1]


def prepare():
    """Fetch once and reject a substituted or locally modified VTS checkout."""
    source = ROOT / ".deps/services"
    if not source.exists():
        source.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
            "https://github.com/veraison/services.git", str(source),
        ], check=True)
        subprocess.run(["git", "-C", str(source), "checkout", "--quiet", "--detach", REVISION], check=True)
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(source), "status", "--porcelain", "--untracked-files=all"])
    if head != REVISION or dirty:
        raise SystemExit("VTS source differs from the pinned clean revision")
    print(f"Veraison source verified: {head}")


if __name__ == "__main__":
    prepare()
