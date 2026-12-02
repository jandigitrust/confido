"""Prepare the exact upstream VTS source; its perf filenames prevent Go module ZIPs."""

import argparse
import hashlib
import fcntl
import subprocess
from pathlib import Path

REVISION = "9648cd9649df6283ad7eba3fbde11960620d2aac"
ROOT = Path(__file__).resolve().parents[1]


def prepare_source(offline):
    """Fetch once and reject a substituted or locally modified VTS checkout."""
    source = ROOT / ".deps/services"
    if not source.exists():
        if offline:
            raise SystemExit("Provide the pinned local .deps/services checkout for offline builds")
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
    # Keep the original checkout available for historical builds and fixtures.
    # The embedded worktree differs only by the reviewed additive constructor.
    embedded = ROOT / ".deps/embedded-services"
    if not embedded.exists():
        subprocess.run(["git", "-C", str(source), "worktree", "add", "--quiet", "--detach",
                        str(embedded), REVISION], check=True)
    files = {"vts/trustedservices/embedded.go": "embedded.go.in", "log/embedded.go": "logging.go.in"}
    status = subprocess.check_output(["git", "-C", str(embedded), "status", "--porcelain", "-z", "--untracked-files=all"])
    rev = subprocess.check_output(["git", "-C", str(embedded), "rev-parse", "HEAD"], text=True).strip()
    allowed = {("?? " + target).encode() for target in files}
    if rev != REVISION or any(row and row not in allowed for row in status.split(b"\0")):
        raise SystemExit("Unexpected changes in embedded Veraison source")
    identity = hashlib.sha256(REVISION.encode())
    for target, name in sorted(files.items()):
        body = (ROOT / "internal/veraison/upstream" / name).read_bytes()
        dest = embedded / target
        if dest.is_symlink() or (dest.exists() and dest.read_bytes() != body):
            raise SystemExit("Embedded source differs from the reviewed upstream delta")
        if not dest.exists():
            dest.write_bytes(body)
        identity.update(target.encode() + b"\0" + body)
    print(f"Veraison base {rev}, embedded source {identity.hexdigest()}")


def prepare(offline=False):
    cache = ROOT / ".deps"
    cache.mkdir(exist_ok=True)
    with (cache / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        prepare_source(offline)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    prepare(parser.parse_args().offline)
