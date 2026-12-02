"""Build the Go executable and embeddable C library; no Rust/native worker."""
import hashlib
from pathlib import Path
import subprocess
from prepare import prepare

ROOT = Path(__file__).resolve().parent


def build():
    """Keep generated binaries outside source inputs; emit only artifact metadata."""
    prepare()
    output = ROOT / ".artifacts/native"
    output.mkdir(parents=True, exist_ok=True)
    for name, args, package in [
        ("confido-hosted", [], "./cmd/confido-hosted"),
        ("libconfido.so", ["-buildmode=c-shared"], "./cmd/confido-native"),
    ]:
        path = output / name
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", *args, "-o", str(path), package], cwd=ROOT, check=True)
        print(f"{name} sha256={hashlib.sha256(path.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    build()
