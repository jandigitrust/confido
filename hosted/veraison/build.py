"""Build the executable and embeddable C library with Rust stages linked in."""
import hashlib
from pathlib import Path
import subprocess
from prepare import prepare

ROOT = Path(__file__).resolve().parent

def build_native():
    """Invalidate Go's cgo cache when the linked Rust archive changes."""
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path",
                    str(ROOT.parent / "native/Cargo.toml")], check=True)
    archive = ROOT.parent / "native/target/release/libconfido_native.a"
    identity = '#define CONFIDO_NATIVE_ARCHIVE_SHA "' + hashlib.sha256(archive.read_bytes()).hexdigest() + '"\n'
    header = ROOT / "native_identity.h"
    if not header.exists() or header.read_text() != identity:
        header.write_text(identity)


def build():
    """Keep generated binaries outside source inputs; emit only artifact metadata."""
    prepare()
    build_native()
    output = ROOT / ".artifacts/native"
    output.mkdir(parents=True, exist_ok=True)
    for name, args, package in [
        ("confido-hosted", [], "./cmd/confido-hosted"),
        ("libconfido.so", ["-buildmode=c-shared"], "./cmd/confido-native"),
    ]:
        path = output / name
        subprocess.run(["go", "build", "-mod=readonly", *args, "-o", str(path), package], cwd=ROOT, check=True)
        print(f"{name} sha256={hashlib.sha256(path.read_bytes()).hexdigest()}")

if __name__ == "__main__":
    build()
