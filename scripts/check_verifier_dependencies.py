"""Keep relying-party result admission free of evidence appraisal and native I/O."""

import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
for manifest, target in [
    ("sdk/rust/core/Cargo.toml", None),
    ("sdk/javascript/Cargo.toml", "wasm32-unknown-unknown"),
]:
    cmd = [
        "cargo",
        "tree",
        "--locked",
        "--manifest-path",
        str(root / manifest),
        "-e",
        "normal",
        "--prefix",
        "none",
    ]
    if target:
        cmd += ["--target", target]
    graph = subprocess.check_output(cmd, text=True)
    names = {line.split()[0] for line in graph.splitlines()}
    forbidden = names & {
        "openssl",
        "openssl-sys",
        "tss-esapi",
        "tss-esapi-sys",
        "reqwest",
        "tokio",
        "hyper",
        "rustls",
                        "az-snp-vtpm",
        "confido-client",
 "evidence-core",
 "evidence-protocol",
    }
    # Application-adapter packages belong to consumers, not the portable verifier.
    forbidden.update(name for name in names if name.startswith("ga4gh-"))
    if forbidden:
        raise SystemExit(
            f"{manifest}: forbidden verifier dependencies {sorted(forbidden)}"
        )
    print(manifest + ": portable dependency guard passed")
