# Building Confido 0.3

The authoritative native/backend contract is in the [native reference](docs/architecture.md) and the
[SDK examples](docs/protocols/snapshot-sdk.md) cover the caller APIs.
Linux amd64/glibc is the qualified native composition platform. Native appraisal
requires Go 1.26.11 and C tooling, without a Rust worker or external VTS daemon.
Rust 1.98.0 builds result admission and transport.

From the repository root:

```sh
cargo test --locked --manifest-path sdk/rust/core/Cargo.toml
cargo test --locked --manifest-path sdk/rust/client/Cargo.toml
cargo build --locked --manifest-path cli/Cargo.toml
python3 scripts/build_native.py
CONFIDO_NATIVE_LIBRARY="$PWD/.artifacts/native/libconfido.so" \
  cargo test --locked --manifest-path sdk/rust/client/Cargo.toml --test native_selection -- --ignored
```

The same `libconfido.so` and generated `libconfido.h` also expose the independent
TLS session-binding C ABI 1. Qualify its installed C consumers, historical wire
vectors and real TLS 1.3 Rust consumer with:

```sh
python3 scripts/check_binding.py --report .artifacts/session-binding.json
```

This requires the native Go/C and Rust toolchains above and Python 3 (stdlib
only). Test peers and keys are synthetic. [API, guarantees and C example](docs/protocols/session-binding.md).

For full snapshot/consumer acceptance, install CPython 3.15.2, httpx 0.28.1,
maturin 1.15.0, Node 24, wasm32-unknown-unknown and wasm-bindgen CLI 0.2.100, then run:

```sh
python3.15 scripts/check_snapshot.py --python python3.15 --report .artifacts/snapshot.json
python3.15 -m unittest discover -s tests -v
python3.15 extension/build.py
python3.15 extension/build.py --browser firefox
python3.15 extension/build.py --browser safari
```

The runner installs the Python module and WASM SDK into a temporary directory,
uses independent native host processes, and exercises real Go-produced EAR.
It does not publish or deploy anything. Browser runtime/CORS/client-certificate
qualification on a deployed service is separate from compiled-WASM/Node checks.

To build an installable Python wheel, install maturin 1.15.0 and use:

```sh
make -C sdk/python install PYTHON=python3.15
```

The wheel Makefile defaults SOURCE_DATE_EPOCH to the ZIP epoch (1980-01-01 UTC). This keeps archive and CycloneDX metadata stable across repeated builds. Release builders may supply their own fixed source epoch. The Makefile generates resolved dependency attribution and installs the current
manifest version through pip. Package SemVer is `0.3.0-alpha.3`, Python PEP 440 is
`0.3.0a3`, native request generation is 4 and C ABI is 3.

## Upstream sources and release artifacts

Run `python3 scripts/prepare_veraison.py` to fetch the pinned Veraison Services Git tree. Upstream filenames prevent distribution of this revision through a Go module ZIP. The preparer verifies the clean base and constructs a detached worktree with exactly two additions from `internal/veraison/upstream`. It reports the combined source identity. The root module replace points at this prepared tree.

Offline builders can supply a full clean Git checkout at `.deps/services` at the catalog revision and run `python3 scripts/prepare_veraison.py --offline`. Preload the normal Go module cache from a connected trusted build using `go mod download` and the Cargo cache using the locked manifests. Build with `GOPROXY=off` and `CARGO_NET_OFFLINE=true`. Preparation happens before compilation. Appraisal uses operator-supplied local material.

Install or copy the native artifacts from `.artifacts/native/`. The wheel contains result admission and Python adapters. Direct evidence appraisal requires the separate matching shared library. The JS/WASM package requires an explicitly approved service for evidence appraisal. Wheel build targets outside Linux amd64/glibc qualify only their independently tested portable package paths.

After the full runner and the extension builds, run `python3.15 scripts/release_manifest.py`. The external manifest binds the executable, library/header, CLI, wheel, JS/WASM, browser archives and native notices to their actual bytes. Runtime and qualification harness have separate input hashes. Browser packages are unsigned unpacked-extension distributions, tested locally.

External Go applications importing `github.com/jandigitrust/confido/verifier` must
supply the same pinned Services replacement in their main module. Go only applies
replace directives from the main module. Point it to the verified embedded
checkout prepared above before resolving or building that application.

On Linux, build the test host with `go test -race -c -o /tmp/confido-verifier-test ./verifier`.
From `verifier/`, run `strace -f -e trace=bind -e inject=bind:error=EACCES /tmp/confido-verifier-test -test.run '^TestRealSNP$'`.
Both original-token outcomes must pass with binding denied.
