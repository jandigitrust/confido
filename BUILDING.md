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
```

For full snapshot/consumer acceptance, install CPython 3.15.2, httpx 0.28.1,
Node 24, wasm32-unknown-unknown and wasm-bindgen CLI 0.2.100, then run:

```sh
python3.15 scripts/check_snapshot.py --python python3.15 --report .artifacts/snapshot.json
python3.15 -m unittest discover -s tests -v
python3.15 extension/build.py
python3.15 extension/build.py --browser firefox
```

The runner installs the Python module and WASM SDK into a temporary directory,
uses independent native host processes, and exercises real Go-produced EAR.
It does not publish or deploy anything. Browser runtime/CORS/client-certificate
qualification on a deployed service is separate from compiled-WASM/Node checks.

To build an installable Python wheel, install maturin 1.15.0 and use:

```sh
make -C sdk/python install PYTHON=python3.15
```

The Makefile generates resolved dependency attribution and installs the current
manifest version through pip. Package SemVer is `0.3.0-alpha.2`, Python PEP 440 is
`0.3.0a2`, native request generation is 4 and C ABI remains 2.
