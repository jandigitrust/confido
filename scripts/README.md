# Build and acceptance helpers

- `check_snapshot.py` builds and qualifies the native appraiser plus Rust,
  installed Python and compiled WASM consumers, with no hardware/deployment claim.
- `tests/integration/browser.mjs` exercises original Go EAR and explicit Node mTLS/
  mocked fetch boundaries using compiled WASM; it is not live browser acceptance.
- `check_verifier_dependencies.py` prevents evidence appraiser/I/O dependencies
  from entering the relying-party crate or browser result verifier.
- `source_fingerprint.py` and `prepare_attribution.py` stamp build inputs and
  collect resolved target dependency notices. `release_gate.py` gates publication
  on package identity/version; prereleases do not publish through the main gate.

- `capture_genoa.py` captures a private challenged response from the isolated JAN listener.
- `check_jan_ima.py WIRE -` reads the corresponding kernel binary IMA log from stdin and emits only comparison metadata.
- `tests/integration/python_sdk.py` exercises the installed SDK with the Go interoperability harness.

`release_manifest.py` binds built packages and the resolved native dependency graph to the catalog and source fingerprints.

[Build and qualification](../BUILDING.md)
