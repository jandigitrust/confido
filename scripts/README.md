# Build and acceptance helpers

- `check_snapshot.py` builds and qualifies the native appraiser plus Rust,
  installed Python and compiled WASM consumers, with no hardware/deployment claim.
- `check_snapshot_browser.mjs` exercises original Go EAR and explicit Node mTLS/
  mocked fetch boundaries using compiled WASM; it is not live browser acceptance.
- `check_verifier_dependencies.py` prevents evidence appraiser/I/O dependencies
  from entering the relying-party crate or browser result verifier.
- `source_fingerprint.py` and `prepare_attribution.py` stamp build inputs and
  collect resolved target dependency notices. `release_gate.py` gates publication
  on package identity/version; prereleases do not publish through the main gate.

The 0.2 oracle/equality and old browser collection/permission/deadline harnesses
are retired. Their evidence remains at the commits identified by historical
acceptance records. New cryptographic, transcript, policy, lifecycle and consumer
checks belong to the native snapshot suite. See the
[canonical procedure](../hosted/veraison/README.md#verification-and-remaining-limits).
