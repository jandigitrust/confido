# Packaging checks

Run `python3.15 -m unittest discover -s tests -v` from the repository root.
These tests cover attribution, source identities, explicit browser service
permissions, version metadata, wheel installation and release gating.

Evidence cryptography/policy and cross-runtime EAR admission are exercised by
`scripts/check_snapshot.py`. The former browser-local full-verifier parity
harness and its deployment-specific collection tests are retired in 0.3;
compiled WASM result admission and service boundaries have replacement checks.
Historical live browser records do not qualify the new service-backed contract.
