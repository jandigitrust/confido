# Packaging checks

Run `python3.15 -m unittest discover -s tests -v` from the repository root.
These tests cover attribution, source identities, explicit browser service
permissions, version metadata, wheel installation and release gating.

Evidence cryptography/policy and cross-runtime EAR admission are exercised by
`scripts/check_snapshot.py`.
