# Veraison compatibility acceptance — 2026-12-01

This local Linux x86_64 run tested the working tree on
`feat/19-veraison-hosted`, based on Confido
`8132d90b5720a5bee140552d835586aa923a40c6`, against Veraison Services
`9648cd9649df6283ad7eba3fbde11960620d2aac`.
The [machine record](acceptance-2026-12-01.json) retains revisions, toolchains,
source/fixture SHA-256 values and every passing test name. Its source digest
covers maintained hosted/core code, tests, lockfiles and build helpers; the
runner rejects changes to those inputs during verification. It excludes this
dated record, documentation and the CI definition.

| Boundary | Observed result |
| --- | --- |
| Real VTS, scoped store, custom scheme, Rust core, policy-manager evaluation, finalization, signed EAR and compatibility adapter | 17 top-level hosted tests passed under Go's race detector; no failures |
| Independent pinned baseline | All 35 comparison cases returned identical complete result bytes or identical invocation categories |
| Signature/platform/reference/context and malformed/incomplete/unsupported cases | Status, reason, ordered checks, payload, original-byte hashes and coverage are compared through complete payload equality |
| Request-specific trust material and reference selection | Cross-request anchor/reference substitution and retired lookups rejected; 16 simultaneous requests with different policies/material retained their own results; Teraveri-shaped selectors preserved |
| EAR and infrastructure failures | Missing/modified payload, association substitution, invalid signature, signing/bridge failures and handled VTS bad evidence returned invocation failures without an appraisal |
| Process and HTTP budgets | Oversized stdout rejected during pipe consumption; malformed bridge frames/results, process failure, cancellation, body deadline and concurrency saturation classified |
| Installed service | Actual executable and separately installed bridge ran outside the checkout, accepted the signed fixture over verified mutual TLS, returned identical payload bytes and exited cleanly on SIGTERM |
| Portable Rust and client | 29 verifier unit tests, 11 session-binding tests, one doctest and four client tests passed; CLI build and portable dependency guard passed |
| Installed CPython 3.15.2 wheel | 11 verifier, 19 client/console and 29 build/helper tests passed; signed-fixture verification also passed with the working directory outside the checkout |
| Browser SDK and extension | Chromium and Firefox Python/WASM parity and signed invocation checks passed; Chromium installed MV3 worker/CSP/replay, asset-identity rejection and stubbed permission-denial checks passed |
| Dependency advisory check | `govulncheck` v1.10.0 on Go 1.26.11 found no affected symbols or imported packages; it reported one advisory in a required module whose affected packages/symbols were not used |
| Review | Complete change reviewed against the baseline; no remaining blocking local finding; `git diff --check` passed |

The hosted runner was invoked from `hosted/veraison`:

```sh
python3 check.py --report /mnt/workspace/notes/confido/issue-19-veraison.json
```

The Go toolchain was 1.26.11 and Rust was 1.98.0. The initial advisory scan on
Go 1.26.10 identified [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859);
the final module/toolchain requirement includes its fix. Portable and binding
commands follow the [build guide](../../BUILDING.md); hosted reproduction and
deployment follow the [backend guide](README.md#build-test-and-deploy).

The comparison fixture is synthetic and public. No live TEE, AMD KDS, Teraveri
retrieval, workload enrollment or production deployment was tested. The
Teraveri-shaped case checks preservation of caller-selected metadata and exact
reference bytes, not registry availability or publisher authentication. Existing
hardware/coverage/freshness/TLS-session limitations remain unchanged. CI was
updated to reproduce and retain the hosted report, but remote CI was not run
as part of this local acceptance.
