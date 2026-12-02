# Native reuse acceptance

This record covers local Linux amd64 execution of the experimental native
replacement based on Confido `e09e4947c931ee77d626de3a897bf0df097e7670` and unmodified
Veraison Services `9648cd9649df6283ad7eba3fbde11960620d2aac`. The exact tested source
fingerprint, fixture hashes, 42 passing test/subtest names (16 top-level tests),
Go version and advisory result are retained in [verification-reuse.json](verification-reuse.json).
The final commit containing these inputs is identified in the delivery record;
the source fingerprint avoids a self-referential commit hash in this document.

The accepted local scope is `snp-platform-challenge/1`, not the full legacy
HCL/vTPM/IMA or workload TLS context. The [capability manifest](capabilities.json),
[replacement map](replacement-map.md) and [API/call graph reference](README.md)
define the behavior and remaining custom extensions. This is not a deployment,
live hardware qualification or complete production verifier claim.

## Executed evidence

`python3 hosted/veraison/check.py --report ...` completed with exit 0 using
`go test -mod=readonly -race -count=1 -json ./...`. Its input fingerprint was
unchanged over that final run:
`0bbe38680e205166f4d8b19a67ce27edff451359d68651ee785290cd870b94e1`.

| Boundary | Executed evidence and limit |
| --- | --- |
| Real SNP cryptography | Recorded upstream TSM report and native CoRIM affirm through stock SNP/go-sev-guest. Independent fixed upstream test challenge matches; changing the expected challenge, report signature, report size or collateral prevents affirmation. This is recorded evidence, not a new hardware collection or live freshness test. |
| Material admission/query | Actual registered SNP profile validation rejects upstream missing-vendor/model and invalid measurement-key fixtures. Native queries reject wrong ARK (real ASK under the same selector), wrong subject, mismatching/missing references, expired and not-yet-valid CoRIM. Admission rejects references without launch digests. Closed store service and swapped selection hash fail invocation. |
| Isolation | Concurrent independently owned stores with good/bad material retain differing appraisals. Separate minimum-SVN model engines run concurrently without policy/material switching. |
| Real Rego | Raising admitted minimum Guest SVN changes finalized genuine-report EAR to Contraindicated. Actual PolicyManager/Agent/OPA unit projections reject nonzero VMPL, debug, migration, low SVN, unauthenticated state and missing mandatory booleans. These unit projections are synthetic established facts, not forged signed SNP statements. Missing mandatory policy, invalid rule compilation and injected agent evaluation failures are distinct from completed appraisals. |
| Native EAR | Actual VTS finalization/signing and signature verification preserve the native status/vector result. Tests reject signer failure, invalid signature, nonce swap, association replacement, in-place material hash mutation and child substitution. No legacy verdict extraction occurs. |
| HTTP | Real client-certificate TLS, v3 routes, old-route 410, content type, method, size/capacity limits, safe error bodies and body-read deadline. Installed server performs genuine SNP appraisal outside checkout with empty PATH, verifies the EAR signature and drains on SIGTERM. |
| C ABI | Independent ctypes host runs library outside checkout with empty PATH, ABI 2 initialization/selection, concurrent positive/negative calls, owned buffers, close/call races and repeated close. Both saved results are verified with the test signer public key in Go. |

The stock upstream finalizer remains authoritative; no status translation exists.
No separately manufactured Warning/None fixture or exhaustive EAR-state proof is
claimed. No HCL/TPM/IMA or TLS-binding cryptography executed in this increment;
requests for those contexts are explicitly rejected. HWID/TCB certificate
correspondence is a documented upstream gap, not a claimed negative test.

`go mod tidy` completed, `go mod verify` reported all modules verified, and the
native test/build commands use `-mod=readonly`. The pinned services checkout was
verified clean. `govulncheck@v1.10.0`, Go 1.26.11, database updated
2026-11-24T15:56:00Z, reported zero reachable and zero imported-package findings.
Its sole module-only notice was GO-2026-5932 for the unimported
`golang.org/x/crypto/openpgp` package. This is a database snapshot, not a security
proof or assurance about unknown defects.

The linked upstream `go-gen-ref` pin declares Apache 2.0 in its
[pinned README](https://raw.githubusercontent.com/jraman567/go-gen-ref/42d976f86e46/README.md);
it has no separate root license file. License files for the other newly linked
key modules were found locally. No full redistribution/compliance audit or
binary publication is claimed.

## Packaging and review

The executable and C library use the same Go engine. Production Rust stages,
numeric dispatch, session bridge, archive identity/linking and private legacy
EAR payload reconstruction are removed. Historical oracle source remains a
diagnostic artifact; it is neither built nor linked into native acceptance.
Portable verifier/client/SDK code is unchanged and was not broadly requalified.
Only their documentation links were adjusted.

`python3 hosted/veraison/build.py` completed for the executable and C shared
library/header. SHA-256, sizes and ELF dependencies are retained in the metadata.
Both ELF artifacts depend on `libc.so.6`, the Linux loader and VDSO; no external
crypto, Rust or VTS library is listed. The build graph has no Rust archive or
Cargo step, and dynamic symbol inspection found no Rust symbols. The library
exports only the version query and new `confido_v2_*` entry points.

Installed tests separately exercise both public
entry points; the library concurrency host is not itself built with Go's race
instrumentation, while direct engine tests are. No external VTS daemon, hardware,
registry service, worker executable or upstream PR is required or published.

Review checked production calls against the selected context, source-backed
capability claims, actual profile validation, material/policy isolation,
mandatory policy selection, original EAR authority, input/signing association,
C/HTTP compatibility changes, lifecycle and safe diagnostics. In-scope findings
were fixed and the final race suite passed. Remaining documented limitations
are scoped capabilities, not claims of completed
production assurance. CI configuration now runs this native suite without Rust;
remote CI execution is not claimed by this local record.
