# Confido portable verifier

`verify(VerificationInput, policy_bytes, VerificationContext)` synchronously
validates supplied evidence. No HTTP, TPM, TLS session, files, clock lookup,
random challenge generation or application admission is performed here.

Python packaging is in `../bindings/python` (`confido_client`). The same SDK
provides live collection through the native client. Browser SDK packaging is
in `../bindings/wasm`. `make wheel`/`make install` forward to the Python package.
Legacy connection APIs were removed; see [migration](../docs/migration-0.2.md).

The independent experimental `session_binding` Rust module prepares and verifies
the existing GA4GH signed fixture using caller-supplied challenge and TLS context.
It has no TLS/HTTP dependency and provides no TEE or admission guarantee. See
[the contract and adapter mapping](../docs/session-binding.md).

`verify_request_json(bytes)` decodes the published invocation envelope and uses
the same verifier. `VerificationRequest::from_json` exposes owned exact bytes for
reuse through the borrowed API. `VerificationError::kind()` classifies invocation
and technical errors; completed negative appraisals remain structured results.
`supported_profiles()` returns backend-owned versions and assurance scope.
Invocation envelopes must contain independently approved local policy and
caller-selected context. Use the raw API for peer evidence with separate local
trust inputs; an envelope cannot establish trust in its own policy or nonce.
See the [invocation contract](../docs/verifier-invocation.md) for limits, safe
diagnostics, binding compatibility and migration from the GA4GH adapter.

The implementation is split by verification stage: `verify.rs` owns policy
parsing and orchestration, the pinned `evidence-core` Git dependency decodes
SNP/HCL and quote structures, `crypto.rs` validates AMD certificate paths,
`reference.rs` compares IMA measurements, `pcr.rs` replays PCR state, and
`result.rs` defines structured checks and results. `lib.rs` exposes the public
API. Larger unit tests live in
[Evidence core](https://github.com/teraveri/evidence/blob/900d420b0928c4693e1143aa33a33ab670147e3c/core/src/formats/tests.rs)
and `src/reference/tests.rs`; installed-wheel tests and fixtures are under `tests/`.

A `verified` result concerns evidence only. The caller must separately authenticate
its actual TLS peer and decide whether to send credentials or application requests.
The bounded Milan/Genoa SNP/HCL/vTPM profile and its coverage limits are described in the
[repository README](../README.md).

The decoder accepts SNP report versions 2, 3 and 5. Version 5 preserves the
SNP field offsets and signature boundary used here (AMD [ABI 1.58, table
23](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf)).
Mitigation vectors, SEV-TIO and page-swap policy are not appraised or claimed.
Other report versions and processor products remain rejected. Each supported
product requires its own locally enrolled AMD ARK digest, launch measurement,
TCB floor and IMA reference; a Milan enrollment cannot authorize Genoa.

`PreparedVerifier` reuses caller-approved policy/material without storing report,
nonce/time or verdict. Supply evidence and explicit context on every call. Its
report-free configuration and error semantics are in
[the invocation reference](../docs/verifier-invocation.md#prepared-policy-and-material).
