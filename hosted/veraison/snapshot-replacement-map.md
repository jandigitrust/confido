# Snapshot ownership and replacement decision

Status: implemented for the experimental v4 profile, superseding the narrower
migration boundary at `4d04536d4e9961f18c6f3e140c70eef4b9649e3f`. Qualification and
remaining limitations belong to the
[acceptance record](acceptance-snapshot-2026-12-02.md) and
[capability manifest](capabilities.json).

| Responsibility | Owner/input contract | Disposition and focused acceptance |
| --- | --- | --- |
| SNP/certificates | `go-sev-guest/verify.SnpAttestation`, `SnpReportSignature`; original v2 report + supplied collateral, CoMID-selected ARK | Implemented with current clock and explicit roots; report signature/key swaps fail. HWID/TCB correspondence and revocation remain gaps. |
| HCL→AK | `snapshotScheme.prepare`/integrity; exact runtime bytes, SHA256 commitment and zero tail | Narrow Go format join; one authenticated HCLAkPub RSA key. Valid platform report for another key cannot authenticate original quote. AK hardware creation/residency is not proven. |
| Quote→challenge/PCR | `go-tpm-tools/quote.Verify`, legacy go-tpm decode/encode guard; unchanged TPMS_ATTEST + unsigned signature wrapper | Maintained helper reuse; RSA/SHA256, one SHA256 bank. Signature/PCR/nonce mutations cannot affirm. No conversion of signed RSA evidence to EnactTrust. |
| Snapshot | `canonicalIMA` and fixed wire-v1 transcript; independent nonce, certificate DER and ordered bounded entries | Custom format/transcript adapter, not a second crypto engine. Certificate/log substitutions fail. Printable ASCII ima-ng subset only. |
| Measured state | Actual CoRIM-store query using private class OID + launch instance; typed PCR10/log digest measurements | Enrolled PCR10 plus exact snapshot, same-triple matching. Changed admitted reference changes OPA outcome; no IMA replay/boot-aggregate/completeness claim. |
| Material/model | Immutable per-engine native stores, existing mandatory policy gate; operator-approved unsigned CoRIM + bounded parameters | No sidecar byte channels, publisher inference, arbitrary caller Rego or per-request shared policy switching. Existing isolation/service-fault tests retained; composite concurrency added. |
| Policy/final result | Native PolicyManager→Agent→OPA→VTS finalizer/signer | Native vector/status and original EAR are authoritative. Bad references/minimum SVN yield completed negatives; service/signing faults remain invocation errors. |
| Consumer admission | Rust `admit_result`; original token, independently trusted Ed25519 key, retained selection/nonce/request/time | Original JWS verified before claims, exact supported profile/generation and associations; issued-at and local observation window; valid negatives preserved. Real Go EAR tested across consumers. |
| Connection/use | Caller-owned actual transport and attempt | No remote result manufactures local TLS ownership, private-key possession, route equivalence or traffic authorization. Legacy peer/session fixture APIs explicitly retired. |

## Surviving Rust roles and callers

| Module | Role and actual caller |
| --- | --- |
| `verifier/src/admission.rs` | Relying-party JWS authentication/applicability; native client, CLI, Python and WASM. |
| `verifier/src/request.rs` | Shared unsigned Evidence-wire container adaptation and independent expectation construction; native collection, Python and WASM. No SNP/HCL/TPM authentication or policy. |
| `verifier/src/lib.rs` | Versioned result API/build identity exports; those same consumers. |
| `client/src/lib.rs` | Caller-configured collection/HTTPS or in-process C transport, buffers/lifetime and result admission; CLI and Rust applications. |
| `cli/src/{main,commands}.rs` | Bounded files, commands and runtime; executable. |
| `bindings/python/src/lib.rs` | PyO3 result/data mapping; installed `confido_client`. |
| `bindings/wasm/src/lib.rs` | Browser-local result/data mapping and signature verification; browser SDK and extension. |
| Each `build.rs`, shared `build_support.rs` | Build-only source/toolchain identity; Cargo package builds. |

No Rust evidence primitive/provider remains. Old crypto, verify/staged orchestration,
reference/PCR engine, prepared/request-v2/support/result-v2 assembly, session fixture,
peer-checked client transport and historical oracle executable are removed from
active code. Shared request adaptation was redefined as data only, not moved from
the retired evidence engine. Native direct and remote consumers reach one Go
appraiser; Python/WASM call the same Rust result code, not an evidence appraiser.

## Decision and consequences

The maintained TPM helper supports the actual RSA signature family, while the
built-in EnactTrust envelope does not. Its single-bank representation determines
the deliberately smaller producer profile. Enrolled PCR10/snapshot references
provide a useful bounded measurement mode without inventing generic upstream IMA
support. Stock standalone SNP challenge semantics remain intact; the HCL join uses
its maintained dependency because report_data is a different commitment.

When caller nonce, certificate, exact log or quote PCR changes, no complete
snapshot context may affirm. Tests exercise those joins in one coherent synthetic
trust domain. When a valid native negative reaches a relying party, it remains a
native negative; signature/selection/time mismatch is an admission error. A missing
backend never selects legacy code. These scenarios drive the replacement tests.

Costs: SDK 0.3 is breaking; browser appraisal needs an explicit service, legacy
archives/session fixtures are retired, live collectors/browsers require separate
qualification, current-clock verification and upstream gaps remain visible.
Formal inheritance, full replay, exporter protocols and deployment are deferred.
