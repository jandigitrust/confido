# Attested snapshot acceptance, 2026-12-02

The experimental `attested-snapshot/1` context and
`azure-hcl-rsa-sha256-enrolled-pcr10/1` producer profile passed local acceptance.
This record covers the change from
`4d04536d4e9961f18c6f3e140c70eef4b9649e3f`; the delivery commit contains this record.
The [machine-readable report](verification-snapshot.json) identifies the tested
native sources, all five Rust/consumer source sets, toolchains and native artifacts
by SHA-256. Source guards remained unchanged throughout the successful complete
qualification run. Documentation and this report are outside those source hashes.

## Implemented and exercised

One coherent synthetic test trust domain supplies an explicitly admitted test
ARK, ASK and VCEK, a genuinely signed SNP-v2 report committing to HCL runtime data,
the corresponding RSA AK and signed TPM quote, and an independently challenged
certificate/IMA snapshot. These are cryptographic fixtures, not recorded hardware
acceptance or evidence of current collector interoperability. Normal production
verification operations and admission rules process the fixture; no fixture-only
integrity bypass exists.

The actual native VTS lifecycle invokes maintained SNP and TPM verification,
authenticates exact HCL runtime bytes, checks quote extraData/PCR selection/digest,
queries genuine CoMID references, and runs PolicyManager → Agent → OPA before
native EAR finalization and signing. No Rust evidence worker or external VTS
daemon participates. The original standalone SNP challenge context is preserved.

| Acceptance question | Observed result |
| --- | --- |
| Coherent complete-context positive | Native affirmative EAR through SNP → HCL/AK → quote → independent nonce/certificate/log → enrolled PCR10/log references → OPA. |
| Broken joins or substitutions | Report/key/signature, HCL, certificate, log, PCR, caller nonce, material and model mutations cannot affirm the complete context. |
| Real measured-state policy | Wrong admitted snapshot references produce a completed native Contraindicated result through OPA. |
| Shared state and failures | Mixed concurrent valid/invalid nonces pass with the Go race detector; existing immutable material isolation, missing-service, policy and signer failure checks remain active. |
| Relying-party distinction | Actual positive and Contraindicated Go EARs retain their native outcomes in Rust; invalid signatures and unrelated expectations are admission errors. Unit tests also preserve None and Warning. |
| All consumer paths | Rust and Python call both installed C ABI 2 and the real mTLS service; compiled WASM admits original Go EAR; JavaScript calls the real service using Node mTLS and checks mocked transport failures. |

The EAR's signed native-v4 association selects the complete context/profile and
binds exact request/evidence/material/model hashes. Successful integrity adds
subject AK SPKI, certificate, log and expectation identities. Signed coverage and
assumptions distinguish an established link from an operator assumption. Early
negative results need not contain authenticated subject facts.

Rust verifies original JWS bytes with the independently trusted Ed25519 key before
parsing claims. Its bounded Go-EAR projection checks the designated child,
generation, profile, nonce, exact associations and caller time window. It retains
the original token and native claims; there is no reconstructed result-v2 verdict.
This qualifies the actual Go token contract without assuming compatibility with
another Rust EAR library generation.

## Checks and artifacts

The full [cross-runtime runner](../../scripts/check_snapshot.py) completed with
exit code 0 and no failed Go test names. The report lists individual native tests
and subtests; it is not a count of independent scenarios. Go ran with `-race`.
The run included four Rust result tests and four Python API tests. Eighteen
packaging/build unit tests also passed.

The native executable, shared library and C header were built and their hashes
were checked after qualification. Executable/library checks ran outside the
checkout with an empty worker PATH. ELF dependencies were libc and the system
loader; no Rust dynamic symbols were present. A CPython 3.15 wheel
(`0.3.0a1`, manylinux_2_34_x86_64, development profile) was built, installed and
exercised. The Chromium MV3 extension package was built. No registry publication
or browser deployment was performed.

The qualified environment was Linux x86_64/glibc 2.35, Go 1.26.11,
Rust 1.98.0, CPython 3.15.2, httpx 0.28.1, Node 24.23.0 and
wasm-bindgen 0.2.100. Veraison Services is pinned to
`9648cd9649df6283ad7eba3fbde11960620d2aac`; go-tpm-tools is pinned to
`v0.4.11-0.20261002205230-a70a43c8f2ac`. The shared wire adapter was checked against
Evidence's pinned protocol/formats source; it does not authenticate evidence.

`go mod verify` passed. `govulncheck@v1.10.0` reported zero reachable or imported
package findings and one module-only notice for unimported OpenPGP
(`GO-2026-5932`). An OSV query over 165 unique Rust registry package versions
returned no findings after transport dependency updates. These are observations
from this qualification, not guarantees about later advisory databases.

CI now contains the native and cross-runtime consumer jobs. This record reports
local execution only; no remote CI result is asserted.

## Migration and limits

The [replacement map](snapshot-replacement-map.md) names every surviving Rust
module and caller. The old full evidence crypto/orchestration/reference/PCR
engine, prepared/result-v2 API, peer/session fixture APIs, historical oracle
executable and browser-local appraisal helpers are removed. Their relevant
semantics now belong to native join/reference/policy/lifecycle tests and Rust
result-admission tests. Saved historical records remain available. Active code
has no legacy fallback, relocated legacy engine or evidence-appraisal dependency
in Rust. SDK 0.3 explicitly changes the browser capability to service appraisal.

The supported profile is deliberately bounded: SNP-v2/VCEK, one HCLAkPub RSA
key, RSASSA/SHA-256, one contiguous SHA-256 PCR bank (11..24 PCRs), printable-ASCII
`ima-ng` entries, and enrolled PCR10 plus exact canonical-log hash references.
There is no IMA replay, boot-aggregate derivation or log-completeness proof.

Operator approval must authorize the platform/HCL metadata creator. AK hardware
creation/residency, HWID/TCB-to-VCEK correspondence, certificate revocation and
historical-time verification remain gaps. Caller nonce/attempt control and the
current verifier clock remain assumptions; a fresh quote does not prove a newly
generated SNP report. Certificate inclusion does not prove its private-key
possession or ownership of an actual TLS session.

Live hardware/collection, browser CORS/client-certificate deployment, complete
trust-model inheritance, TLS exporter protocols, workload routing,
application/model/GPU coverage and application authorization require separate
qualification. See the [contract](README.md) and [capability manifest](capabilities.json)
for the supported behavior and consequences.
