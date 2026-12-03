# Native appraisal contract

A Go engine instance owns one immutable trust context and model. The trusted
operator supplies an unsigned, admitted SEV-SNP CoRIM, bounded model configuration
and separate EAR signing key. The handler resolves the admitted ARK and reference
triples through the native CoRIM store. Platform references select the launch
instance and minimum reported TCB. Snapshot reference keys 10 and 11 contain the
enrolled PCR10 and canonical IMA log digest. Measured and strict contexts also
require the exact ordered manifest at key 12.

| Owner | Responsibility |
| --- | --- |
| verifier | Public immutable Go engine, application logger and signer |
| binding | Independent TLS session-binding prepare/complete protocol and signature checks |
| internal/veraison | Listener-free upstream VTS constructor and scoped scheme/store registration |
| internal/profiles/azurehcl and internal/ima | HCL/AK/TPM joins, custom reference material, measurements and replay |
| internal/material and internal/policy | Offline admission, namespace and rendered fixed Rego |
| contracts | Version and capability catalog, JSON schemas and byte identities |
| internal/httpapi, cmd/confido-verifier and cmd/libconfido | mTLS facade, executable and C ABI |
| sdk/rust/core | Portable wire adaptation and original EAR admission |
| sdk/rust/client and cli | Collection, safe HTTPS client and C library invocation |
| sdk/python, sdk/javascript and extension | Python package, compiled WASM/JS and browser callers |

The [catalog](../contracts/capabilities.json) defines the configuration, context, evidence profile and model combinations. VTS uses request-local handlers and borrowed immutable store/policy dependencies. Upstream GetAttestation owns extraction, selector queries, integrity, reference appraisal, OPA and EAR finalization.

## Evidence and result

Snapshot request schema 4 contains the explicit context, independent 32-byte
nonce, original evidence JSON and the approved material and rendered fixed-policy
SHA-256 digests. The JAN wire adapter preserves the signed SNP report and original
TPMS_ATTEST. The chain-verified VCEK authenticates the report. Its report_data
binds the HCL runtime metadata containing the RSA AK. The signed quote binds the
SHA-256 PCR selection and extraData, computed as
`SHA256(nonce || certificate_DER || SHA256(canonical_IMA_JSON))`.
Selection, signature, digest and encoding checks precede authenticated measurement
facts. The original /1 contract uses a 64-hex template hash and SNP v2. The
measured and strict contracts accept SNP v2/v5 and JAN's 40-hex display field.
[Strict replay, certificate checks and assumptions](protocols/strict-snapshot.md)

The separate [platform-policy context `/4`](protocols/platform-policy.md) keeps
strict replay and correspondence with explicit admitted TCB floors, provisional
update policy and required mitigation bits. These authenticated observations
reach fixed OPA rules after cryptographic prerequisites; `/3` retains committed
equality. New parameters are part of the rendered model digest and signed EAR.

Veraison appraises the authenticated claims against the admitted CoMID and the
selected OPA rules, then finalizes and signs the original EAR. The SEVSNP
submodule carries the native status and trustworthiness vector. Its signed
`confido-native-v4` association binds the context, profile and exact
request/evidence/material/model hashes. Authenticated facts appear only after
their prerequisites pass. A relying party independently pins the Ed25519 verifier
key and retains its own nonce and time window. Keep application authorization
and workload session ownership at the caller. [SDK contract and examples](protocols/snapshot-sdk.md)

## Invocation

TLS session binding is a separate [Confido library API](protocols/session-binding.md)
with binding C ABI 1 in the same native artifact. It authenticates signed approval
against caller-held challenge/exporter/certificate context, without requiring an
appraiser, CoRIM or EAR signing private key. Appraisal ABI 3 remains unchanged.
The native Rust client delegates binding to this C ABI. This restores the binding
functionality removed during the 0.3 migration; it does not restore the retired
Rust evidence engine or add TEE/workload TLS provenance to a signed statement.

Go applications call `verifier.InitializeRuntime()` once, construct `New(signer, admissionJSON)`,
then use `Selection`, `Verify` and `Close`. A bounded configuration has the form

```json
{"schema_version":4,"corim":"<base64 approved CoRIM>","model":{"id":"snapshot-baseline/3","minimum_guest_svn":0}}
```

C ABI 3 accepts `{"key": <private JWK>, "admission": <configuration>}`. Initialize the
runtime, create an engine handle, verify original request bytes, free every returned
buffer and close the handle. The Go shared runtime stays loaded for process lifetime.
The service requires TLS, a configured client CA, its signing key and admitted
configuration. Use authenticated `GET /v4/selection` for comparison against approved
digests and `POST /v4/appraise` with `application/json`. A completed appraisal returns
HTTP 200 and `application/ear+jwt`, including authentic negative outcomes. Selection,
input, capacity and deadline errors produce invocation failures. Size limit is 16 MiB.
Historical-time certificate validation and revocation checking are outside the contract.

Rust `NativeEngine::selection()` and `confido-cli selection-native LIB CONFIG`
expose the local engine's already admitted material/model hashes and context.
Use those immutable hashes when preparing a request and its independent
expectation. Selection output contains neither the signing key nor CoRIM bytes;
it does not authorize material obtained from an attester or registry.

[Shared budgets, errors and C lifetime](protocols/invocation.md) · [Standalone request-v3](protocols/standalone-snp.md) · [Capability manifest](../contracts/capabilities.json) · [Build and verification](../BUILDING.md) · [Hardware outcomes and private reproduction](qualification/strict-qualification.md)

## Importing the Go engine from another module

Go applies replace directives from the consumer's main module. Prepare the
verified upstream checkout before resolving this module, then supply both local
replacements in the embedding application's go.mod. For a Confido checkout at
/path/to/confido, run from that application's module directory.

```sh
python3 /path/to/confido/scripts/prepare_veraison.py
go mod edit -replace github.com/jandigitrust/confido=/path/to/confido
go mod edit -replace github.com/veraison/services=/path/to/confido/.deps/embedded-services
go mod tidy
go build ./...
```

The application must call verifier.InitializeRuntime() before creating engines. New
rejects construction until initialization completes. NewWithOptions accepts
an application-owned slog logger and emits fixed invocation categories. The
service configures this logger by default. Signal handling stops admissions
and drains active HTTP requests before releasing their engine.

Measured and strict admission requires one supported TCB floor (key 647) on each platform reference. Snapshot material has one reference per launch subject. Ambiguous alternatives fail configuration admission before appraisal. Legacy expectations without an explicit context and profile must be recreated from the caller's original request, challenge and approved selection.

## Migration decision (accepted)

The final core requirements supersede the original issue #19 compatibility plan.
The merged platform, SDK and measured-snapshot layers (#23, #22 and #24) already
use original signed native EAR and one Go/Veraison appraisal engine. Consolidation
keeps that decision: portable Rust, Python and WASM authenticate results and adapt
wire data; evidence appraisal runs in the native engine or an explicitly selected
HTTPS service. Reintroducing the retired local Rust verifier or legacy result
projection would create a second appraisal authority and lose native result
semantics. The compatibility baseline for this consolidation is the merged #24,
including its explicit contexts, positive/negative results and qualified policy
hashes. Historical acceptance records retain their original source identities.

ABI 3 and the alpha.3 SDK expose bounded invocation. Python network entry points
are asyncio coroutines using a caller-owned AsyncClient so the overall deadline
can cancel pending I/O without closing unrelated requests. Callers migrate both
network operations to await; native appraisal and EAR admission remain synchronous.
Cancellation, attempt identity and drain behavior are specified in the invocation
contract. Regression tests exercise these boundaries and the installed packages.
