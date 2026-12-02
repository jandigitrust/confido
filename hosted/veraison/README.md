# Native attested snapshot appraisal

Confido 0.3 assigns evidence appraisal to the Go/Veraison engine and signed EAR
admission to Rust. Native Rust/CLI and Python can call the C library or an
explicit HTTPS service. Browser/WASM uses the service; its local component only
authenticates the returned EAR and checks caller expectations. No error selects
the retired Rust evidence appraiser.

The measured context `attested-snapshot/2` uses configuration schema 3,
model `snapshot-baseline/2` and profile `azure-hcl-rsa-sha256-boot-ima/2`.
It shares request-v4, the C ABI and the native engine lifecycle. Its measured
Genoa producer contract, reference fields and caller commands are in the
[qualification record](genoa-qualification.md).

The original composite context is `attested-snapshot/1`, producer profile
`azure-hcl-rsa-sha256-enrolled-pcr10/1`. It implements one bounded Azure HCL SNP-v2,
RSA quote, SHA-256 PCR profile. Synthetic acceptance uses an explicitly enrolled
test ARK, authentic signed SNP/HCL/AK/quote relationships and real CoRIM/OPA/EAR
operations. It does not establish current collector/hardware interoperability.
The [replacement and surviving-module map](snapshot-replacement-map.md) records
remaining custom code and role ownership.
The existing [standalone SNP request-v3 engine](standalone-snp.md) remains available
with configuration schema 1. New relying-party SDKs explicitly select snapshot v4.

## Relationships and ownership

```text
approved unsigned CoRIM + bounded model + separate EAR signing key -> Engine.New
caller nonce + snapshot request v4 -> VTS (linear in-process lifecycle)
  stock SNP anchor/claim/reference selectors -> native CoRIM-store queries
  go-sev-guest SnpAttestation + original-byte SnpReportSignature
  SHA256(HCL runtime data) + zero reserved report_data tail -> authenticated AK
  go-tpm-tools quote.Verify(original TPMS_ATTEST, AK, independent transcript)
  real CoMID snapshot reference query -> authenticated bounded facts
  PolicyManager -> Agent -> OPA -> native trust vector -> VTS finalize/sign
original EAR -> Rust Ed25519 JWS verification -> native context/expectation admission
caller -> local connection/attempt ownership and application authorization
```

`scheme/sevsnp` still performs extraction, native SNP reference appraisal and
selector work. The standalone integrity hook cannot express HCL report_data,
so this composite uses its maintained `go-sev-guest` verification dependency,
without feeding report_data back as a caller challenge. A separate raw signature
check with the chain-validated VCEK authenticates the original report region;
protobuf normalization never replaces original signed-byte verification.

The selected ARK comes from an independently approved native CoMID key triple.
The evidence ASK must verify through it, including current certificate validity;
`go-sev-guest` checks VCEK/product and SNP signature with explicitly admitted roots.
There is no test-only bypass or globally trusted evidence-supplied AK. Each engine
owns its immutable CoRIM database and policy selection. Stores and scheme wrappers
use fresh constructors rather than the shared built-in singleton registry.

`go-tpm-tools/quote` is pinned to `a70a43c8f2ac7149a6fba93d59071ee9f88fc857`.
The adapter wraps the original RSA signature in TPMT_SIGNATURE, without editing
TPMS_ATTEST. The maintained helper checks signature, magic/type, extraData, PCR
selection and PCR digest. A decode/encode equality guard rejects trailing or
noncanonical TPM containers. The quote bank must be exactly SHA-256, with
contiguous PCR indices 0..N-1, N=11..24; RSA is 2048..4096 bits, exponent 65537,
RSASSA PKCS#1/SHA-256. No RSA verification implementation is copied into Confido.

## Original attested-snapshot/1 producer and measurement contract

`SnapshotEvidence` in [snapshot.go](snapshot.go) defines the new container:
`profile`, base64 `hcl`, AMD `certificates` table, `certificate_der`, original
`quote_message`, raw `quote_signature`, base64-array `sha256_pcrs`, and `ima`.
The HCL envelope is 1236..65536 bytes with exactly one declared runtime-data span;
report/hash discriminants are 2/1. Its SNP region is the original bytes 32..1216,
report version 2, signer_info=0 (VCEK). Only admitted Milan/Genoa ARKs are supported.
The unsigned prefix is not an independent identity assertion.

SNP report_data is `SHA256(exact runtime JSON) || zero[32]`. Runtime data has
exactly one RSA JWK with kid `HCLAkPub`. Its key becomes trusted for this invocation
only after platform authentication and the HCL commitment succeed. The independent
caller nonce is 32 bytes; it is **not** report_data. Expected quote extraData is:

```text
SHA256(caller_nonce || certificate_DER || SHA256(canonical_IMA_JSON))
```

The IMA array uses Evidence wire-v1 field order:
`name`, `PCR`, `template_hash`, `ima_template`, `filedata_alg`, `filedata_hash`,
`filename_hint`. Canonical JSON is compact, with normal JSON escaping but no HTML
escaping. The selected subset has 1..4096 entries, printable ASCII strings of at
most 4096 bytes, PCR 10, `ima-ng`, SHA-256 template/file hashes (64 hex digits).
Unicode and other templates/banks are unsupported, rather than normalized into
another signed transcript. The shared Rust data adapter converts the existing
wire-v1 unsigned container without performing evidence authentication. It rejects
multi-bank/SHA-1 variants. Current live producer variants require qualification.

Measurement appraisal is **enrolled PCR10 plus exact canonical snapshot hash**.
It authenticates the quoted PCR values and the exact quoted log snapshot, then
compares both against approved CoMID references. It does not replay IMA, derive
PCR10 from template payloads, validate boot_aggregate against PCR0..7, or assert
log completeness. Other quoted PCRs are digest-checked but not reference-appraised.
Certificate inclusion proves snapshot inclusion, not certificate private-key or
TLS-session ownership. A fresh TPM quote does not imply a newly generated SNP
report. These are explicit coverage limits, not hidden successful checks.

## Admission, policy and signed result

Configuration schema 2 has the same top-level shape as schema 1, with
`model.id="snapshot-baseline/1"` and required `minimum_guest_svn`. `corim` is
base64 of exact operator-approved unsigned CoRIM bytes. Publisher approval is
external; insecure insertion never authenticates a signed publisher envelope.

The bundle contains genuine SNP key/reference triples and a snapshot reference
triple. SNP reference selection is unchanged. The snapshot reference environment
has class OID `1.3.6.1.4.1.57264.1.19.1` and the SNP launch measurement as its byte
instance. Its measurements include launch digest key 641, SHA-256 PCR10 digest
key 10 and SHA-256 canonical-log digest key 11 (IANA digest algorithm 1). Both
snapshot digests must match the same reference triple. This is actual native
value lookup, not a sidecar identifier. Preparing candidate references does not
authorize them; approve their source and exact bundle digest independently.

OPA requires established SNP/HCL/quote state, matching snapshot references,
minimum Guest SVN, VMPL 0, debug disabled and migration disabled. Mandatory
active-policy digest selection remains immutable and is checked before VTS.
No caller Rego, per-request trust switching or secondary Rust policy is executed.
Missing policy/store/signing services fail invocation; completed evidence or
policy negatives remain native EAR, including None/Warning/Contraindicated.

Request-v4 retains the request-v3 shape but selects schema_version 4,
`context="attested-snapshot/1"`, 32-byte nonce and SnapshotEvidence. Use
`GET /v4/selection` and `POST /v4/appraise` on a schema-2 configured engine.
Independently approve the material/model digests rather than trusting selections
fetched from a peer. Old result-v2/configuration validation endpoints remain 410.
Snapshot v4 is never silently served through the standalone v3 route.

The original signed EAR is authoritative. Its `confido-native-v4` annotation
binds selected context/profile and exact request/evidence/material/model hashes.
After integrity, `confido_authenticated_v1` adds AK SPKI hash (subject), snapshot
hash, certificate hash, expectation hash, coverage and policy inputs. Early
negative EARs can omit authenticated facts; selected profile metadata is not a
claim that a failed verification succeeded. No legacy verdict carrier exists.

## Relying party and consumer migration

All packages are `0.3.0-alpha.1` (Python `0.3.0a1`). `verifier/` now owns only
original JWS/result admission and a shared data-only wire/request adapter. Its
previous crypto, reference, PCR, staged pipeline and result-v2 assembly are gone.
The former signed session-binding fixture API and peer-checked client/session API
are retired in this version; no current production TLS-bound profile is claimed.
The old implementation remains in Git history at `4d04536d4e9961f18c6f3e140c70eef4b9649e3f`.
No legacy folder or fallback engine is linked into active consumers.

`Expectation::for_request` takes the immutable request bytes, an independently
retained nonce and approved material/model hashes, plus caller-owned time bounds.
It preserves the exact inner evidence JSON bytes. `admit_result` verifies the
original Ed25519 JWS before parsing claims, pins the Go EAR URI and native-v4
profile, checks one designated child, nonce, exact associations, issued-at and
local observation time. It preserves all native claims and token bytes, including
valid negative/no-conclusion outcomes. Invalid signatures, unrelated tokens and
expired local expectations are errors, not negative evidence results.

This uses `ring` and a bounded native-contract JSON projection, rather than
assuming an unqualified Rust EAR generation accepts Go custom annotations.
Actual Go-produced tokens are checked through Rust, Python and compiled WASM.
An admitted EAR grants no traffic authorization or actual connection ownership;
applications still own attempt cancellation, connection identity and use policy.

Rust `confido-client` exposes `collect_snapshot` with caller-owned reqwest TLS and
deadline settings, `NativeEngine` (C ABI 2), and `appraise_remote`. Python exposes
`NativeEngine`, `appraise_remote` (caller-owned httpx client), `admit_result`,
`snapshot_request_from_wire`, and `prepare_expectation`. Browser SDK exposes the
same data/result helpers and explicit `appraise_remote`, with an injected or
browser fetch and caller signal. It has no offline evidence appraiser. The
extension displays authenticated EAR and requires a locally configured service
origin. Same-origin delivery or a qualified CORS/mTLS proxy configuration is an
operator concern; live browser deployment is not accepted here.

CLI commands (files contain raw bytes; CA/identity are PEM, verifier key is raw
32-byte Ed25519; private signing JWK belongs only in native engine configuration):

```text
confido-cli collect ENDPOINT NONCE TABLE MATERIAL MODEL CA IDENTITY
confido-cli prepare REQUEST NONCE MATERIAL MODEL FROM TO
confido-cli admit TOKEN KEY EXPECTATION
confido-cli appraise-native LIB CONFIG REQUEST KEY EXPECTATION
confido-cli appraise-remote ENDPOINT REQUEST KEY EXPECTATION CA IDENTITY
```

`CONFIG` is C ABI 2 JSON `{ "key": <private JWK>, "admission": <schema-2 object> }`.
It is not part of an evidence archive. Native file appraisal uses the current
verifier clock; it does not offer historical-time replay or prove live collection.
Legacy archive-v2/verify commands are explicitly retired. Keep saved evidence
private. The C library's Go runtime remains loaded for process lifetime; clients
own engine lifetime/concurrency budgets. No worker or external VTS daemon is needed.

Go embedders must explicitly initialize safe upstream logging (for example
`QuietUpstreamLogging()`) before concurrent engines. The CLI and C ABI initializer
do this; upstream fallback debug logging can otherwise include appraisal data.

## Verification and remaining limits

Use Linux amd64/glibc, Go 1.26.11, Rust 1.98.0, C compiler, CPython 3.15.2 with
httpx 0.28.1, Node >=18, wasm32-unknown-unknown and wasm-bindgen CLI 0.2.100:

```sh
python3 hosted/veraison/build.py
python3.15 scripts/check_snapshot.py --python python3.15 --report .artifacts/snapshot.json
python3.15 -m unittest discover -s tests -v
python3.15 extension/build.py
```

The cross-runtime runner builds outside-checkout consumers, runs native tests
with `-race`, exercises direct C and real mTLS service calls from Rust/Python and
Node with the actual compiled WASM result verifier, and retains metadata only.
The Node transport does not qualify live browser client-certificate/CORS behavior.
`check.py` alone remains the Go suite; cross-runtime tests explicitly skip unless
the runner supplies all required consumer artifacts. No cryptographic proof is
inferred from imports, registration or parity with the old 35-case oracle.

See [capabilities](capabilities.json) and the
[snapshot acceptance record](acceptance-snapshot-2026-12-02.md). Remaining
upstream gaps include HWID/TCB-to-VCEK correspondence, disabled revocation and
fetching, no EK/AK creation/residency proof and no historical clock. Operator
baseline admission must authorize the platform/HCL metadata creator; a signed
metadata commitment alone does not prove AK hardware residence. Hardware qualification for the measured context covers the identified Genoa stage only. Other production collectors, browser deployment, full trust-model inheritance,
TLS exporter/session ownership, workload routing, application/model/GPU coverage
and application authorization remain separately scoped.

## Importing the Go engine from another module

Go applies replace directives from the consumer's main module. Prepare the
verified upstream checkout before resolving this module, then supply both local
replacements in the embedding application's go.mod. For a Confido checkout at
/path/to/confido, run from that application's module directory.

```sh
python3 /path/to/confido/hosted/veraison/prepare.py
go mod edit -replace github.com/jandigitrust/confido/hosted/veraison=/path/to/confido/hosted/veraison
go mod edit -replace github.com/veraison/services=/path/to/confido/hosted/veraison/.deps/services
go mod tidy
go build ./...
```

The application must call QuietUpstreamLogging before creating engines. New
rejects construction until that initialization succeeds. NewWithLogger accepts
an application-owned slog logger and emits fixed invocation categories. The
service configures this logger by default. Signal handling stops admissions
and drains active HTTP requests before releasing their engine.
