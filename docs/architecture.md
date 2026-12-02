# Native appraisal contract

A Go engine instance owns one immutable trust context and model. The trusted
operator supplies an unsigned, admitted SEV-SNP CoRIM, bounded model configuration
and separate EAR signing key. The handler resolves the admitted ARK and reference
triples through the native CoRIM store. Platform references select the launch
instance and minimum reported TCB. Snapshot reference keys 10 and 11 contain the
enrolled PCR10 and canonical IMA log digest. Measured and strict contexts also
require the exact ordered manifest at key 12.

| Context | Configuration | Profile | Model |
| --- | --- | --- | --- |
| `attested-snapshot/1` | 2 | `azure-hcl-rsa-sha256-enrolled-pcr10/1` | `snapshot-baseline/1` |
| `attested-snapshot/2` | 3 | `azure-hcl-rsa-sha256-boot-ima/2` | `snapshot-baseline/2` |
| `attested-snapshot/3` | 4 | `azure-hcl-rsa-sha256-ima-replay-vcek/3` | `snapshot-baseline/3` |

## Evidence and result

Snapshot request schema 4 contains the explicit context, independent 32-byte
nonce, original evidence JSON and the approved material and effective-model
SHA-256 digests. The JAN wire adapter preserves the signed SNP report and original
TPMS_ATTEST. The chain-verified VCEK authenticates the report. Its report_data
binds the HCL runtime metadata containing the RSA AK. The signed quote binds the
SHA-256 PCR selection and extraData, computed as
`SHA256(nonce || certificate_DER || SHA256(canonical_IMA_JSON))`.
Selection, signature, digest and encoding checks precede authenticated measurement
facts. The original /1 contract uses a 64-hex template hash and SNP v2. The
measured and strict contracts accept SNP v2/v5 and JAN's 40-hex display field.
[Strict replay, certificate checks and assumptions](protocols/strict-snapshot.md)

Veraison appraises the authenticated claims against the admitted CoMID and the
selected OPA rules, then finalizes and signs the original EAR. The SEVSNP
submodule carries the native status and trustworthiness vector. Its signed
`confido-native-v4` association binds the context, profile and exact
request/evidence/material/model hashes. Authenticated facts appear only after
their prerequisites pass. A relying party independently pins the Ed25519 verifier
key and retains its own nonce and time window. Keep application authorization
and workload session ownership at the caller. [SDK contract and examples](protocols/snapshot-sdk.md)

## Invocation

Go applications initialize upstream logging once, construct `New(signer, admissionJSON)`,
then use `Selection`, `Verify` and `Close`. A bounded configuration has the form

```json
{"schema_version":4,"corim":"<base64 approved CoRIM>","model":{"id":"snapshot-baseline/3","minimum_guest_svn":0}}
```

C ABI 2 accepts `{"key": <private JWK>, "admission": <configuration>}`. Initialize the
runtime, create an engine handle, verify original request bytes, free every returned
buffer and close the handle. The Go shared runtime stays loaded for process lifetime.
The service requires TLS, a configured client CA, its signing key and admitted
configuration. Use authenticated `GET /v4/selection` for comparison against approved
digests and `POST /v4/appraise` with `application/json`. A completed appraisal returns
HTTP 200 and `application/ear+jwt`, including authentic negative outcomes. Selection,
input, capacity and deadline errors produce invocation failures. Size limit is 16 MiB.
Historical-time certificate validation and revocation checking are outside the contract.

[Standalone request-v3](protocols/standalone-snp.md) · [Capability manifest](../contracts/capabilities.json) · [Build and verification](../BUILDING.md) · [Hardware outcomes and private reproduction](qualification/strict-qualification.md)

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

Measured and strict admission requires one supported TCB floor (key 647) on each platform reference. Snapshot material has one reference per launch subject. Ambiguous alternatives fail configuration admission before appraisal. Legacy expectations without an explicit context and profile must be recreated from the caller's original request, challenge and approved selection.
