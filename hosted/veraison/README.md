# Confido hosted on Veraison

This experimental native backend executes the existing Confido invocation in
the **real Veraison VTS appraisal pipeline**, using a statically linked custom
scheme and an isolated Rust process bridge. It is opt-in alpha software for
development and staging. Existing Rust, Python and WASM calls remain local.

The compatibility baseline is Confido
[`8132d90b5720a5bee140552d835586aa923a40c6`](https://github.com/jandigitrust/confido/tree/8132d90b5720a5bee140552d835586aa923a40c6).
The supported Veraison Services revision is
[`9648cd9649df6283ad7eba3fbde11960620d2aac`](https://github.com/veraison/services/tree/9648cd9649df6283ad7eba3fbde11960620d2aac)
(`v0.0.261200`), with the Go dependency graph in `go.mod`/`go.sum`.
The baseline's [invocation contract](../../docs/verifier-invocation.md),
[schemas](../../schemas/README.md) and [coverage](../../docs/revision/coverage.md)
remain authoritative. No new appraisal rules or supported Evidence profiles
are introduced. The session-binding fixture remains a separate local API.

## Execution and ownership

```text
caller-approved invocation-v2
  -> Rust decode and early policy/context validation (no appraisal)
  -> request admission: immutable bytes, random association, request store
  -> VTS.GetAttestation
       -> Confido scheme: GetTrustAnchorIDs / ExtractClaims
       -> VTS anchor and reference store lookups
       -> ValidateEvidenceIntegrity -> Rust verify_request_json
       -> AppraiseClaims -> EAR carrying original Confido payload
       -> VTS PolicyManager.Evaluate -> finalization -> EAR signing
  -> signature and request-association verification
  -> unchanged serialized Confido verification-result-v2
```

The adapter embeds upstream `trustedservices.GRPC` and invokes its public
`GetAttestation` implementation in-process. Scheme and store implement upstream
`ISchemeHandler` and `IEndorsementStorePlugin`; static registries supply them to
VTS. This does not reimplement VTS or call Rust appraisal from an HTTP proxy.
Upstream `Init` opens a loopback gRPC listener as an initialization side effect;
the embedding immediately closes that unused listener. Only the authenticated
compatibility HTTP API is served. Upstream source is unmodified.
This revision rejects port 0 in configuration, so startup probes a free loopback
port before VTS binds it. A competing bind fails startup without a fallback.

Admission occurs only after Rust validates the envelope, explicit nonce/time,
and caller-selected policy. Each invocation receives an unpredictable 256-bit
association. VTS's tenant and internal EAR nonce are this association; neither
replaces the independent expected Evidence nonce inside the original envelope.
Every scheme stage and store lookup checks the association and snapshot. The
store is read-only outside admission/removal, supports no provisioning or
CoSERV operations, and discards the request on every exit path.

The store's key/value triples are **private opaque lookup receipts**, not
provisioned CoRIM endorsements or cryptographic assertions. They identify the
exact admitted snapshot, which owns all policy, chain, VCEK and reference bytes.
The integrity stage accepts only receipts from that same admission and passes
the original snapshot to Rust. Even an empty or invalid chain/reference gets
a receipt: Rust must produce its existing `incomplete_input`/negative appraisal,
rather than VTS short-circuiting it as a missing global trust anchor. A missing,
retired or substituted receipt is instead an infrastructure failure.

Rust remains authoritative for ARK pinning, chain/VCEK checks, SNP and quote
signatures, certificate/nonce binding, platform constraints, reference digest,
original repository/commit/path metadata and measurement comparisons, in their
original order. There is no server-side registry fetch or material substitution.
For Teraveri-backed enrollments, callers retrieve the exact selected bytes just
as for local verification and retain their repository/commit/path/digest pin in
policy. Request material never becomes trusted provisioning for another request.

## Results and failures

The integrity stage stores the serialized Rust result once, including completed
negative appraisals. `AppraiseClaims` places its base64 bytes, request SHA-256 and
association in the submodule's `ear.veraison.annotated-evidence` extension. The
native EAR vector remains unasserted: this private carrier defines no new AR4SI
decision mapping and is not a public EAR API.

The VTS policy manager executes against a private, initially empty in-memory
policy store with no configuration, API or shared-store ingress. Consequently
there is no additional OPA policy to override caller authority. Operator OPA
settings and Rego packages are not accepted by this service.

VTS still finalizes status and signs the EAR. The adapter verifies that signature,
nonce, request digest, association and exact payload against the current
invocation. It extracts the payload only from the signed result, never from the
unsigned protobuf evidence claims. VTS's handled `BadEvidenceError` can produce
a signed EAR without returning an error; absence of the expected payload still
fails the invocation. Completed Confido negatives travel through normal VTS
completion and never use `BadEvidenceError`. Signing failures, dropped/modified
extensions and result substitution cannot become completed appraisals.

`POST /v2/verify` takes the exact existing invocation-v2 JSON as its body. HTTP
200 returns the original result JSON bytes, for positive **and negative** results.
No EAR or additional wrapper appears in that response.
`POST /v1/configuration/validate` takes prepared-configuration-v1 and returns 204
after the same early bounds/policy validation as `PreparedVerifier::from_json`.
It retains no material and performs no appraisal. Callers expand their validated
configuration into invocation-v2 for each report and explicit context.

Invocation failures have a safe JSON body `{"kind":"invalid_policy"}`:

| HTTP | Category / meaning |
| --- | --- |
| 400 | `invalid_input`, `invalid_policy`, `invalid_context` |
| 413 | `resource_limit` |
| 422 | `unsupported_profile`, `unsupported_version` from invocation validation |
| 500 | `internal`: Rust/provider, process, VTS, association or signing failure |
| 503 | `internal`: service concurrency budget exhausted |
| 504 | `internal`: operation deadline exceeded |

TLS rejects unauthorized clients before HTTP. The handler also rejects an
unverified TLS connection with 401; unsupported routes/methods/media types use
404/405/415 with `invalid_input`. Transport statuses do not change appraisal
statuses. A service outage is an invocation failure; no local/weaker fallback or
automatic retry is selected. Callers own any explicit retry and overall deadline.

The private process protocol is version 1: argv selects `validate-request`,
`validate-configuration` or `verify`; stdin contains one bounded original input.
Stdout is one JSON object with `bridge_version: 1` and either `payload_base64`
(empty for validation) or `kind`. A result is serialized exactly once in Rust.
Private parser/provider details, panic diagnostics and child stderr are never
returned or logged. Nonzero exit, timeout, invalid/oversized reply or unknown
category maps to `internal`. Process creation is not a sandbox; deploy the
service and bridge with an unprivileged OS account and OS resource isolation.

## Build, test and deploy

The exercised platform is Linux x86_64. Install the repository's Rust 1.98.0,
Go 1.26.11, Python 3 for build helpers, Git and a C compiler. Run from the
repository root:

```sh
python3 hosted/veraison/prepare.py
cargo build --locked --release --manifest-path hosted/bridge/Cargo.toml
cd hosted/veraison
go build -mod=readonly -o confido-hosted ./cmd/confido-hosted
python3 check.py --report ../../.artifacts/veraison-compatibility.json
```

`prepare.py` checks out and verifies the exact clean Veraison revision under
`.deps/services`. Upstream includes performance filenames containing `?`, which
Go cannot package into a module ZIP. The checked-in local `replace` uses this
verified Git source instead. The split `genproto` API/RPC modules are pinned to
the same revision to avoid ambiguous import resolution; no upstream
VTS source patch is needed. Always run preparation before Go build/checks.
The hosted toolchain includes the `net/http` fix for
[GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859); upstream's older minimum Go
version is not the hosted build requirement.

`check.py` builds an independent baseline core using the same bridge harness,
then runs the real VTS tests with Go's race detector. It compares complete result
bytes or invocation categories for signed positive, corrupt signature, reference
and context mismatches, incomplete/malformed material, unsupported inputs,
resource budgets and whitespace-sensitive hashes. Tests also exercise scoped
store lookups, simultaneous policies/material, EAR finalization/signing, handled
bad evidence, bridge faults, cancellation, real mutual TLS and HTTP mappings.
The optional report contains source/fixture digests, revisions and test names;
it contains no evidence, keys or appraisal payloads. Fixtures are synthetic and
establish no hardware, production deployment or TLS-session guarantees. Existing
portable/binding checks remain in the [build guide](../../BUILDING.md).
The [2026-12-01 local acceptance](acceptance-2026-12-01.md) records the exercised
versions, source digest, installed-service check and fixture limits.

For a staging deployment, provision a server certificate/key, a client CA and
authorized client certificates, and an Ed25519 private JWK for **internal EAR
signing**. The EAR key is separate from both service TLS keys and caller Evidence
trust anchors. Install the two built executables at explicit absolute paths and
run, substituting operator-owned paths:

```sh
./confido-hosted \
  -bridge /opt/confido/confido-veraison-bridge \
  -tls-cert /run/confido/server.crt -tls-key /run/confido/server.key \
  -client-ca /run/confido/client-ca.crt -ear-key /run/confido/ear.jwk \
  -listen 127.0.0.1:8443 -max-concurrent 4 -timeout 30s
```

The server requires TLS 1.3 and verified client certificates. Its client CA grants
permission to submit caller-selected policies; it is not evidence publisher
approval. There is no bearer-header or unauthenticated reverse-proxy mode.
Do not expose the unused upstream provisioning or policy APIs. Responses use
`Cache-Control: no-store`. Upstream logging is suppressed because its normal
Info/Debug paths include whole appraisals; the host may record safe categories.

The invocation limit remains 16 MiB; decoded field limits remain 4 MiB for report
and reference and 64 KiB for chain, VCEK and policy, enforced in Rust. Bridge
stdout is capped at 24 MiB and its decoded result at 16 MiB; signed EAR input is
capped at 48 MiB. The service admits at most four operations by default and
rejects excess requests without queueing. Its 30-second deadline covers body
reads, validation and appraisal processes; disconnect/cancellation kills an
active bridge process. Header reads have a five-second cap and an 8 KiB budget.
There is no background material cache or successful-verdict cache.

## Existing SDK-shaped invocations

A consumer that already constructs invocation-v2 can explicitly select this
hosted endpoint and send those same JSON bytes:

```sh
curl --fail-with-body --max-time 30 \
  --cacert /run/client/service-ca.crt \
  --cert /run/client/client.crt --key /run/client/client.key \
  -H 'Content-Type: application/json' \
  --data-binary @caller-approved-request.json \
  https://verifier.example:8443/v2/verify
```

The caller must independently approve policy and select expected nonce/time;
an envelope supplied by an attester cannot grant itself that authority. Keep
original Evidence, chain, VCEK, reference and policy bytes in their existing
base64 fields. For prepared-configuration-v1, retain its exact encoded material
and policy fields and add the report and per-call context to invocation-v2.
Configuration validation and verification have separate lifecycles; no server
handle changes another call's active configuration.

For ga4gh-sdk adapters, HTTP 200 is the existing Confido payload, not an SDK
admission decision. Non-200 category bodies and connection/TLS failures map to
the adapter's invocation/infrastructure failure path. The SDK continues to own
transport, ABI/buffer handling, cancellation and connection gating. This backend
does not extend `evidence_only`, authenticate the workload's observed TLS peer,
or add production TEE-report/TLS-session composition.

## Decision record

Status: accepted for this experimental hosted backend. A dedicated process
bridge keeps Rust's ordered checks, validation and original bytes authoritative
without a new unsafe C ABI. The cost is one validation process and one appraisal
process per invocation. A caller-owned immutable snapshot plus scoped lookup
receipts preserves negative-result behavior without globally provisioning caller
trust. A private signed EAR carrier preserves fields that a native tier cannot
reconstruct. An empty private VTS policy store prevents a second policy language
from changing decisions. The measurable checks are baseline byte equality,
classified failures with no result on infrastructure errors, and concurrent
isolation under the race detector. An HTTP-only wrapper outside VTS, shared
policy switching, a new C ABI and a public EAR decision contract were rejected
for this increment. Native EAR semantics, layered trust and production deployment
hardening remain separate work.
