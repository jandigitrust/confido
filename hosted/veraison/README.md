# Native Confido on Veraison

Experimental Linux amd64 native appraisal now uses the upstream SNP scheme,
CoRIM-store, OPA and original signed EAR. The executable and Go C library share
one engine; neither links Rust or requires a worker or external VTS service.
Portable Rust/Python/WASM retain their legacy offline contracts without fallback
from the native path. Veraison Services is pinned, unmodified, to
`9648cd9649df6283ad7eba3fbde11960620d2aac` (`v0.0.261200`).

The only supported context is `snp-platform-challenge/1`: TSM JSON containing an
original standalone SNP report and certificate table. **All 64 report_data bytes
must equal an independently selected caller challenge.** Azure HCL uses those
bytes for another commitment and is unsupported here. No AK, TPM quote, IMA,
workload identity or workload TLS binding is established. These requested contexts
are rejected before appraisal, rather than inheriting an affirming SNP result.

The [replacement map](replacement-map.md) identifies exact ownership and removals.
The [capability manifest](capabilities.json) separates implemented links, gaps,
operator assumptions and unperformed validation. The [acceptance record](acceptance-reuse.md)
records executed checks; older acceptance records describe superseded code.

## Call graph and storage

```text
operator-approved unsigned SNP CoRIM + bounded model parameters + EAR signer
  -> Engine.New: profile/shape validation -> fresh corim-store SQLite database
     -> actual CoRIM insertion under native/SEVSNP
     -> fixed Rego compile/store/activate in independently owned policy store
request v3 + exact material/model digests + independent nonce
  -> mandatory policy-selection gate -> in-process VTS.GetAttestation
     -> scoped fresh SNP handler -> stock anchor selector -> real key query
     -> stock extraction -> stock reference selector -> real value query
     -> stock SNP integrity (ARK equality, nonce, go-sev-guest)
     -> stock SNP reference appraisal -> authenticated fact projection
     -> PolicyManager -> Agent -> OPA -> native trust-vector updates
     -> VTS.finalize (status from vector) -> signer with provenance annotations
  -> verify returned signature/nonce/child/associations -> original signed EAR
```

Each Engine owns immutable admitted material and policy, with fresh store and
scheme constructors. The upstream built-in registry has shared plugin objects
and is deliberately not instantiated per request. `registry.go` only adapts the
private instances to the public manager interface. Calls share read-only engine
material; they never switch shared active trust or policy. `Close` waits for
ongoing calls and closes its database. Each invocation creates its own handler
and VTS context. Pinned VTS Init briefly binds and closes a loopback listener;
there is no Serve call. A competing bind is an invocation failure.

The store holds actual CoMID attestation verification keys and reference value
triples. ARK vendor/model identifies keys; SNP class OID and launch measurement
instance identify reference values. The stock matcher compares the admitted
measurements with its documented exceptions; it does not enforce every report
field. Admission requires at least one anchor and reference, and each reference
must include launch measurement digests (key 641), avoiding empty reference
appraisals. Query validity is the current store clock; no historical clock API.
Missing matching material gives a native negative; a failed database service is
an invocation failure. No byte sidecars or random invocation triples remain.

Operator configuration is the admission boundary: this implementation accepts
only independently approved **unsigned** SNP-profile CoRIM, never an untrusted
signed publisher envelope. Scheme/profile validation and insertion do not
establish publisher authority. No registry retrieval is performed. Caller bytes
cannot create another engine's trust or supply Rego. Signer authority and the API
client CA are separate from attester material authority.

## Native API and migration

This replaces native invocation-v2/result-v2 and C ABI 1. `/v2/verify` and
`/v1/configuration/validate` return HTTP 410 `unsupported_version`; old C symbols
are absent. Existing portable APIs and schemas retain their meaning. A consumer
requiring their old contract must explicitly select that separate artifact.
There is no automatic legacy fallback or embedded legacy verdict.

Go applications configure upstream logging explicitly before creating engines,
then call `New(initializedSigner, admissionJSON)`, `Selection()`,
`Verify(ctx, requestJSON)` and `Close()`. The supplied signer must remain unchanged
and support concurrent calls; its lifecycle belongs to the embedding application.
`QuietUpstreamLogging()` is the supplied
process initialization option; the pinned fallback logger otherwise emits debug
appraisal/OPA data. Applications can instead initialize the upstream logger with
their own safe configuration. Never reconfigure it during concurrent appraisal.

Operator admission JSON (schema 1):

```json
{"schema_version":1,"corim":"<base64 approved unsigned CoRIM bytes>","model":{"id":"snp-baseline/1","minimum_guest_svn":0}}
```

The minimum is a required unsigned 32-bit integer. Model `snp-baseline/1` also
requires VMPL 0, debug disabled, migration disabled, and authenticated integrity
state. Its generated, bounded Rego runs through the actual native OPA result
updater. The effective model digest hashes the exact generated rules, including
parameters; it is not a digest of arbitrary caller Rego. Unknown request/admission
fields, trailing JSON and requests over 16 MiB are rejected. There is no early validation endpoint;
engine creation validates configuration and signing capability.

An authorized caller obtains `GET /v3/selection` (or C selection/Go Selection),
checks the returned context, `material_sha256`, `model_id`, and `model_sha256`
against its independently approved expectations, then submits:

```json
{"schema_version":3,"context":"snp-platform-challenge/1","nonce":"<base64 independent 64-byte challenge>","evidence":{"outblob":"<TSM fields as produced>"},"material_sha256":"<approved exact CoRIM SHA-256>","model_sha256":"<approved effective rules SHA-256>"}
```

`evidence` above is illustrative: supply the original complete upstream TSM JSON
object (exactly one 1184-byte SNP report), not the placeholder or a legacy Confido
snapshot. The engine preserves
its original JSON bytes and report bytes when delegating. Hash selection is an
expectation check; fetching a digest from the service does not authorize it.

`POST /v3/appraise` with `application/json` returns `application/ear+jwt` and
HTTP 200 for completed appraisals, including negatives. The EAR is authoritative:
verify it with an independently pinned signer key, check nonce, requested context
and signed `confido-native-v3` provenance in the SEVSNP child's annotated evidence,
and interpret native status/vector. The annotation contains only context and
SHA-256 of exact request, evidence JSON, admitted CoRIM and effective Rego. It
contains no second verdict. Its model digest identifies the mandatory selection;
handled early evidence failures can finish before OPA executes. EAR None,
Warning and Contraindicated retain native meanings; absence of a completed EAR
is a caller-local undefined appraisal, never an EAR tier. API mTLS does not bind
the TEE to a workload TLS session.

Failures return JSON `{"kind":"..."}`: 400 invalid input/policy/context, 413 size,
422 unsupported version/profile, 500 internal service/policy/signing failure,
503 capacity, 504 deadline. Unauthorized TLS clients are rejected. The executable
requires TLS 1.3 client certificates. Responses use `Cache-Control: no-store`.
Cancellation/deadlines reject late results but cannot preempt an executing
cryptographic primitive or SQL call. Embedders own concurrency/CPU budgets.

The generated `libconfido.h` defines C ABI 2:

- `confido_abi_version()` returns 2; call `confido_v2_runtime_init()` once before
  engines to configure safe upstream logging (zero success).
- `confido_v2_engine_new(input, length)` takes JSON containing `key` (Ed25519 private
  JWK object) and `admission` (schema-1 object). It returns a nonzero handle or zero.
- `confido_v2_engine_selection(handle, &out, &length)` returns JSON metadata.
- `confido_v2_engine_verify(handle, input, length, &out, &length)` takes request-v3.
  Return 0 means original signed EAR; 1 means JSON failure; 6 means outer input
  size limit; 7 means invalid argument/handle or unrecoverable invocation setup.
- `confido_v2_buffer_free(out)` frees each output once, including failure JSON;
  null is accepted. Inputs remain caller-owned until return; output slots must
  be writable. Calls initialize outputs to null/zero before validation.
- `confido_v2_engine_close(handle)` removes the handle and drains active calls;
  repeated close is harmless. A call racing close either completes or gets 7.

The C API is synchronous, allows concurrent calls, and has no cancellation.
Valid foreign memory spans are the host's responsibility. Its Go runtime remains
loaded for process lifetime; unloading a Go shared library is unsupported.

## Guarantees and gaps

The stock scheme performs SNP signature, AMD-root chain/product and admitted
ARK equality checks, using the current verifier clock. It disables certificate
fetching and revocation. Source inspection finds **no independent ChipID/HWID or
ReportedTCB/VCEK-extension correspondence check** in this path. Report policy,
current TCB, platform information, report IDs, ChipID and committed versions are
not all covered by the native reference matcher. The small authenticated-facts
adapter adds only Guest SVN, VMPL, debug and migration restrictions, after stock
integrity succeeds. No claim of full device identity, non-revocation or complete
platform policy is made. Caller challenge tracking and replay rejection remain
caller responsibilities. A positive result is scoped to these limited SNP
checks; it is not full HCL/vTPM/IMA or confidential TLS assurance.

`tpm-enacttrust` at this pin verifies its ECDSA/SHA-256 token profile. The actual
HCL producer uses an RSA quote, different envelope and PCR representation; merely
registering that scheme would not authenticate the producer or compose SNP/AK
trust. No such relabelling or synthetic compatibility claim is implemented.
No generic HCL composition or IMA implementation was found in the chosen stock
path; both remain explicit unsupported links.

## Build and verification

Requirements: Linux amd64/glibc, Go 1.26.11, Python 3 and a C compiler for the
shared library/race detector. Rust is unnecessary for this native composition.
From the repository root with Go on PATH:

```sh
python3 hosted/veraison/build.py
python3 hosted/veraison/check.py --report .artifacts/veraison-native.json
```

Artifacts are `hosted/veraison/.artifacts/native/confido-hosted`, `libconfido.so`
and `libconfido.h`. `prepare.py` verifies a clean exact upstream checkout. The
local Go replacement is necessary because upstream performance filenames contain
`?` and cannot be packed in Go module ZIPs. No dependency patches are applied.

`check.py` runs the race detector, genuine recorded upstream SNP/CoRIM fixtures,
negative integrity/material cases, actual Rego evaluation and signer/association
failure cases. Policy restriction unit inputs are synthetic established-fact
projections, not new signed platform reports. Installed executable and ctypes
library tests run outside the checkout with no executables on PATH, concurrently
where relevant, and verify resulting signatures. Reports contain test names and
hashes, not raw evidence or keys. The old oracle harness is retained under
`testdata/oracle` only as historical diagnostic source; it is not built, linked
or required for acceptance. No 35-case equality claim is made.

Example service invocation with operator-owned files:

```sh
./confido-hosted -listen 127.0.0.1:8443 \
  -tls-cert /run/confido/server.crt -tls-key /run/confido/server.key \
  -client-ca /run/confido/client-ca.crt -ear-key /run/confido/ear.jwk \
  -config /run/confido/admission.json -max-concurrent 4 -timeout 30s
```

## Decision record

Accepted for the experimental scoped native path, superseding the Rust stages
and legacy signed-carrier architecture at `e09e4947c931ee77d626de3a897bf0df097e7670`.
Complete upstream scheme reuse takes priority over reproducing legacy algorithms
or skipped-check ordering. A standalone SNP challenge profile fits the full
stock contract; HCL adaptation would require additional authenticated transcript
composition, so it is deferred explicitly. CoRIM triples, per-engine store
ownership, fixed native OPA policy and native EAR replace opaque sidecars,
request-time global switching and legacy reconstruction. The remaining custom
code is admission/selection, authenticated fact projection, scoped routing,
provenance verification, safe process logging and API/lifecycle adapters.

Acceptance scenarios require bad signature/nonce/anchor/reference inputs never
to affirm, missing material/policy services or signing failures never to return
completed appraisals, concurrent differing models/material to remain isolated,
and both installed artifacts to execute without Rust or a VTS daemon. The
tradeoffs are narrower producer compatibility, current-clock-only verification,
upstream correspondence/revocation gaps, transient loopback allocation and no
hard CPU preemption. Future profiles must add explicit authenticated links and
versioned capabilities rather than reinterpret an existing positive result.

## Semantic changes from the legacy native contract

The old 35-case oracle is not executed for this scoped API. The following are
contract classifications, not claims that legacy cases were rerun:

| Change | Classification | Consumer consequence |
| --- | --- | --- |
| HCL/RSA/IMA invocation replaced by standalone SNP challenge | Intentional profile change | Submit the actual supported producer profile or receive unsupported context; no claim of equivalent complete context. |
| Original nonce must occupy all report_data bytes | Conceptual challenge check under a different transcript | Independent 64-byte expectation; HCL metadata cannot stand in for a caller challenge. |
| Legacy correspondence predicates removed | Documented upstream gap | No complete HWID/TCB device identity assurance. |
| Actual CoRIM triples and bounded model replace opaque material/legacy policy | Intentional contract change and stricter admission | Operator approves native material; malformed legacy bytes are not transported into a new successful selection. |
| Mandatory policy gate added around stock missing-policy behavior | Stricter rejection | Missing selection fails invocation even though stock PolicyManager would allow it. |
| Native finalized signed EAR replaces private result carrier | Intentional result contract change | Verify native signature, vector, nonce and scoped associations; result-v2 parsing is incompatible. |
| Current clock replaces caller replay time | Intentional profile change | Historical appraisal is unsupported. |
| Portable offline verifier preserved | Isolated legacy behavior | No shared-code migration or automatic fallback; no portable requalification claim. |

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
