# Native Confido on Veraison

This experimental Linux x86_64 backend embeds the real Veraison VTS pipeline
and Rust verification stages in one executable or embeddable shared library.
Neither artifact needs a VTS service or Rust worker. The portable Rust,
Python and WASM APIs retain local execution and their existing contracts.

The reviewed predecessor is `c1328ddbdbb327f03a29f5a08f0c2048df26e941`.
The independent pre-migration oracle is Confido
`8132d90b5720a5bee140552d835586aa923a40c6`. Veraison Services remains pinned to
`9648cd9649df6283ad7eba3fbde11960620d2aac` (`v0.0.261200`).
[Invocation-v2, policy-v2 and prepared configuration-v1](../../docs/verifier-invocation.md)
and the [result schemas](../../schemas/README.md) remain unchanged.

## Actual VTS lifecycle

The pinned `handler/ischemehandler.go` and
`vts/trustedservices/trustedservices_grpc.go:GetAttestation` define a linear
lifecycle. VTS offers no arbitrary DAG or native hook per cryptographic check.
The implementation maps existing checks onto that actual order:

| VTS boundary | Confido operation and validation state |
| --- | --- |
| Before VTS | `Session::new`: canonical bounded request/context decoding, policy validation and exact-byte result hashes; no evidence appraisal |
| Anchor lookup | Select the immutable invocation's raw chain, VCEK and enrollment through a typed Confido material extension |
| `ExtractClaims` | Existing missing-input, profile, evidence-shape and certificate/IMA-count gates; expose untrusted profile, certificate-PEM digest and IMA count, or an explicit rejected state |
| Reference lookup | Select the invocation's exact reference bytes, retaining policy repository/commit/path/digest metadata |
| `ValidateEvidenceIntegrity` | Separate calls to SNP/endorsement integrity, platform enrollment gate, and HCL/AK/quote integrity |
| `AppraiseClaims` | Authenticate the selected reference digest; compare bound IMA, boot aggregate and PCR10; serialize the accumulated result exactly once |
| Policy/finalization/signing | Existing private empty VTS policy store and signed internal EAR carrier, with signature, nonce, request association, request digest and payload equality checks |

SNP processing retains parsing/product selection, pinned ARK/ASK/VCEK path and
validity checks, SNP signature and VCEK correspondence in their original order.
Only successful cryptographic validation constructs private `PlatformFacts`.
The platform enrollment gate must run before HCL processing: moving it to the
last VTS hook would execute HCL/quote checks that the baseline skips on a
platform mismatch. Therefore this gate executes between the two integrity
operations inside the integrity hook. The final appraisal hook applies reference
and measurement requirements to authenticated snapshot facts.

HCL integrity establishes SNP report-data -> HCL variable-data -> AK, then AK ->
vTPM quote, followed by leaf-certificate parsing, nonce/certificate/IMA transcript
binding and quoted PCR validation. The final appraisal cannot run before these
operations. Rust's private phase enum rejects skipped/repeated operations and
caller-injected facts. A completed negative freezes further check execution;
later hooks transport it without adding checks or rerunning verification.
No production VTS call invokes `verify_request_json` or a complete equivalent.
The local verifier drives the same individual stage implementations; there is
one implementation of each check, not a second verification algorithm.

## Material ownership

`requestStore` owns immutable per-invocation bytes. Upstream key/value triples
identify the request's selections through `Environment.Instance`; their typed
Confido extensions contain `anchorMaterial { chain, vcek, policy }` and the exact
reference byte slice. `selectedAnchors`/`selectedReference` resolve returned
triples to those bytes; the stages actually consume them. Substituted bytes are
rejected against the admitted snapshot before use. Tests mutate each extension
independently to establish that it is consumed.

These extensions are required because native CoMID verification-key and
measurement structures cannot represent all legacy malformed/empty PEM, DER and
reference JSON without changing negative-result semantics. The records do not
assert globally provisioned CoRIM trust. Missing original material still reaches
the original missing-input check; missing/substituted lookup records are instead
infrastructure failures. No request provisions another request's trust, changes
an active global policy, or caches a successful verdict.

Callers continue to fetch Teraveri-backed material themselves using their chosen
repository/commit/path/digest, and supply its exact bytes. This backend neither
fetches registries nor authenticates publisher provenance on their behalf.

## Native boundary and public APIs

`hosted/native` builds `libconfido_native.a`. `confido_stage_call` is a private
ABI v1 with numeric operations: 1 create, 2 extract, 3 SNP integrity with selected
material, 4 platform gate, 5 quote integrity, 6 reference appraisal, 7 release,
8 early configuration validation. Rust handles index independently owned sessions;
the registry holds no global active policy. Mutexes protect each session, while
cryptography on different handles can run concurrently. Rust retains no Go
pointers. Inputs and returned allocations are bounded at 16 MiB. Buffers are
Rust-owned until `confido_stage_free` with the exact pointer/length. Errors 1..7
are invalid_input, invalid_policy, invalid_context, unsupported_profile,
unsupported_version, resource_limit and internal. Rust unwind panics are caught;
process aborts, invalid foreign pointer spans and OS resource exhaustion are not
recoverable invocation failures.

The Go package exposes `New(initializedSigner)`, `Engine.Verify(ctx, invocation)`,
`ValidateConfiguration(ctx, configuration)` and `Close()`. The previous
`New(workerPath, signer)` is replaced; remove the worker argument. Callers stop
accepting work and drain active calls before closing. The HTTP executable uses
this same engine with mandatory TLS 1.3 client-certificate authentication.

`libconfido.so` is an embeddable C ABI built from `cmd/confido-native`. Its generated
`libconfido.h` is the authoritative declaration surface:

- `confido_abi_version()` returns 1.
- `confido_engine_new(jwk, length)` copies an Ed25519 private JWK and returns a
  nonzero engine handle, or zero on initialization failure. The internal EAR
  signing key is separate from evidence trust and workload TLS context.
- `confido_engine_verify(handle, input, length, &output, &length)` accepts the
  same invocation-v2 bytes. Return 0 means a completed result, including negatives;
  return 1 means a JSON invocation error with the existing `kind`. Return 6 is an
  outer size-budget failure and return 7 is an invalid argument/handle or technical
  failure with no result. Outputs initialize to null/zero before validation.
- `confido_buffer_free(output)` frees a returned buffer exactly once, including
  an error JSON buffer. Null is accepted. Input memory remains caller-owned and
  must remain readable until the call returns; output slots must be writable.
- `confido_engine_close(handle)` removes the handle, waits for in-flight calls,
  and closes the engine. Repeated close is harmless. Calls racing with close
  either finish under the engine's read lock or fail with code 7.

Different calls on the same engine may run concurrently. The C embedding owns
its concurrency budget; this synchronous C API does not offer cancellation.
The Go API observes cancellation between native stages and after each call.
An already running cryptographic primitive cannot be preempted or killed as a
worker; its inputs are bounded. HTTP deadlines consequently reject late results
but are not a hard CPU preemption guarantee. Shutdown drains the HTTP service
with a five-second budget. The library's Go runtime remains loaded for process
lifetime; unloading a Go shared runtime is unsupported.

## Build and verification

The supported/tested composition platform is Linux x86_64 with glibc, a C compiler,
Rust 1.98.0 and Go 1.26.11. `CGO_ENABLED=1` is required. The artifacts link Rust
statically and use system libc/libgcc; they require no external crypto worker.
Other platforms and existing Python/WASM SDKs do not automatically support this
native composition. Go 1.26.11 includes the `net/http` fix for GO-2026-6859.

From the repository root, with those tools on PATH:

```sh
python3 hosted/veraison/build.py
python3 hosted/veraison/check.py --report .artifacts/veraison-native.json
```

The build produces `hosted/veraison/.artifacts/native/confido-hosted`,
`libconfido.so` and `libconfido.h`. It prints artifact SHA-256 metadata.
`prepare.py` verifies the pinned clean upstream Git checkout. Its local Go
`replace` remains necessary because upstream performance filenames containing
`?` prevent Go module ZIP packaging. Upstream source is unmodified. VTS Init
still briefly binds and closes a probed loopback port; a competing bind fails
initialization, with no fallback.

`check.py` builds the Rust archive and an independent test-only oracle linked
against the pinned pre-migration checkout, then runs the actual VTS suite with
Go's race detector. The oracle worker under `testdata/oracle` is only a test
harness. Installed executable/library tests run with an empty executable PATH;
no production worker or external VTS service is available. The library is tested
from an independent ctypes host, including concurrent calls and close handling.
Metadata reports include source digests and test names, never evidence or keys.
Existing portable/binding checks remain in [BUILDING.md](../../BUILDING.md).
The [native acceptance record](acceptance-native-2026-12-01.md) distinguishes
executed tests, static inspection and remaining limits.
The predecessor [acceptance record](acceptance-2026-12-01.md) is historical and
covers its older process-based architecture.

## Hosted HTTP contract and configuration

Provision server TLS certificate/key, a client CA authorizing callers and an
Ed25519 private JWK for internal EAR signing. Example with operator-owned paths:

```sh
./confido-hosted -listen 127.0.0.1:8443 \
  -tls-cert /run/confido/server.crt -tls-key /run/confido/server.key \
  -client-ca /run/confido/client-ca.crt -ear-key /run/confido/ear.jwk \
  -max-concurrent 4 -timeout 30s
```

Remove the former `-bridge` option; the required Rust implementation is linked
into both artifacts. TLS client-CA admission authorizes submitting caller-selected
policy, not accepting an attester-selected policy as a local enrollment.
`POST /v2/verify` still returns the exact result JSON on HTTP 200 for every
completed appraisal. `POST /v1/configuration/validate` still returns 204 after
prepared-configuration-v1 early validation, retaining no material. Error bodies
remain `{"kind":"..."}`: 400 invalid input/policy/context, 413 resource limit,
422 unsupported invocation profile/version, 500 internal, 503 concurrency budget,
and 504 deadline. TLS rejects unauthorized clients; handlers reject unverified
TLS, routes, methods and media types as before. Responses use `no-store` and
upstream whole-appraisal logging stays disabled. Envelope/decoded field limits
and nonce/evaluation-time authority remain with the portable core/caller.

Existing ga4gh-sdk-shaped invocations send the same bytes to this explicitly
selected endpoint. SDK-specific transport, C ABI adapters and connection gating
remain consumer-owned. No backend failure selects a weaker fallback.
Evidence-only appraisal, the separate session-binding fixture and transport mTLS
remain different contexts. This migration adds no evidence-to-workload-session
binding, hardware coverage, freshness or production TEE/TLS composition guarantee.

## Decision record

Status: accepted for experimental native composition, superseding the predecessor's
whole-verifier/process bridge. VTS owns hook sequencing; Rust owns typed stage
invariants and reusable primitives. The early platform gate remains inside the
integrity hook because the pinned linear VTS lifecycle cannot interleave a
separate appraisal hook there without altering baseline skipped checks. Raw-byte
material extensions preserve incomplete/invalid inputs that native CoMID types
cannot express. A static Rust ABI avoids a mandatory worker and shares the same
engine between executable and C library. The costs are cgo/system-library platform
constraints and stage-boundary rather than process-preemptive cancellation.
A private signed EAR preserves the external payload without inventing native EAR
decision rules. Acceptance requires complete baseline equality, dependency/material
substitution rejection, concurrent isolation and both artifacts working without
workers. Policy-language redesign and layered inheritance remain out of scope.
