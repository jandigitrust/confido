# Standalone SNP challenge (request v3)

Go, C ABI 2 and the mTLS service expose this explicitly selected platform context. The snapshot SDKs use the [request-v4 contract](../architecture.md).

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
