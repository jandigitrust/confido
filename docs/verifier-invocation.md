# Portable verifier invocation

The `confido` crate owns request decoding, policy/context validation, input
budgets, error categories and backend support metadata. The raw-byte API stays
available. Both entry points return `Result<VerificationResult, VerificationError>`.

The invocation envelope must be assembled or approved by the caller. Its policy
and expected nonce/time are local trust inputs; the envelope does not authenticate
or authorize them. Never pass a peer-provided envelope to `verify_request_json`
and interpret `Verified` as appraisal under a different local enrollment or
challenge. For peer evidence, use `verify` with independently supplied local
policy/context, as shown in the observer example below. Only evidence and
collateral bytes may come from that peer; they cannot select trust inputs.

```rust
let result = confido::verify_request_json(request_bytes)?;
let request = confido::VerificationRequest::from_json(request_bytes)?;
let same_result = confido::verify(request.as_input(), &request.policy_json, &request.context)?;
```

`VerificationRequest::from_json` decodes
[`verification-input-v2`](../schemas/verification-input-v2.json). It checks
the envelope version, JSON shape, standard padded base64, decoded field budgets
and explicit context. It does not parse or approve the policy or appraise
evidence. `request.verify()` and `verify_request_json()` call the existing
raw-byte verifier, which authoritatively validates local policy and context.
`VerifierPolicy::from_json` supports early configuration validation without an
appraisal. Unsupported schema versions are rejected before interpreting their
fields; there is no fallback decoder.
Integer schema versions outside the supported range, including values larger
than machine integers, return `UnsupportedVersion`. Schema versions must use
JSON integer tokens; strings, fractional/exponent notation and other JSON types
are malformed input/policy.

Report, AMD chain, VCEK, reference and policy bytes survive decoding exactly.
Result hashes describe those original decoded bytes, including whitespace.
The decoder never normalizes inner JSON or PEM. It rejects unknown and duplicate
fields in supported envelopes, inputs and context. Archives and their optional
saved results remain a distinct caller-owned format with a separate decoder.

## Prepared policy and material

`PreparedVerifier` holds exact, caller-approved material and policy bytes, with
its parsed policy validated once and kept private/immutable. It has no report,
expected nonce/time, transport, cached appraisal or admission state. Construction
checks size and policy syntax/enrolment; endorsement/reference authenticity and
all evidence appraisal checks still run on each verification.

```rust
let verifier = confido::PreparedVerifier::from_json(local_configuration_bytes)?;
let context = confido::decode_context_json(local_context_bytes)?;
let result = verifier.verify(evidence_bytes, &context)?;
```

The independent [`verifier-configuration-v1`](../schemas/verifier-configuration-v1.json)
uses the JSON integer token `schema_version: 1` (decimal/exponent spellings such
as `1.0`/`1e0` are invalid; JSON Schema numeric equality cannot express this
additional runtime constraint), base64 `inputs.amd_chain`, `inputs.vcek`,
`inputs.reference` and `policy`. `report` and `context` fields are rejected.
The constructor does not approve the provenance of its configuration; the caller
must do that independently. `PreparedVerifier::new(VerificationMaterial, policy_bytes)`
provides the equivalent owned Rust API. The existing `verify` and invocation-v2
entry points retain their wire contracts and share the same appraisal function.

`decode_context_json` accepts the explicit `expected_nonce_base64` and
`evaluation_unix_seconds` shape used inside invocation-v2. It is distinct from
the raw Rust context struct's array-based serde representation. Callers select
context for every call; there is no implicit clock or freshness claim. Prepared
objects support concurrent immutable calls and do not cache successful verdicts.
Configuration-schema support is a `VerifierSupport::configuration_schema_versions()`
accessor and does not change the
existing serialized `supported_profiles()` response. This first prepared API is
exposed in Rust; existing Python/WASM raw/envelope
entry points are unchanged. SDK native adapters can use the Rust API internally
for clients in either language.

## Limits and context

The envelope limit is `MAX_BUNDLE` (16 MiB) before JSON parsing. Decoded report
and reference limits are `MAX_BODY` (4 MiB each); chain, VCEK and policy limits
are `MAX_METADATA` (64 KiB each). Encoded and decoded field lengths are checked
before allocating decoded buffers. Envelope parsing allocations are bounded
by the envelope budget. These limits are independent, and boundary values are
accepted. JSON Schema documents encoded length ceilings; the runtime additionally
enforces exact decoded lengths and the whole-envelope budget.
The public browser adapter also checks the byte length before wasm-bindgen can
allocate/copy a request into WASM memory, using the portable verifier's budget.

Context requires a 32-byte independently selected expected nonce and integral
Unix evaluation seconds in `0..=253402300799`. Use
`VerificationContext::new(nonce_bytes, seconds)` at a byte boundary. The raw API
also validates struct-literal contexts. Bindings retain representation checks:
Python converts an integer to `i64`; WASM rejects non-finite, fractional or unsafe
JavaScript numbers before integer conversion. Core validation owns the time range.
There is no implicit clock, challenge generation or freshness assertion.

## Errors and completed appraisals

`VerificationError::kind()` returns a non-exhaustive `VerificationErrorKind`.
`kind.as_str()` provides the snake-case category for bindings. Adapters map these
categories to their own exceptions, statuses or ABI numbers.

| Kind | Meaning |
| --- | --- |
| `InvalidInput` | Malformed invocation JSON/base64 or invalid requirement-inspection input. |
| `InvalidPolicy` | Malformed policy or invalid local enrollment, including an unsupported enrolled processor product. |
| `InvalidContext` | Missing/malformed context, invalid nonce or unsupported evaluation time. |
| `UnsupportedProfile` | Locally selected policy profile is unsupported; requirement inspection also uses this for an unsupported evidence profile/processor. |
| `UnsupportedVersion` | Request/policy schema version is unsupported; requirement inspection also uses this for an unsupported evidence wire version. |
| `ResourceLimit` | Envelope or decoded caller input exceeds a budget. |
| `Internal` | Technical verifier/provider failure, separate from invalid input and evidence rejection. |

`verify` and `verify_request_json` return completed negative appraisals as
`Ok(VerificationResult)`: invalid/incomplete evidence, policy mismatches and
evidence-level unsupported profiles/wire versions retain existing statuses and
reasons. An unsupported evidence wire version yields `status: unsupported_profile`
/ `reason: unsupported_wire_version`, rather than an unsupported invocation error.
Requirement inspection is not an appraisal and returns typed errors when it
cannot inspect a report.

`Display`, `Debug` and `Error::source()` do not expose parser/provider diagnostics.
Rust callers can explicitly access `error.private_details()` and must control
its destination. Construct provider failures with
`VerificationError::new(VerificationErrorKind::Internal)` and optionally
`.with_private_details(details)`. Details can contain supplied material;
bindings deliberately expose only safe messages and the category.

The operational backend regression is migrated from the GA4GH extension. Only
unit tests supply a failure through its private dependency seam; no runtime
input/configuration can select an alternative verifier or fault mode.

## Bindings and compatibility

Rust callers keep using `verify` with borrowed bytes. The old
`VerificationError(pub String)` constructor and `.0` field are replaced by
`new(kind)`, `kind()` and `private_details()`. `VerifierPolicy::validate()` now
returns the typed error instead of `String`. This is an intentional Rust source
change during alpha development; callers that matched diagnostic strings must
migrate to categories and include a fallback arm for the non-exhaustive enum.
Package, input schema, policy schema and evidence wire versions are distinct.
This change does not increment schema or evidence wire versions.

Python adds `verify_request_json(request: bytes)` and `supported_profiles()`.
Invocation/inspection errors are `confido_client.VerificationError`, a
`ValueError` subclass, with a string `.kind`. Existing `except ValueError`
handlers keep working. Technical failures use `VerificationInternalError`, a
`RuntimeError` subclass, with `.kind == "internal"`. Python representation errors
remain `TypeError`/`OverflowError`. Live collection/transport exceptions retain
their separate contract.

The browser SDK adds synchronous `verify_request_json(Uint8Array)` and
`supported_profiles()`. WASM now throws an `Error` object with string `.kind`
instead of a bare string. Callers that compare caught strings must use
`error.kind`; `String(error)` remains safe for presentation. Worker/RPC adapters
own cross-worker error representation. Both functions return JavaScript objects.

## Support metadata and SDK adapters

`supported_profiles()` returns serializable `VerifierSupport`: supported
evidence `profiles` and their `wire_versions`, `input_schema_versions`,
`policy_schema_versions`, and `scope`. It describes the implemented verifier
subset, currently `azure-snp-vtpm-ima/1`, wire 1, invocation/policy schema 2 and
`evidence_only`. It does not advertise TLS session binding or admission.

The decoder and verifier cases were transferred from
[GA4GH SDK extension revision d73ff1b541bf](https://github.com/ga4gh/ga4gh-sdk/tree/d73ff1b541bfcb28e4d57f8ab047cccdca64570e/extensions/confido).
The import commit preserves the original files; subsequent changes remove SDK
ABI/observer machinery and make the verifier contract authoritative here.
The signed synthetic fixture is reused across native, installed Python and
Chromium/Firefox WASM checks. Tests cover exact-byte hashes, negative appraisals,
invocation categories, resource boundaries and safe operational failures.

Once this API is available upstream,
[GA4GH SDK PR #376](https://github.com/ga4gh/ga4gh-sdk/pull/376) can update its pin
and replace its `Input`/`Inputs`/`Context` decoder and domain prevalidation with
`verify_request_json`. Map invalid input/policy/context and resource limits to
SDK status 1, unsupported invocation/profile versions to status 4, and
internal/unknown technical failures to status 3. GA4GH capability revision and
operation handling (status 2) remain owned by that extension.

For observers, decode local material once at instance creation, then call the
borrowed API with the extracted evidence slice:

```rust
let mut input = local.as_input(); // local: confido::VerificationRequest
input.report_json = evidence;
confido::verify(input, &local.policy_json, &local.context)
```

This avoids internal base64/JSON round trips and returns a typed result for final
reply serialization. Callers still own expected nonce/time for each invocation.
GA4GH Service Info extraction, exact embedded JSON preservation, observer states,
artifact packaging, capability identifiers, buffer ownership, cache behavior and
cancellation stay in the SDK. Retain its ABI and host contract tests. Updating
that external SDK pin and removing its duplicate code is a downstream follow-up,
outside this local Confido change.

## Design decision

Status: accepted for the alpha invocation API. Extensions needed to reproduce
policy validation to classify string-only failures. The chosen boundary moves
their existing offline decoder and verifier tests into the portable verifier,
adds typed errors at validation points, and retains borrowed bytes for direct
evidence. Alternatives were continued per-adapter validation or a decoder in
the network client; both leave portable callers with duplicated rules or
collection dependencies. A prepared-policy cache is unnecessary for this
increment and would add invalidation and exact-byte ownership concerns.

The observable criteria are identical raw/envelope results and input hashes for
the same signed bytes; categories usable without string matching; bounded
malformed input; and no HTTP/TLS/TPM/GA4GH normal dependencies in verifier/WASM.
The cost is the documented Rust error source change and WASM exception change.
