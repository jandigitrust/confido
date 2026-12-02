> Historical 0.2 contract/assessment. The active 0.3 role split and retirement
> notes are in [native snapshot migration](../hosted/veraison/README.md).

# Portable TLS session binding (experimental fixture)

Rust applications import `confido::session_binding::{SessionBinding, TlsContext}`
to prepare an exchange and verify signed evidence against caller-held challenge
state, a locally derived TLS exporter and the authenticated peer leaf. The
component performs no I/O, challenge generation, TLS handshake, admission or
caching. No application SDK, HTTP or TLS implementation is required.

`SessionBinding::new(approved_key)` uses Confido's `confido-binding-fixture-v1`
protocol. It verifies a signature from a caller-pinned Ed25519 key and a signed
`approved` flag; it provides **no TEE assurance**. The `azure-snp-vtpm-ima/1`
evidence verifier, its `evidence_only` results, and `supported_profiles()` remain
unchanged. Python/JavaScript bindings do not expose this experimental Rust API.
Browser JavaScript cannot supply a local TLS exporter through ordinary browser
APIs.

## Caller contract

Construct a verifier once with an independently approved local key and reuse it
immutably. For each connection attempt:

1. Generate a fresh unpredictable 32-byte challenge and start an overall deadline.
   Call `prepare(exact_origin, challenge)`. The origin is an exact service
   identifier; the adapter validates/normalizes HTTPS origins before this call.
2. Keep `PreparedBinding.state` local to this attempt. It is an opaque local
   record, not an authenticated token to accept from an untrusted peer.
3. Complete and authenticate the intended TLS 1.3 handshake. Derive the ordinary
   exporter with exactly the returned label, context bytes and output length.
   Send only `request_body` as JSON to the configured endpoint and receive a
   bounded response on that same connection, without credentials or protected
   application traffic. Do not use an early-data exporter or 0-RTT.
4. Classify transport failures in the adapter. Pass the original state, response
   bytes and trusted local `TlsContext` to `complete`. Its negotiated version is
   the standard TLS version (`0x0304`), not `legacy_record_version`.
5. Consume/discard the attempt's state on completion, failure or cancellation.
   Check the deadline before making the application's admission decision. A
   `VerifiedBinding` concerns this fixture exchange only; it cannot authorize
   another connection or replay an archive.

See the compiled [Rust usage example](../verifier/src/session_binding.rs).
`SessionBinding` supports `Send + Sync`; it holds no per-exchange state or cached
verdict. Freshness, cancellation, state provenance, reuse prevention and the
exact socket lifetime remain caller responsibilities.

`complete` is deterministic verification, not a state-consuming admission
operation. Rechecking the same state, TLS context and evidence gives the same
result; it supplies no new challenge, time observation or permission to perform
another operation. A prior success does not carry over to a different challenge
or exporter. The application must enforce the attempt's lifecycle at the point
where it owns the connection and releases protected traffic.

The serialized state supports byte/FFI adapters. Consuming a Rust wrapper alone
would not prevent copying those bytes or preparing the same caller-selected
challenge again. A used-state registry would need caller-owned lifetime,
concurrency and expiry policy. Those effects stay with the application rather
than becoming an implicit global replay cache in this portable verifier.

## TLS specification and fixture transcript

The transport primitive is ordinary TLS-Exporter from
[RFC 8446 section 7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5),
after an authenticated TLS 1.3 handshake. The library consumes its output; it
does not implement the TLS key schedule. TLS 1.2 and unknown negotiated versions
are rejected. The transport must supply its actual negotiated version, requested
exporter output and authenticated leaf; arbitrary supplied bytes cannot prove a
TLS connection to an offline verifier.

`compact_json` below means UTF-8 JSON without whitespace; byte arrays use JSON
arrays of integers. The encoding is independent of downstream serde map-order
features.

| Item | Encoding |
| --- | --- |
| Default profile | `confido-binding-fixture-v1` |
| Default exporter label | `EXPORTER-confido-binding-fixture-v1` |
| Exporter context | `compact_json([selected_profile, "server", exact_origin, challenge])` |
| Exporter output length | 32 bytes |
| Request | `{"challenge":[...],"profile":"<selected_profile>"}` |
| Local state | `{"challenge":[...]}` |
| Commitment | `SHA256(UTF8(selected_profile) || challenge32 || exporter32 || SHA256(peer_leaf_der))` |
| Signature input | `compact_json([selected_profile, commitment32, approved])` |
| Evidence | JSON object with exactly `profile`, `binding` (32-byte array), `approved` (boolean), `signature` (Ed25519 signature byte array) |

Verification checks the exact locally selected profile, signature, recomputed
commitment and then the signed approval flag. Unknown/duplicate evidence or
state fields are rejected. The certificate is bounded and hashed as exact bytes;
authenticating it belongs to the transport. Changing challenge, exporter or
certificate fails the binding, even when another session uses the same keys.

This fixture is neither an RFC 9261 Exported Authenticator nor an RFC 9266
`tls-exporter` channel binding. A production TEE protocol requires its own
authenticated transcript, appraisal composition and support metadata.

## Explicit consumer compatibility

Applications that already implement this fixture layout can select their own
versioned identifier and exporter label:

```rust
let binding = SessionBinding::with_fixture_profile(
    "consumer-fixture-v1",
    "EXPORTER-consumer-fixture-v1",
    approved_key,
)?;
```

The ID, label and verification key are approved local inputs, never values
selected from peer evidence. The ID is 1..=128 graphic ASCII bytes; the label is
graphic ASCII with a nonempty `EXPORTER-` suffix and at most 249 bytes (the
RFC 8446 section 7.1 label limit after the TLS prefix). Invalid descriptors are
rejected before copying. Each verifier accepts only its selected profile. There
is no negotiation, alias, fallback or automatically recognized consumer name.
The selected profile is authenticated in both the commitment and signature
input; `VerifiedBinding::profile()` reports that exact selection.

This is compatibility for one signed-fixture encoding, not registration of a
TEE backend. A different name does not add assurance. Existing consumers can
preserve their previous request, state, exporter-context and signature bytes by
explicitly supplying their original profile and label. Confido's default has
its own identifiers. This intentionally changes the experimental pre-merge Rust
API from `new(profile, key)?` to `new(key)` or the explicit constructor above.

## Bounds and errors

`MAX_ORIGIN_BYTES` is 4096 before JSON escaping. State, evidence and certificate
each have an independent `MAX_INPUT_BYTES` budget of 65536, checked before
parsing/hashing; exact boundary values are accepted. Exporter output must be
exactly 32 bytes and the certificate must be nonempty. The caller must also
enforce limits while reading from its transport, before allocating full inputs.

`BindingError` is a non-exhaustive semantic enum implementing `Error`.
`as_str()` supplies stable snake-case categories. Default diagnostics redact
supplied profile parameters, context, state, certificate and evidence bytes.
Errors do not contain parser diagnostics or nested sources with supplied data.

| Error | Meaning |
| --- | --- |
| `InvalidProfile` | Invalid locally supplied fixture identifier/exporter label. |
| `MissingEvidence` | Empty response evidence. |
| `MalformedEvidence` | Invalid evidence JSON, shape, duplicate or unknown field. |
| `UnsupportedProfile` | Evidence profile differs from the explicit local selection. |
| `InvalidSignature` | Evidence signature fails under the local key. |
| `BindingMismatch` | Signed commitment differs from independently supplied local context. |
| `Rejected` | Correctly signed and bound fixture has `approved: false`. |
| `UnsupportedTlsVersion` | Negotiated version is not TLS 1.3. |
| `InvalidContext` | Invalid local state, empty origin/certificate or wrong exporter length. |
| `ResourceLimit` | A documented byte budget was exceeded. |
| `Internal` | Technical failure preparing or verifying the exchange. |

## Application adapters

Applications own endpoint/path/media type, HTTP status handling, CA selection,
outer JSON/ABI envelopes, operation dispatch and error-code translation. Generate
the challenge there, map the portable exporter/body/state into the transport
plan, and return a host admission result only under independently selected local
policy. Numerical statuses and upstream dependency pins belong to the consuming
application's documentation and tests.

The adapter must preserve the generic transport's existing bounds, redirects,
credential scope, buffering, deadlines and protected request dispatch. Test its
actual connection and error mapping alongside the consumer, including any
consumer-specific fixture parameters. No adapter DTO enters the portable core.

## Source continuity and decision

The original source was imported unchanged in
[`e6214d8009d2`](https://github.com/jandigitrust/confido/commit/e6214d8009d271f1dd061f1ba234b0dbb8258f11),
then adapted separately. Exact source revisions, original branch history and
Apache-2.0 attribution are retained in
[third-party notices](../THIRD_PARTY_NOTICES.md#preserved-source-material).

Status: accepted for the experimental Rust API. The portable fixture remains
in the existing `confido` crate, separate from SNP evidence results. A native
client implementation would impose a TLS stack; a new crate would duplicate
packaging without reducing dependencies. Consumer identifiers are explicit
caller inputs instead of core constants; implicit recognition or peer-driven
negotiation would weaken the local profile boundary. Caller-supplied randomness
keeps verification deterministic on native/WASM targets. The tradeoff is that
this library cannot establish the provenance of supplied TLS observations or
enforce the socket lifetime; the adapter owns both.

Public-API tests cover independent signed evidence, fixed default wire vectors,
profile isolation, signature/rejection/context errors, TLS 1.2 refusal, input
budgets and safe diagnostics. Consumer tests retain their own compatibility
vectors. Native and WASM graph/build checks enforce the portable boundary.
