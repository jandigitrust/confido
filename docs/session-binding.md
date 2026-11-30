# Portable TLS session binding (experimental fixture)

Rust applications can import `confido::session_binding::{SessionBinding,
TlsContext}` without importing a TLS or HTTP implementation. The component
prepares a protocol exchange and verifies signed evidence against caller-held
challenge state, a locally derived TLS exporter and the authenticated peer leaf.
It performs no I/O, challenge generation, TLS handshake, admission or caching.

Only `ga4gh-sdk-fixture-v1` is implemented. It verifies a signature from a
caller-pinned Ed25519 key and an `approved` flag; it does **not** appraise TEE
claims. The `azure-snp-vtpm-ima/1` evidence verifier, its `evidence_only` results,
and `supported_profiles()` remain unchanged. Python and JavaScript bindings do
not expose this new Rust API. In particular, browser JavaScript cannot supply
the required local TLS exporter through ordinary browser APIs.

## Caller contract

Create `SessionBinding::new(FIXTURE_PROFILE, approved_key)` once and reuse it
immutably. Construction rejects other profile identifiers. The public key must
come from independently approved local configuration, never from the peer.

1. Generate a fresh unpredictable 32-byte challenge for each connection attempt.
   Call `prepare(exact_origin, challenge)`. The origin is an exact service
   identifier; the adapter validates/normalizes HTTPS origins before this call.
2. Keep `PreparedBinding.state` local to this attempt. It is an opaque local
   JSON record, not an authenticated token for accepting from an untrusted peer.
3. Complete and authenticate the intended TLS 1.3 handshake. Derive the ordinary
   exporter with exactly the returned label, context bytes and output length.
   Send only `request_body` as JSON to the configured endpoint and receive a
   bounded response on that same connection, without credentials or protected
   application traffic. Do not use an early-data exporter or 0-RTT.
4. Classify transport/HTTP failures in the adapter. Pass the original state,
   response bytes and trusted local `TlsContext` to `complete`. Its negotiated
   version is the standard TLS version (`0x0304`), not `legacy_record_version`.
5. Consume the attempt's state once, enforce the overall deadline, and make the
   application's admission decision. A `VerifiedBinding` concerns this fixture
   exchange only; it cannot authorize another connection or replay an archive.

See the compiled [Rust usage example](../verifier/src/session_binding.rs).
`SessionBinding` supports `Send + Sync`; it holds no per-exchange state or cached
verdict. Freshness, cancellation, state provenance and reuse prevention remain
caller responsibilities. No successful result is a transport or admission token.

## TLS specification and fixture transcript

The transport primitive is ordinary TLS-Exporter from
[RFC 8446 section 7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5),
after an authenticated TLS 1.3 handshake. The library consumes its output; it
does not implement the TLS key schedule or depend on rustls/OpenSSL/reqwest.
TLS 1.2 and unknown negotiated versions are rejected. The caller must map its
TLS implementation's *negotiated* version and actual connection observations
correctly; arbitrary bytes cannot prove a TLS connection to this offline API.

The existing fixture wire format is preserved byte for byte. `compact_json`
means UTF-8 JSON without whitespace; byte arrays use JSON arrays of integers.

| Item | Encoding |
| --- | --- |
| Profile | `ga4gh-sdk-fixture-v1` |
| Exporter label | `EXPORTER-ga4gh-sdk-fixture-v1` |
| Exporter context | `compact_json([profile, "server", exact_origin, challenge])` |
| Exporter output length | 32 bytes |
| Request | `{"challenge":[...],"profile":"ga4gh-sdk-fixture-v1"}` |
| Local state | `{"challenge":[...]}` |
| Commitment | `SHA256(UTF8(profile) || challenge32 || exporter32 || SHA256(peer_leaf_der))` |
| Signature input | `compact_json([profile, commitment32, approved])` |
| Evidence | JSON object with exactly `profile`, `binding` (32-byte array), `approved` (boolean), `signature` (Ed25519 signature byte array) |

Verification checks the profile, signature, locally recomputed commitment and
then the signed `approved` flag. Unknown/duplicate evidence or state fields are
rejected. The certificate is bounded and hashed as exact bytes, not parsed or
authenticated here; the trusted transport must supply its authenticated leaf.
Changing the challenge, exporter or certificate makes the binding fail, even
if another connection uses the same certificate and signing key.

This application fixture is neither an RFC 9261 Exported Authenticator nor an
RFC 9266 `tls-exporter` channel binding. Its preserved GA4GH identifier is a wire
compatibility constraint, not a dependency on the GA4GH SDK. A production TEE
profile and its authenticated transcript require separate design and support
metadata; see [GA4GH SDK #377](https://github.com/ga4gh/ga4gh-sdk/issues/377).

## Bounds and errors

`MAX_ORIGIN_BYTES` is 4096 before JSON escaping. State, evidence and certificate
each have an independent `MAX_INPUT_BYTES` budget of 65536, checked before
parsing/hashing; exact boundary values are accepted. Exporter output must be
exactly 32 bytes and the certificate must be nonempty. The caller must also
enforce limits while reading from its transport, before allocating full inputs.

`BindingError` is a non-exhaustive semantic enum implementing `Error`.
`as_str()` supplies stable snake-case categories. `Display`, `Debug` and error
sources never include supplied state, certificate, evidence or parser details.
The request/state/context wrappers also redact bytes from default `Debug`.

| Error | Meaning |
| --- | --- |
| `MissingEvidence` | Empty response evidence. |
| `MalformedEvidence` | Invalid evidence JSON, shape, duplicate or unknown field. |
| `UnsupportedProfile` | Unsupported local selection or evidence profile. |
| `InvalidSignature` | Evidence signature fails under the local key. |
| `BindingMismatch` | Signed commitment differs from independently supplied local context. |
| `Rejected` | Correctly signed and bound fixture has `approved: false`. |
| `UnsupportedTlsVersion` | Negotiated version is not TLS 1.3. |
| `InvalidContext` | Invalid local state, empty origin/certificate or wrong exporter length. |
| `ResourceLimit` | One of the documented byte budgets was exceeded. |
| `Internal` | Technical failure preparing or verifying the exchange. |

These bounds and rejection of empty certificates are explicit hardening over
the imported adapter. Existing valid fixture exchanges retain their bytes and
cryptographic semantics. Local context validation precedes evidence appraisal.

## GA4GH extension mapping

The extension owns its serialized settings (`profile`, `verification_key`,
`bootstrap_path`, `root_certificate_pem`), their presence/null rules, numeric ABI
statuses and `ga4gh.transport.connection` revision/operation dispatch. Construct
this verifier from only profile and key. Keep the HTTP path and trust roots in
the extension. Generate the challenge in the native adapter, map the prepared
exporter/body/state into the SDK's generic `Plan`, and keep `application/json`
as the bootstrap media type.

On completion the extension handles non-200 HTTP status or an empty body as its
existing missing-evidence failure before calling Confido. The SDK revision-1
connection hook guarantees TLS 1.3, so its adapter may map that enforced
guarantee to `TLS_1_3`; other hosts must inspect their negotiated connection.
Pass the exact exporter and authenticated leaf supplied by the host. Map a
successful verification to the extension's `Decision { allow: true }` only
under the extension's locally selected admission policy.

Preserve ABI statuses 11/12/13/14/15 for missing/malformed/binding/signature/
rejected evidence, respectively; `UnsupportedProfile` and
`UnsupportedTlsVersion` map to 16. Invalid outer settings remain 17. Invalid
local context, resource/internal errors and unknown future errors fail closed
as technical status 18. HTTP, socket ownership, root-store selection, buffering,
deadlines and protected request dispatch stay outside this component.

The downstream SDK should update its dependency pin after this component is
available upstream. No production dependency should silently switch to a local
path or unmerged fork.

## Source continuity and decision

This implements [JAN Confido #17](https://github.com/jandigitrust/confido/issues/17),
extracted from [SDK #73](https://github.com/ga4gh/ga4gh-sdk/issues/73) /
[SDK PR #388](https://github.com/ga4gh/ga4gh-sdk/pull/388).
The original Apache-2.0 files at SDK revision
[`a8e5cfa40d56`](https://github.com/ga4gh/ga4gh-sdk/tree/a8e5cfa40d56453a12778d10d0843d9b99a09188/extensions/confido/src)
were imported unchanged in
[`e6214d8009d2`](https://github.com/jandigitrust/confido/commit/e6214d8009d271f1dd061f1ba234b0dbb8258f11),
then adapted separately. The exact original branch and commit ancestry remain
on [transfer/ga4gh-sdk-session-binding-73](https://github.com/jandigitrust/confido/tree/transfer/ga4gh-sdk-session-binding-73).

Decision: keep the portable protocol in the existing `confido` crate, separate
from the SNP evidence result API. A native-client implementation would impose
one TLS stack; a new crate would duplicate packaging without removing any
dependency. Caller-supplied randomness keeps the portable operation deterministic
and compatible with native/WASM builds. The tradeoff is an explicit trusted
transport boundary: the library cannot establish the provenance of supplied
exporter bytes or enforce socket lifetime. The application adapter owns both.

Required scenarios are independently signed valid evidence accepted; a changed
challenge/exporter/certificate rejected; invalid signature or signed denial
classified separately; TLS 1.2 rejected; byte limits enforced before parsing;
and default diagnostics containing no input bytes. Public-API Rust tests check
these scenarios with an independent commitment implementation and fixed wire
vectors. Native and WASM dependency/build checks cover the portable boundary.
