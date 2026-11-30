# Portable Confido consumer validation

This is a validation branch of the GA4GH SDK, published in JAN Confido to make
its consumer adaptation reviewable alongside
[JAN #17](https://github.com/jandigitrust/confido/issues/17).
It starts from [SDK PR #388](https://github.com/ga4gh/ga4gh-sdk/pull/388), revision
`a8e5cfa40d56453a12778d10d0843d9b99a09188`, and pins the portable component at
[JAN Confido 0db9e03fc841](https://github.com/jandigitrust/confido/commit/0db9e03fc841e1da2cd2bff3514fe6e341cc2669).

Production dependency updates should use the normal upstream Confido source
once the component is available there. This branch deliberately uses an
immutable JAN Git pin for reproducible integration testing, without local path
overrides. It is not a proposed change to JAN's Confido source layout.

The extension maps GA4GH JSON/ABI operations, HTTP settings and statuses to
`confido_core::session_binding::{SessionBinding, TlsContext}`. Protocol and
cryptographic verification live in Confido. The original fixture implementation
is retained only under test support as an independent peer/oracle.

From this SDK checkout, follow its development prerequisites, then run
`make confido-extension`. With the corresponding SDK Python bindings installed,
run `make confido-python PYTHON=/absolute/path/to/python`. The packaged provider
is shared by the Rust, CLI and Python boundary checks. See
[the portable component contract](https://github.com/jandigitrust/confido/blob/0db9e03fc841e1da2cd2bff3514fe6e341cc2669/docs/session-binding.md)
for ownership, limits and fixture-only assurance.

## Consumer-owned compatibility

The adapter explicitly selects `ga4gh-sdk-fixture-v1` and
`EXPORTER-ga4gh-sdk-fixture-v1` with `SessionBinding::with_fixture_profile`.
These identifiers are defined here, not recognized by Confido. Confido's default
constructor uses its own fixture identifiers; selecting a fixture name never
loads an attestation backend. Keep the original independent peer implementation
and wire vectors in test support to prove backward compatibility.

## Connection ABI mapping


The extension owns its serialized settings (`profile`, `verification_key`,
`bootstrap_path`, `root_certificate_pem`), their presence/null rules, numeric ABI
statuses and `ga4gh.transport.connection` revision/operation dispatch. Construct
this verifier with the explicit profile, exporter label and key. Keep the HTTP path and trust roots in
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


## Evidence invocation ABI mapping

Use `verify_request_json` for the existing `ga4gh.attestation.verifier/appraise`
operation. Prepared policy/material and independent per-call context are owned
by Confido. Map invalid input/policy/context and resource errors to ABI status 1,
unsupported invocation/profile versions to 4 and technical/unknown errors to 3.
Operation and capability dispatch (status 2) remains in this extension.
Observers use the borrowed `PreparedVerifier` API with extracted exact evidence
bytes. The SDK owns Service Info extraction, observer states, artifact packaging,
buffers, cache behavior and cancellation. Retain its ABI and host contract tests.
