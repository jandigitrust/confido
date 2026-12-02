# TLS session-binding library

Confido verifies an authenticated signed approval bound to a caller-observed TLS
session. Use `binding.New` / `NewWithProfile`, `Prepare` and `Complete` in Go, or
the binding C ABI 1 exported by `libconfido.so`. The Rust client provides a thin
[`session_binding` wrapper](../../sdk/rust/client/src/session_binding.rs) over
that ABI. Binding calls require an approved public key, not a TEE report, CoRIM,
EAR signing private key, remote service or appraiser initialization.

The connection owner authenticates the TLS peer, supplies an unpredictable
32-byte challenge, derives the ordinary exporter after the TLS 1.3 handshake,
and retains the exact connection and local state. It owns deadlines,
cancellation, one-attempt consumption and protected traffic dispatch. Never
obtain the expected TLS context, key or profile from the response being checked.

A successful check authenticates the supplied session observations under the
locally approved Ed25519 key. It does not establish TEE provenance of that key,
TEE residence of the TLS endpoint, application admission or continuing workload
state. Composing TEE appraisal and the workload connection remains separate
[SDK #377](https://github.com/ga4gh/ga4gh-sdk/issues/377) work.

## Protocol and byte compatibility

The supported signed-statement layout preserves the protocol from
[Confido 8132d90](https://github.com/jandigitrust/confido/blob/8132d90b5720a5bee140552d835586aa923a40c6/docs/session-binding.md).
Its historical identifier contains `fixture`; this identifies the wire protocol,
not a test-only API. Tests use independent synthetic peers and keys. Product
capability metadata describes the actual library guarantee.

| Item | Exact value/encoding |
| --- | --- |
| Default profile | `confido-binding-fixture-v1` |
| Default ordinary exporter label | `EXPORTER-confido-binding-fixture-v1` |
| Exporter context | `compact_json([profile, "server", exact_origin, challenge32])` |
| Exporter length | 32 bytes |
| Peer request bytes | `compact_json({"challenge": challenge32, "profile": profile})`, in that field order |
| Caller-held state | `compact_json({"challenge": challenge32})` |
| Commitment | `SHA256(UTF8(profile) || challenge32 || exporter32 || SHA256(peer_leaf_DER))` |
| Signature input | `compact_json([profile, commitment32, approved])` |
| Peer response | JSON object with exactly `profile`, `binding`, `approved`, `signature` |

All octet sequences in JSON are arrays of integers in 0..255. Standard/base64
strings and null are rejected. `compact_json` is UTF-8 without spaces or a final
newline, using the historical serde_json escaping (including unescaped HTML
characters and U+2028/U+2029). Challenge and commitment must contain exactly
32 bytes. The response signature is Ed25519 over the exact reconstructed
signature input. Missing/unknown/duplicate fields and case variants are rejected.

`Complete` validates local state/TLS bounds, the selected profile, signature,
recomputed commitment, then signed approval, in that order. A valid bound
`approved: false` returns `rejected`; a bad signature cannot become approval.
The full peer certificate DER is hashed as supplied. Certificate authentication
and associating it with the actual completed connection belong to the transport.
TLS 1.2, early exporters and peer-supplied exporter observations do not satisfy
this contract. The library rejects negotiated versions other than `0x0304`;
the transport must enforce the provenance of the TLS observations.

Callers may explicitly configure their own profile and label for this same
layout. Profiles contain 1–128 graphic ASCII bytes. Labels are graphic ASCII,
start with `EXPORTER-`, have a nonempty suffix and contain at most 249 bytes.
Both parameters and the public key must be locally approved. There is no
negotiation, implicit alias or automatic fallback. Profile selection is
authenticated in the exporter context, commitment and signature input.

Repeated checks of identical inputs are deterministic. They do not create a new
challenge, extend a deadline, consume state, grant another connection approval
or cache an admission decision. A previous success cannot validate another
challenge/exporter, even when the peer reuses its certificate key.

## C ABI 1

Binding has an independent ABI and error namespace; existing appraisal ABI 3
and its status numbers remain unchanged. Discovery is available without a key.
`contracts/capabilities.json` contains the same `session_binding` record returned
by `confido_binding_v1_capabilities`. The generated `libconfido.h` contains every
function and the `confido_binding_v1_status` enum.

| Function | Contract |
| --- | --- |
| `confido_binding_abi_version()` | Returns 1 |
| `confido_binding_v1_capabilities(out, size_out)` | Allocates UTF-8 JSON capability metadata |
| `confido_binding_v1_new(config, size, handle_out)` | Creates an immutable binding verifier; writes zero to the handle slot on failure |
| `confido_binding_v1_prepare(handle, request, size, out, size_out)` | Returns exporter parameters, peer request bytes and local state |
| `confido_binding_v1_complete(handle, request, size, out, size_out)` | Returns `{"profile":"<checked profile>"}` only on a valid bound approval |
| `confido_binding_v1_close(handle)` | Prevents new calls and drains admitted work; concurrent/repeated close is safe |
| `confido_binding_v1_buffer_free(out)` | Frees one returned allocation exactly once; accepts null |

Configuration v1:

```json
{"schema_version":1,"verification_key":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}
```

The zeros are a shape example, not a trust pin. Supply the actual approved raw
32-byte Ed25519 public key. Optional `profile` and `exporter_label` must be
provided together; omission selects the historical defaults. Null values fail.
Unknown fields and unsupported configuration generations fail before creation.
The verifier copies its selected key; subsequent caller buffer changes have no
effect on its trust selection.

Prepare request:

```text
{"origin":"https://service.example:443","challenge":[<32 octets>]}
```

Prepare result:

```text
{"exporter":{"label":"...","context":[<octets>],"length":32},
 "request_body":[<octets>],"state":[<octets>]}
```

Keep `state` locally. Send only the returned `request_body` on the selected
connection. Complete request:

```text
{"state":[<retained state bytes>],
 "tls":{"negotiated_version":772,"exporter":[<32 locally derived octets>],
        "peer_certificate_der":[<authenticated peer leaf DER octets>]},
 "response":[<original peer response bytes>]}
```

Inputs are borrowed until return and must remain valid throughout the call.
Output slots are null/zero on operation failure when both slots are supplied;
nonzero statuses return no diagnostic payload or partial success. After success,
copy/consume the allocated bytes and free them with the binding free function.
Neither input pointers nor output buffers are retained by an engine. Each
operation gets its own state/context; do not mutate shared buffers concurrently.
Appraisal and binding handles have distinct registry types and do not alias.

Bounds: configuration 4096 bytes; origin 4096 UTF-8 bytes; each of state, peer
response and certificate 65536 bytes; challenge/exporter exactly 32 bytes; encoded
C request/response envelope at most 1 MiB. The larger envelope accounts for octet
array expansion. Sixteen operations can run concurrently per C verifier, with
no waiting queue (`capacity` on excess). Close drains already admitted operations.
Library and Go runtime remain loaded for process lifetime.

Binding is synchronous bounded local computation, without I/O or native
cancellation/deadline APIs. It does not terminate on cancellation of a caller's
future/task. The connection owner must discard a late result and check its
deadline/cancelled state after completion, before protected dispatch. Do not
unload the module or free call inputs while native work is outstanding.

| Status | Kind |
| --- | --- |
| 0 | completed bound approval / successful lifecycle operation |
| 1 | invalid_configuration |
| 2 | invalid_profile |
| 3 | unsupported_profile |
| 4 | unsupported_tls_version |
| 5 | invalid_context |
| 6 | missing_evidence |
| 7 | malformed_evidence |
| 8 | invalid_signature |
| 9 | binding_mismatch |
| 10 | rejected (authenticated signed rejection) |
| 11 | resource_limit |
| 12 | closed |
| 13 | internal |
| 14 | capacity |

Malformed outer prepare/complete envelopes are `invalid_context`. Malformed
embedded peer response JSON is `malformed_evidence`. The enum contains only safe
categories, never supplied bytes. SDK adapters must map these meanings to their
own numerical statuses rather than forwarding numbers from another ABI.

## Build, example and checks

From the repository root with the [native toolchain](../../BUILDING.md):

```sh
python3 scripts/build_native.py
cc -Wall -Wextra -Werror -I .artifacts/native examples/session-binding.c \
  -L .artifacts/native -lconfido -Wl,-rpath,"$PWD/.artifacts/native" -o /tmp/confido-binding-client
/tmp/confido-binding-client configuration.json prepare.json
python3 scripts/check_binding.py --report .artifacts/session-binding.json
```

Supply configuration/prepare files in the formats above. The C example prints
an explicit prepare result; it performs no TLS I/O. The Rust public wrapper
calls both native operations and exposes safe typed errors. Migration from the
old Rust-only API adds a native library path and imports from
`confido_client::session_binding`; protocol verification no longer lives in the
portable result-admission core. A library missing binding ABI 1 fails as
`UnsupportedAbi`, without another backend. Native load failure maps to `Internal`.

The runner tests pure library semantics under the race detector, installs the
library/header outside the source checkout, compiles/runs the C example and a
stdlib ctypes host with no worker executables in PATH, then exercises the thin
Rust wrapper through actual TLS 1.3 exchanges. Independent peers reuse one
certificate across connections; cross-connection replay and signed rejection
fail. The consumer rejects expired/cancelled late completions before sending
protected bytes. These are synthetic peers/keys, not hardware/TEE qualification.
The metadata report records exact source/artifact/vector identities and limits.
SDK adoption and its complete Rust/CLI/Python transport suite remain
[SDK #390](https://github.com/ga4gh/ga4gh-sdk/issues/390).

## Veraison reuse decision

Status: accepted for the restored library boundary. At pinned Veraison Services
`9648cd9649df6283ad7eba3fbde11960620d2aac`, inspected
[`handler.ISchemeHandler`](https://github.com/veraison/services/blob/9648cd9649df6283ad7eba3fbde11960620d2aac/handler/ischemehandler.go)
requires the attestation-scheme interface, CoRIM validation and trust/reference
selectors. The local embedded appraiser constructs schemes, stores, policy and an
EAR signer. These implement TEE evidence appraisal, and do not supply a standalone
prepare/complete API for caller-held TLS observations. Forcing binding-only use
through that path would introduce unrelated material/signer requirements and
misrepresent a local binding check as an attestation appraisal.

Use an independent Confido `binding` module with maintained Go standard-library
Ed25519 and SHA-256. Reuse Confido's bounded, case-sensitive, duplicate-rejecting
JSON decoder and the native library build/buffer conventions. The only evidence
appraiser remains Veraison. Costs: the old portable Rust binding implementation
is replaced with a native wrapper; supported native composition is currently
Linux amd64/glibc. Future TEE/binding composition needs its own profile and key
provenance rather than changing this protocol's assurance implicitly.

Source continuity: protocol and behavioral baseline are the Apache-2.0 Confido
implementation at `8132d90b5720a5bee140552d835586aa923a40c6`, originating from the
[unchanged import e6214d8](https://github.com/jandigitrust/confido/commit/e6214d8009d271f1dd061f1ba234b0dbb8258f11).
This restoration implements that contract in Go without moving the retired Rust
evidence engine. Attribution remains in [third-party notices](../../THIRD_PARTY_NOTICES.md).
The checked-in vector uses a public RFC 8032 test key and independent Python
hashlib/cryptography expectations; no production keys or hardware evidence are
included.
