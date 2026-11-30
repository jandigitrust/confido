# Portable Confido consumer validation

This is a validation branch of the GA4GH SDK, published in JAN Confido to make
its consumer adaptation reviewable alongside
[JAN #17](https://github.com/jandigitrust/confido/issues/17).
It starts from [SDK PR #388](https://github.com/ga4gh/ga4gh-sdk/pull/388), revision
`a8e5cfa40d56453a12778d10d0843d9b99a09188`, and pins the portable component at
[JAN Confido 40e01f420bd7](https://github.com/jandigitrust/confido/commit/40e01f420bd7ce62967c8ef6ecf01f44f3de6ff2).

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
[the portable component contract](https://github.com/jandigitrust/confido/blob/40e01f420bd7ce62967c8ef6ecf01f44f3de6ff2/docs/session-binding.md)
for ownership, limits and fixture-only assurance.
