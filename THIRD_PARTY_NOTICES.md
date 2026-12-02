# Third-party material

The root LICENSE applies to Confido's project-authored material. It does not
replace the licences, copyright notices, or attribution requirements of dependencies.

## Source attribution

- The restored `binding/` library and native ABI implement the session-binding
  contract from Confido `8132d90b5720a5bee140552d835586aa923a40c6`, including its
  explicit consumer protocol selection and historical wire bytes. The original
  Apache-2.0 source/import continuity is retained below. The Go implementation
  uses standard-library Ed25519/SHA-256; thin native consumers do not duplicate
  protocol verification. The independent synthetic vector uses a public RFC 8032
  test key, not a production trust pin. See [the restored contract](docs/protocols/session-binding.md).

- `verifier/src/session_binding.rs` and `verifier/src/session_binding/fixture.rs`
  in the historical session-binding release were adapted from the Apache-2.0
  [GA4GH Confido extension at a8e5cfa40d56](https://github.com/ga4gh/ga4gh-sdk/tree/a8e5cfa40d56453a12778d10d0843d9b99a09188/extensions/confido/src).
  The separate [import commit e6214d8009d2](https://github.com/jandigitrust/confido/commit/e6214d8009d271f1dd061f1ba234b0dbb8258f11)
  preserves both original files byte for byte. The complete original ancestry
  remains on [transfer/ga4gh-sdk-session-binding-73](https://github.com/jandigitrust/confido/tree/transfer/ga4gh-sdk-session-binding-73).
  Subsequent adaptations give Confido its own fixture identifiers and leave
  consumer-specific compatibility selection in application adapters; see
  [the historical component reference](https://github.com/jandigitrust/confido/blob/c7a323a831c4ef5dd4ebfaab429961a9dd235f49/docs/session-binding.md#source-continuity-and-decision).
- The historical invocation decoder in `verifier/src/request.rs`, its contract tests and
  `verifier/tests/fixtures/sdk-synthetic-request.json` were adapted from
  [GA4GH SDK's Confido extension](https://github.com/ga4gh/ga4gh-sdk/tree/d73ff1b541bfcb28e4d57f8ab047cccdca64570e/extensions/confido),
  licensed under Apache-2.0. The source import commit preserves the unmodified
  files and records their paths and source revision. The fixture uses synthetic
  test certificates and signatures; it is not hardware evidence or a trust pin.
- The [Teraveri Evidence core](https://github.com/teraveri/evidence/blob/900d420b0928c4693e1143aa33a33ab670147e3c/core/src/formats.rs) retains attribution for adapted SNP/HCL layouts. Its repository carries the relevant upstream licence material.
- Cargo lockfiles identify additional Rust dependencies. Confido has no TPM2-TSS or OpenSSL runtime dependency. Dependencies retain their authors' terms.
- The native `confido-verifier` service and `libconfido` link Veraison Services and its Go
  dependencies. Veraison Services is Apache-2.0; the pinned upstream checkout
  retains its licence and copyright notices. `go.mod` and
  `go.sum` identify the separate Go graph. These dependencies are not included
  in the portable SDKs. The release manifest records the linked module inventory and packages native dependency notices.

## Dependencies included in binary releases

- `ring` includes material derived from BoringSSL, OpenSSL, and other contributors.
  Its complete LICENSE and nested third-party licence files must be retained;
  Confido's Apache-2.0 declaration does not replace them.
- Other Rust dependencies keep their own terms, including applicable MIT, BSD,
  ISC, Apache, and other licences. The examples above are not a complete inventory.

The SDK build helpers create third-party licence archives from locked Cargo
metadata before packaging. Each archive includes the resolved package
inventory and verbatim licence, copyright, author, and notice files found in those
packages, including nested bundled components. For path and Git workspace
dependencies, repository root attribution files are also included. The inventory
conservatively includes resolved build and target-specific dependencies as well
as runtime dependencies;
it is not a claim that every listed dependency is linked into the binary.

SDK distributions include this document, the root LICENSE, and the dependency
attribution described below. Upstream NOTICE files, when present, are preserved
in the corresponding dependency directory. No project-level NOTICE file is
added because the inspected Confido sources establish no requirement for one.

## Release review

The collector preserves identified files; it does not establish ownership or
licence compatibility. Before publishing a release, review the resolved inventory
and any file-specific terms against the code actually included. Use the release's
locked dependency inventory for this review. Each binary distribution also
requires its own third-party attribution packaging review before publication.

## SDK distributions

The Python Makefile prepares `licenses/` before building a wheel. The wheel
includes the project licence, this document, and a dependency attribution archive
from the locked Python binding graph for the build target. Browser packages carry
the same materials for the `wasm32-unknown-unknown` graph under `sdk/licenses/`.
The standalone browser SDK uses `licenses/` at its package root.
Internal Confido crates are covered by the
project licence and are excluded from the third-party inventory.

The Python wheel contains the Rust result-admission module. Python HTTPS uses
the caller's httpx client. The separately built Go shared library has its own
dependency graph. The original macOS attribution supplements remain available
for reproducing earlier distributions.

`third_party/` contains reviewed attribution supplements for identified omissions
in upstream packages. It is not a copy of all dependency licences; the build
collector assembles those from the actual resolved graph. Neither source alone
establishes a complete legal review of a distributed artifact.
