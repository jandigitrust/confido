# Third-party material

The root LICENSE applies to Confido's project-authored material. It does not
replace the licences, copyright notices, or attribution requirements of dependencies.

## Preserved source material

- `verifier/src/session_binding.rs` and `verifier/src/session_binding/fixture.rs`
  are adapted from the Apache-2.0
  [GA4GH Confido extension at a8e5cfa40d56](https://github.com/ga4gh/ga4gh-sdk/tree/a8e5cfa40d56453a12778d10d0843d9b99a09188/extensions/confido/src).
  The separate [import commit e6214d8009d2](https://github.com/jandigitrust/confido/commit/e6214d8009d271f1dd061f1ba234b0dbb8258f11)
  preserves both original files byte for byte. The complete original ancestry
  remains on [transfer/ga4gh-sdk-session-binding-73](https://github.com/jandigitrust/confido/tree/transfer/ga4gh-sdk-session-binding-73).
  Subsequent adaptations give Confido its own fixture identifiers and leave
  consumer-specific compatibility selection in application adapters; see
  [the component reference](docs/session-binding.md#source-continuity-and-decision).
- The invocation decoder in `verifier/src/request.rs`, its contract tests and
  `verifier/tests/fixtures/sdk-synthetic-request.json` are adapted from
  [GA4GH SDK's Confido extension](https://github.com/ga4gh/ga4gh-sdk/tree/d73ff1b541bfcb28e4d57f8ab047cccdca64570e/extensions/confido),
  licensed under Apache-2.0. The source import commit preserves the unmodified
  files and records their paths and source revision. The fixture uses synthetic
  test certificates and signatures; it is not hardware evidence or a trust pin.
- The [Teraveri Evidence core](https://github.com/teraveri/evidence/blob/900d420b0928c4693e1143aa33a33ab670147e3c/core/src/formats.rs) retains attribution for adapted SNP/HCL layouts. Its repository carries the relevant upstream licence material.
- Cargo lockfiles identify additional Rust dependencies. Confido has no TPM2-TSS or OpenSSL runtime dependency. Dependencies retain their authors' terms.
- The optional `hosted/veraison` service links Veraison Services and its Go
  dependencies. Veraison Services is Apache-2.0; the pinned upstream checkout
  retains its licence and copyright notices. `hosted/veraison/go.mod` and
  `go.sum` identify the separate Go graph. These dependencies are not included
  in the portable SDKs. Distribution of hosted binaries requires its own
  dependency licence/notice inventory and attribution packaging review.

## Dependencies included in binary releases

- `ring` includes material derived from BoringSSL, OpenSSL, and other contributors.
  Its complete LICENSE and nested third-party licence files must be retained;
  Confido's Apache-2.0 declaration does not replace them.
- Native test fixtures use vendored OpenSSL; a release must review the locked
  graph of the artifact actually distributed.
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

The unified Python wheel contains native HTTPS and certificate inspection
dependencies, including rustls and `x509-parser`. OpenSSL is used only by
native test fixtures. Its macOS graph includes
reviewed supplements for the `system-configuration` crates whose published
packages omit standalone licence files.

`third_party/` contains reviewed attribution supplements for identified omissions
in upstream packages. It is not a copy of all dependency licences; the build
collector assembles those from the actual resolved graph. Neither source alone
establishes a complete legal review of a distributed artifact.
