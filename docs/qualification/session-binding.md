# Restored native session-binding qualification

Qualified code source `9cf04a4ca92bea899f0883e1e867f10274a45edd` on
Linux x86_64/glibc, 2026-12-02. The [machine record](session-binding.json)
binds the exact native runtime, harness, Rust wrapper/test, historical vector,
library and generated-header identities. Native artifacts were built from that
clean source revision. A subsequent documentation-only commit records this
qualification; historical reports retain their original scope and identities.

The five binding-runner commands passed: Go binding/C lifecycle tests under the
race detector, installed C ABI and compiled C example outside the checkout,
Rust formatting/strict Clippy, Rust client unit checks, and the real TLS test
invoked explicitly (not skipped). The complete native regression had 152 passing
tests, zero failures and four optional snapshot cross-runtime tests skipped; the
machine record lists their exact names. Two skipped checks were then executed
explicitly: `TestSnapshotRustAdmission` and
`TestSnapshotNativeAndRemoteConsumers` both passed under the race detector,
covering existing Rust appraisal/admission through native ABI 3 and HTTPS/mTLS.
Five portable core tests, CLI build, 23 Python packaging tests (CPython 3.15.2)
and the focused Rust appraisal checks above passed at initial code source
`8a12642c58e49c66173c3665335f29a38d99c722`. They remain separately identified as
reused validation for unchanged components. The complete native and binding
qualifiers were rerun at the clean revision named above after review fixes;
no earlier SDK/hardware report is substituted for those executions.

The installed C host needs no appraiser runtime initialization, TEE report,
CoRIM, private signing key, worker executable or verifier daemon. It preserves
the independent Python/Ed25519 historical vector and exact prepare bytes,
checks failure output ownership and exercises concurrent native calls. The Rust
consumer delegates to the same C ABI and uses five actual TLS 1.3 connections
with one reused server certificate. Two approvals permit protected marker bytes;
cross-connection replay, a signed rejection, expiration and cancelled late
completion cannot permit them. Wrong key/signature/profile retain distinct
native failure categories. Native resource/lifecycle regressions cover
configuration/state/evidence bounds, malformed and lossy encodings, immutable
selection, concurrency and close/drain through output publication.

Pre-publication review corrected required-field/null-octet handling, exact
Unicode origin handling and close-versus-output-publication lifetime. The final
checks above ran after those corrections. Subsequent review strengthened the
close-drain regression and compared the entire C example prepare result against
the independent vector. Controlled early-close and null-state mutations both
failed the strengthened assertions. The authoring subprocess audit records fixed
argv with no shell or remote input; CI explicitly installs the pinned toolchain
format/lint components. The native/binding qualifiers were rerun after these
changes. The [contract and reuse decision](../protocols/session-binding.md)
state the actual guarantee and why standalone session verification stays outside
Veraison's attestation-scheme/store/policy/EAR pipeline.

Limits: peers/keys are synthetic; no TEE key or endpoint provenance, production
workload TLS composition, deployment or browser qualification is claimed.
These checks do not qualify the unfinished GA4GH SDK adapter migration or its
complete Rust/CLI/Python transport suite. That work remains
[SDK #390](https://github.com/ga4gh/ga4gh-sdk/issues/390), coordinated with
[Confido #25](https://github.com/jandigitrust/confido/issues/25). The two archived Genoa hardware
consumer cases were not run locally here. Existing snapshot semantics are retained
by the native regression, focused Rust native/mTLS checks and portable core
checks; the existing CI snapshot job remains configured for its complete consumer
paths.
