> These are historical 0.2 serialized shapes, retained for saved records.
> Confido 0.3 uses [native request-v4 and signed EAR](../hosted/veraison/README.md).
> No current adapter reconstructs result-v2 or provides historical replay.

# Confido JSON contracts

This directory contains JSON Schema Draft 2020-12 descriptions of the Confido
verifier and caller-held evidence records. The schemas describe serialized shapes; the
portable verifier still performs its own bounded parsing, cryptographic checks,
policy checks, and exact-byte comparisons.

| Schema | Record and owner |
| --- | --- |
| [verifier-policy-v2.json](verifier-policy-v2.json) | Caller-approved AMD platform constraints and an immutable reference pin. Confido consumes these policy bytes; a registry response cannot select trust anchors. |
| [verifier-configuration-v1.json](verifier-configuration-v1.json) | Caller-approved reusable policy/material for `PreparedVerifier`, without report or expected context. Construction is not an appraisal or trust approval. |
| [verification-input-v2.json](verification-input-v2.json) | Optional serialized envelope for the evidence bytes, policy bytes, expected nonce, and evaluation time supplied to verification. The Rust and Python APIs also accept these arguments directly. |
| [verification-result-v2.json](verification-result-v2.json) | Evidence-only verdict, ordered checks, confirmed claims, bindings, and coverage. It does not grant application access or authenticate the observed TLS peer. |
| [verification-archive-v2.json](verification-archive-v2.json) | Caller-held evidence inputs and context, with an optional saved result. A saved result is historical data; replay must run the verifier again. |

The cooperating [Confidential AI example](https://github.com/genxnetwork/confidential-ai-example)
owns its application policy and decision schemas. Confido does not select an
HTTPS origin or issue an application admission decision.

The experimental Rust-only signed session-binding fixture has a separate
[wire and adapter contract](../docs/session-binding.md). It does not use these
SNP invocation/result/archive schemas or extend their assurance scope.

The experimental [native Veraison API](../hosted/veraison/README.md#native-api-and-migration)
has its own request-v3/admission-v1 contract and returns signed native EAR. Its
`snp-platform-challenge/1` context is separate from the portable HCL profile and
the result-v2 schema in this catalog. See its [capability manifest](../hosted/veraison/capabilities.json)
for supported links and gaps; portable package versions do not select this API.

## Version and trust boundaries

Package versions are recorded in the owning Cargo manifests and the
[Python package metadata](../bindings/python/pyproject.toml). These records use
`schema_version: 2`; the supported evidence profile is
`azure-snp-vtpm-ima/1`, with wire/binding version **1** and verifier pipeline
revision **2**. Those numbers describe different contracts and need not move
together.
See the [0.2 migration guide](../docs/migration-0.2.md) for the API transition.

The verifier receives exact report, AMD chain, VCEK, reference, and policy
bytes. Base64 in an input or archive is only a JSON representation of those
bytes. The caller supplies the expected nonce and evaluation time; a live caller
also owns challenge generation, deadlines, and reuse prevention. An archive
does not recreate a live session. Reference publication and publisher approval
are separate from evidence verification.

The portable `VerificationRequest::from_json` decoder and `verify_request_json`
entry point implement the invocation envelope. They bound the envelope and each
decoded field, preserve inner bytes and reject unsupported schemas. Archives
retain a separate caller-owned decoder. See the
[invocation reference](../docs/verifier-invocation.md) for typed errors,
support metadata, exact limits and binding migration.

JSON Schema keywords such as `description`, `format`, and `contentEncoding`
help document data but do not by themselves establish HTTPS validity, decode
and appraise evidence, verify a publisher, or enforce application admission.
Consumers must use the relevant runtime checks. Keep raw archives private:
they contain full evidence and may expose hardware or deployment identifiers.

The `ima_reference` check can include optional `ima_matches` booleans, one per
received IMA entry in collector order. The verifier emits them only after
authenticating the pinned reference. They describe individual comparisons, not
overall evidence success; count differences and later checks may still fail.
Older results omit this field. Presentation must not reconstruct it by comparing
untrusted report and reference bytes.

The archive embeds a copy of the result schema so it remains independently
validatable. Changes to [verification-result-v2.json](verification-result-v2.json)
must be reviewed against the `verification` property in
[verification-archive-v2.json](verification-archive-v2.json).
