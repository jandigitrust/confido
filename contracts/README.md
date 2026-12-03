# Contract catalog

The `session_binding` catalog record independently describes the supported
[TLS session-binding library](../docs/protocols/session-binding.md), its binding
C ABI 1, bounds and error namespace. It is not an evidence-appraisal context and
does not alter the appraisal ABI 3 error ordering or imply TEE key provenance.

[capabilities.json](capabilities.json) owns configuration, evidence, fixed model, producer and result compatibility. Each context lists the providers an operator may require at admission. A required unknown or unavailable provider produces `unsupported_provider`. Each selection is immutable for its lifetime.

[JSON Schemas](schemas/) describe the public envelopes. The matching [examples](examples/) illustrate serialization. The standalone admission example contains the public upstream test CoRIM. The snapshot request contains synthetic placeholder cryptographic fields. Its expectation binds that exact example file, including its final newline. Examples confer no authority. All envelope names are case-sensitive, with unique members at every depth. The service accepts UTF-8 JSON up to 16 MiB. Defined request, snapshot and configuration object members are closed. Signed upstream EAR annotations may carry extensions. The consumer validates its known generation and preserves the original JWT and claims.

| Identity | Bytes |
| --- | --- |
| request_sha256 | Entire original request body, including whitespace |
| evidence_sha256 | Original JSON value of the evidence member, from its first through last token byte |
| material_sha256 | Exact admitted unsigned CoRIM CBOR bytes, before insertion |
| model_sha256 | Exact UTF-8 embedded Rego module after rendering the unsigned decimal minimum Guest SVN and, for `/4`, every platform parameter, including final LF |

Fields named `*_sha256` in the request and EAR association contain lowercase hex. Request binary members use standard padded base64. EAR and expectation nonce use padded base64url. The trusted raw 32-byte Ed25519 verifier key is a separate required argument to result admission and belongs to the same local attempt. Verify the JWS over its original signing input before parsing claims. Retain the signed native tier and vector independently of application authorization.

The OPA backend runs Rego v0 with the pinned Veraison `policy/opa.rego` preamble, package `policy`, query `outcome`. The release manifest binds the preamble, templates, Go/OPA dependencies and catalog interpretation separately from the historical policy-source hash. The model ID and context select fixed providers and facts. Future layered models need a separate resolution and identity contract.

`attested-snapshot/4` selects admission schema 5, `snapshot-baseline/4` and
`azure-hcl-rsa-sha256-ima-replay-tcb/4`. Its required `model.platform` fields set
current/committed/launch TCB floors, update acceptance and mitigation bit sets.
The reported floor remains at CoMID key 647. The snapshot wire and request-v4
do not change. [Complete configuration and result facts](../docs/protocols/platform-policy.md).

## Azure HCL reference profile

Handler identity is `confido/<context>`, evidence media type is `application/vnd.confido.attested-snapshot-v1+json` and EAR child is `SEVSNP`. The handler delegates SNP claim extraction, platform selectors and reference appraisal to the pinned stock scheme. The private reference profile is `tag:github.com,2026:jandigitrust/confido/<context>`. Its handler declares `application/rim+cbor; profile="<reference-profile>"`. Local operator admission also recognizes previously approved stock-profile envelopes and applies the same composite checks without rewriting the CBOR.

Both reference classes carry the same 48-byte launch instance. Platform OID is `1.3.6.1.4.1.3704.3.1`, snapshot OID is `1.3.6.1.4.1.57264.1.19.1`. Each launch needs a platform reference carrying key 641 (the 48-byte SHA-384 launch measurement) and exactly one snapshot triple. Each measured/strict platform alternative must carry key 647 as an accepted SVN for the component-wise minimum reported TCB. A snapshot may omit duplicate platform fields. Integer keys 10 and 11 each contain exactly one SHA-256 digest, enrolled PCR10 and canonical log respectively. Measured and strict material also requires unmasked raw key 12, the exact ordered manifest whose SHA-256 equals key 11. Repeated keys, conflicting duplicated platform fields, unsupported algorithms and inconsistent manifests fail admission. The snapshot-reference schema describes a JSON diagnostic projection. The provisioned wire format is CoRIM/CoMID CBOR.

Canonical log bytes are a compact JSON array in input order. Entry field order is `name,PCR,template_hash,ima_template,filedata_alg,filedata_hash,filename_hint`. Strings contain printable ASCII, with JSON quote/backslash escaping and HTML escaping disabled. There is no final newline. The supported range is 1–4096 entries, PCR10, ima-ng, SHA-256 file digest, up to 4096 bytes per string. The template hash is 64 hex characters in /1 and 40 in /2, /3 and /4. Binary event reconstruction and PCR extension are specified in the [strict protocol](../docs/protocols/strict-snapshot.md).

An operator approves source, subjects, roots, references, validity and permitted context offline. Upstream current-time store selection enforces validity at lookup. A deployment stores and looks up under `native/SEVSNP`; the stock submission tenant `0` is separate. There is no network provisioning route. Publisher signatures, subject authorization, exact registry pins, withdrawal and currentness require separate authorized admission before introducing such a source. Untrusted evidence cannot install material. Replacing or withdrawing an offline selection requires draining its engine and admitting its replacement.
