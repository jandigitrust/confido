# Confido

Confido 0.3 appraises attested snapshots through an in-process Veraison engine
and authenticates its signed EAR at the relying party. The experimental
`attested-snapshot/1` profile joins SNP-v2 platform authentication, HCL AK binding,
RSA/SHA-256 TPM quote, independent challenge and certificate/IMA snapshot binding,
and enrolled PCR10/snapshot references through native CoRIM-store and OPA.

[Native contract, architecture and migration](hosted/veraison/README.md) ·
[Capabilities and gaps](hosted/veraison/capabilities.json) · [Build](BUILDING.md)

| Owner | Active role |
| --- | --- |
| `hosted/veraison` | Evidence appraisal, admitted CoRIM/model, native OPA and signed EAR |
| `verifier` (`confido`) | Original EAR signature/applicability and shared unsigned wire/request data adapter |
| `client` | Explicit collection/backend transport and Rust relying-party result admission |
| `cli` | Collection, current-time native/archive or explicit remote appraisal, result admission |
| `bindings/python` | Native library/service adapters and result admission |
| `bindings/wasm` | Browser service adapter and local EAR admission; no local evidence appraiser |
| `extension` | Explicitly selected service and authenticated EAR display |

Native signed negatives and no-conclusion outcomes remain native results, not
invocation errors or application authorization. No TEE-to-live-TLS ownership,
workload routing, complete IMA replay or model/GPU measurement is established.
The current-time standalone SNP challenge profile remains available in Go/C.

This is a breaking SDK version. The old full Rust evidence appraiser, result-v2
reconstruction, browser-local appraisal and signed session fixture are retired.
Old releases remain in Git history. Active errors never select a legacy fallback.
The strengthened context `attested-snapshot/2` adds the Linux SHA-256 boot aggregate and exact ordered IMA baseline comparison. Recorded and freshly collected JAN Genoa evidence passed through both native consumer routes. [Qualification and reproduction](hosted/veraison/genoa-qualification.md)
