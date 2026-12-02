# Confido

Confido appraises confidential-computing evidence through Veraison and returns
the original signed EAR. Relying parties authenticate the signature and check it
against their own challenge, request, policy selection and time window.

| Component | Responsibility |
| --- | --- |
| `hosted/veraison` | SNP, HCL, TPM and IMA verification, CoRIM references, OPA appraisal and EAR signing |
| `verifier` (Rust crate `confido`) | Typed context selection, bounded wire adaptation, retained expectation and EAR admission |
| `client` and `cli` | Producer collection, C ABI and HTTPS adapters, local attempt and file handling |
| `sdk/python` | Python collection and native/service appraisal through the same result contract |
| `sdk/javascript` and `extension` | JavaScript collection and service appraisal, WASM admission, explicit extension UI selection |

| Context | Required measurement proposition | Consumers |
| --- | --- | --- |
| `attested-snapshot/1` | Enrolled PCR10 and canonical log digest for the original synthetic profile | Rust/CLI, Python, WASM/JS, extension |
| `attested-snapshot/2` | Enrolled PCR10, SHA-256 boot aggregate and exact ordered JAN manifest | Same snapshot APIs |
| `attested-snapshot/3` | All /2 checks, complete ima-ng content replay to PCR10 and SNP/VCEK HWID/TCB correspondence | Same snapshot APIs |
| `snp-platform-challenge/1` | Standalone SNP report with an independent 64-byte challenge | Go, C ABI and request-v3 service |

The qualified hardware is one JAN Azure Genoa stage. The service is experimental.
Browser mTLS deployment, hardware AK residency, workload TLS binding and workload
authorization are outside its qualification.

[SDK examples](docs/protocols/snapshot-sdk.md) · [Native contract](docs/architecture.md) · [Build and test](BUILDING.md) · [Qualification records](docs/README.md)
