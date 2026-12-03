# Confido

Confido appraises confidential-computing evidence through Veraison and returns
the original signed EAR. Relying parties authenticate the signature and check it
against their own challenge, request, policy selection and time window.

The [architecture and ownership map](docs/architecture.md) covers the native engine, fixed Rego models, relying-party SDKs and service. The [contract catalog](contracts/README.md) defines supported versions and exact byte identities.

| Context | Required measurement proposition | Consumers |
| --- | --- | --- |
| `attested-snapshot/1` | Enrolled PCR10 and canonical log digest for the original synthetic profile | Rust/CLI, Python, WASM/JS, extension |
| `attested-snapshot/2` | Enrolled PCR10, SHA-256 boot aggregate and exact ordered JAN manifest | Same snapshot APIs |
| `attested-snapshot/3` | All /2 checks, complete ima-ng content replay to PCR10 and SNP/VCEK HWID/TCB correspondence | Same snapshot APIs |
| `attested-snapshot/4` | Strict replay and VCEK correspondence with explicit TCB floors, update policy and required mitigation bits | Same snapshot APIs; [platform policy](docs/protocols/platform-policy.md) |
| `snp-platform-challenge/1` | Standalone SNP report with an independent 64-byte challenge | Go, C ABI and request-v3 service |

The qualified hardware is one JAN Azure Genoa stage. The service is experimental.
Browser mTLS deployment, hardware AK residency, workload TLS binding and workload
authorization are outside its qualification.

[SDK examples](docs/protocols/snapshot-sdk.md) · [Native contract](docs/architecture.md) · [Build and test](BUILDING.md) · [Qualification records](docs/README.md)
