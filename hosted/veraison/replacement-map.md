# Native replacement map

Historical record for the standalone SNP migration at
`4d04536d4e9961f18c6f3e140c70eef4b9649e3f`. Its unsupported composite contexts
and surviving portable consumers describe that increment. The current
[snapshot replacement map](snapshot-replacement-map.md) and
[contract](README.md) supersede those statements for SDK 0.3.

Starting snapshot: e09e4947c931ee77d626de3a897bf0df097e7670.
Veraison pin: 9648cd9649df6283ad7eba3fbde11960620d2aac.
Supported context for this increment: `snp-platform-challenge/1`, TSM JSON carrying
an original SNP report and certificate table; all 64 report_data bytes are an
independently admitted caller challenge. Clock authority is the verifier's current
clock. The HCL metadata commitment is not this challenge profile.

| Obligation | Actual replacement / contract | Authority and disposition | Removed code / acceptance |
| --- | --- | --- | --- |
| SNP signatures and chain | Complete built-in `scheme/sevsnp.Implementation.ValidateEvidenceIntegrity` -> maintained upstream dependency `go-sev-guest/verify.SnpAttestation`, original TSM OutBlob/AuxBlob | Admitted CoMID ARK key equality plus upstream AMD roots; implemented; no fetching/revocation, current clock only | Rust stage ABI/handles removed; recorded positive, bad signature, wrong nonce and wrong-anchor tests |
| Report/certificate correspondence | Stock signing-key and certificate product checks only | Partial: no independent ChipID/HWID or ReportedTCB/VCEK-extension equality; no full device-identity claim | Custom legacy correspondence code removed; limitation established by source inspection, no correspondence-test claim |
| HCL -> AK | No full SNP-scheme nonce contract for Azure HCL | Unsupported in this context; no report_data-as-expected-nonce adapter | No HCL Rust stage; full HCL requests rejected |
| TPM quote/context | `tpm-enacttrust.Token` accepts ECDSA/SHA256 and its own envelope, not HCL RSA | Deferred/unsupported, not fabricated or relabelled | No quote Rust stage; manifest and unsupported-context test |
| PCR/IMA | Stock SNP reference matcher covers SNP CoMID measurements, not IMA | Unsupported/deferred; no measured workload claim | No IMA Rust stage; native scope test |
| Material | `corim.UnmarshalAndValidateUnsignedCorimFromCBOR` (registered SNP profile validators), fresh `corim-store.NewStore`, real `GetActiveKeyTriples` / `GetActiveValueTriples` | Immutable operator-approved unsigned CoRIM only; independently owned store per engine; insertion does not verify publisher | Empty random triples and byte sidecars removed; native selector/query and isolation tests |
| Policy | Real `PolicyManager.Evaluate` -> `Agent.Evaluate` -> `OPA.Evaluate`, pinned v0 preamble/outcome | Fixed admitted model and bounded minimum Guest SVN; authenticated VMPL/debug/migration facts; mandatory active-policy gate | Empty policy store/Rust decision removed; Rego rejection and missing-policy tests |
| Result | Actual VTS finalizer and signer, original signed EAR | Native hardware/runtime/configuration vector; signed context/request/material/model associations | Legacy payload carrier/reconstruction removed; signature, association and failure tests |
| Caller context | Independent 64-byte nonce in VTS Evidence.Nonce | SNP challenge only; no workload TLS, AK, quote or freshness/reuse guarantee | Legacy evaluation time/nonce envelope replaced with versioned v3 API |

Fresh scheme constructors/wrappers and separately initialized stores avoid the
shared singleton plugin registry in builtin/plugins.go. A small static manager
adapts these public instances to VTS. VTS's linear lifecycle is unchanged.

The fact projection in `scopedScheme.AppraiseClaims` is a Confido extension,
not cryptography: after successful stock integrity, it exposes Guest SVN, VMPL,
debug and migration from the same signed report to the fixed OPA input. The
admission guard requires the exact SNP profile, anchors, references, and key-641
launch digests; the public upstream validator alone does not require that final
baseline. Provenance annotations and post-signature association checks implement
the new request contract, not an alternate verdict. Neither the material store
nor policy accepts per-request authority changes.

The TPM decision follows source inspection of
`scheme/tpm-enacttrust/{scheme,token}.go`: the built-in token verifies ECDSA/SHA256,
not the RSA PKCS#1/SHA256 HCL quote or its signed snapshot transcript. No producer
conversion, globally trusted evidence AK, generic IMA replay or composite VTS
handler is introduced. `unsupported_profile` is the acceptance outcome for those
contexts. Existing portable implementations remain explicit separate artifacts.
