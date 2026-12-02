# JAN Genoa measured snapshot qualification, 2026-12-02

The native engine returned an affirming signed EAR for both the archived November 24 hardware response and a new response from an isolated JAN Attestor on the Genoa test VM. Rust admitted each original EAR through both C ABI 2 and the loopback HTTPS service using mTLS. All four results authenticated the quote, matched the computed boot aggregate and matched the same 45 enrolled records in order. The original runs used a synthetic downstream responder. Their SNP and TPM inputs came from hardware.

The fresh capture began at 03:03:06 UTC. Both fresh EARs were issued 17 seconds later, within the caller window.

The [machine record](genoa-qualification.json) gives collection and issue times, private input and binary hashes, admission windows, frozen selections, outcome classifications, test/build source fingerprints and commands. The parent implementation is `a92ce259faee08b4ebb879be26e1f61fb36bc86a`. The complete suite and fresh hardware acceptance ran against clean executable source commit `8f248ca15793aa3ccfcb8114aaeec3e9b2b69144`. The Go executable and library embed that revision with `vcs.modified=false`. Only the Markdown and machine record were added or updated after the final run. The test suite checks its source fingerprints across execution.

## Producer and admitted material

The stage ran kernel `6.8.0-1071-azure-fde` and the same JAN binary identified in the post-split record. Source revisions are Attestor `75b1dd755ed5c18e7ddebb7915da09d43ce2a94b`, Evidence `900d420b0928c4693e1143aa33a33ab670147e3c`, and Azure CVM tooling `9c6bff6c959994da280f8b3b5bad62a1600063d0`. The November direct, review, shared-core and post-split records describe distinct builds and times. Only the pinned positive post-split archive was selected for the new replay. Its independent nonce came from the archived caller context. The historically published acceptance.json hash matched. The SHA-256 of the raw match archive was calculated and pinned during this qualification. The November 23 direct and container acceptance.json hashes were also rechecked against their historical records. The earlier synthetic snapshot suite remains a regression test.

JAN reads the HCL report, parses the IMA list, forms the quote challenge, marshals TPMS_ATTEST and returns the RSASSA signature. It reads the selected PCRs separately and verifies consistency before returning the wire response. The tested bank selects all 24 SHA-256 PCRs. The raw HCL contains an SNP-v5 report at bytes 32..1216. The 32-bit little-endian length at offset 1232 delimits the runtime bytes at 1236. The measured profile accepts only zero padding after this span. It authenticates the original report and its commitment to the exact runtime bytes. The archived envelope contains 431 padding bytes. The unique HCLAkPub RSA JWK supplies the quote key. The VCEK DER and ASK/ARK chain are supplied collateral. The harness encodes them into the AMD GUID table for native verification.

Evidence wire-v1 transports the certificate as PEM bytes and the original quote and PCR values as integer arrays. The adapter extracts certificate DER and preserves the signed quote bytes. Expected extraData is SHA256 of the caller nonce, DER and SHA256 of the canonical ordered IMA JSON concatenated in that order. All three inputs were exercised using the independent JAN producer. The ASCII template hash in this collector's list contains 40 hex characters. File data uses SHA-256. The template hash is a compared manifest field. The selected bank remains SHA-256. [JAN collection](https://github.com/jandigitrust/attestor/blob/75b1dd755ed5c18e7ddebb7915da09d43ce2a94b/server/src/main.rs) · [Evidence wire encoding](https://github.com/teraveri/evidence/blob/900d420b0928c4693e1143aa33a33ab670147e3c/protocol/src/lib.rs)

The historical policy pin authenticates the independent launch measurement, Genoa product, ARK DER hash and four minimum TCB components. Its authority is the operator's Genoa stage enrollment with a one-use GENXT manual publisher. The reference bytes in the archive matched the pinned digest and were checked against the independently retained registry commit. The conversion replaces the structural template's key and measurement triples. The platform class contains launch digest key 641 and component-wise reported TCB floor key 647. The snapshot class uses the same enrolled launch as its instance and includes key 641, SHA-256 PCR10 at key 10, canonical ordered log SHA-256 at key 11 and the canonical manifest itself as unmasked raw bytes at key 12. Each run uses the exact converted CoRIM and fixed Rego hash. No observed PCR or event supplied an enrollment value. [Historical enrollment record](../../docs/revision/acceptance-post-split-genoa-20261124.md)

## Contract and migration

Select configuration schema 3, model `snapshot-baseline/2`, request schema 4, context `attested-snapshot/2` and producer profile `azure-hcl-rsa-sha256-boot-ima/2`. Use `/v4/appraise` on the measured engine. The same endpoint on an engine with the previous configuration rejects this context. Rust retains the selected context from the local request and checks both context and producer profile in the signed association. Existing serialized expectations default to context /1. For wire data use `confido-cli prepare-wire CONTEXT WIRE TABLE NONCE MATERIAL MODEL`, or the Rust `request_for_context` adapter, then the existing prepare/appraise commands. Existing wire conveniences continue to select /1 by default.

| Relationship | Previous behavior | Measured profile and observed evidence | Limit |
| --- | --- | --- | --- |
| SNP/HCL/AK → quote and snapshot | /1 qualified v2 synthetic, exact-length HCL and 64-hex template hash | /2 supports SNP-v2/v5, zero HCL padding and 40-hex template hash. Both Genoa v5 snapshots passed original-byte and quote verification. | Selected VCEK/RSASSA profile, operator authorizes HCL creator. Independent ChipID/HWID and TCB/VCEK-extension correspondence remains a gap. |
| PCR10 and log | Enrolled PCR10 and canonical digest | Both checked in the native store. Altered enrolled PCR10 caused OPA Contraindicated with authentic original evidence and matching boot/IMA. | Enrollment is stage-specific. |
| Boot aggregate | Legacy check, absent in /1 | After quote verification compute SHA256 over the ten concatenated raw 32-byte SHA256 PCRs 0 through 9. Require one boot_aggregate named by both name and filename in the snapshot and admitted manifest, SHA256 file digest equal to the computation. Validly signed changed PCR9 failed this check. | This kernel/algorithm interpretation is pinned to Linux v6.8. SHA1 has different PCR coverage. [Kernel implementation](https://github.com/torvalds/linux/blob/v6.8/security/integrity/ima/ima_crypto.c) |
| IMA count, order and contents | /1 compared a canonical digest | Compare every position and all seven wire fields against key 12. EAR includes observed/expected counts and at most eight zero-based mismatch indices with field names, missing or extra. Correctly signed missing, additional, duplicate, reordered and changed entries failed. | Exact agreement with an admitted list cannot establish system-wide collection completeness. |
| Template replay | Legacy Rust had a limited template-digest replay mode | Enrolled PCR10, canonical hash and explicit entry equality here | No payload reconstruction or causal IMA-to-PCR10 replay. |
| AK authority | HCL commitment to RSA public key | Authenticated HCL key verified both actual TPM quotes | Protected creation, residency and non-exportability need additional authority. [AK design](protected-ak-design.md) |
| Time | Current-clock native validation | Old quote replayed using its retained nonce. New quote used an independent unpredictable nonce and 120-second local attempt. Both used current certificate validation and new EAR issue times. | Archive replay has no new quote freshness. No historical evaluation clock or revocation check. |
| Certificate and connection | Certificate included in quote | Different-session/workload ownership remains outside the measured proposition. Substituting the archived leaf into fresh evidence returned a signed negative. | Verifier API mTLS and workload TLS are separate connections. [Proposed workload protocol](workload-tls-design.md) |
| Browser | Legacy browser-local evidence appraisal retired | Existing service-backed WASM regression exercised by the cross-runtime runner. Hardware consumer was Rust CLI. | Live browser deployment and workload routing remain unqualified. |

For the hardware run the harness generated an independent local verifier key, retained the public key, and passed the original signed EAR through Rust JWS and applicability checks. A new challenge cannot be substituted for the archived one. Mutations of nonce, certificate, log, PCR and signed quote yielded completed Contraindicated EARs. Corrupt signature, wrong selection/context, unrelated challenge and expired relying-party expectations caused result-admission failure. A mismatched request model hash or unsupported invocation context failed before appraisal. The changed-reference case kept the original joins valid and changed only the enrolled PCR10. The exact status of every mutation is recorded in the JSON.

## Reproduction on private inputs

From the Confido checkout, use the toolchains in the [native build guide](README.md). Build the native library and CLI first. Supply absolute paths to the private positive match archive and independently approved verifier-match policy from the historical run. The harness rejects different input identities. Go tests use temporary private files for signer/transport keys. Keep the metadata output on private storage until reviewed.

```sh
python3 hosted/veraison/build.py
cargo build --locked --manifest-path cli/Cargo.toml
export CONFIDO_GENOA_ARCHIVE=/private/recorded/match.json
export CONFIDO_GENOA_POLICY=/private/enrollment/verifier-match.json
export CONFIDO_SNAPSHOT_CLI="$PWD/cli/target/debug/confido-cli"
export CONFIDO_SNAPSHOT_LIBRARY="$PWD/hosted/veraison/.artifacts/native/libconfido.so"
export CONFIDO_GENOA_RECORD=/private/run/outcomes.json
(cd hosted/veraison && go test -race -count=1 -run '^TestGenoaHardware$')
```

For fresh collection start the identified binary on the authorized test VM, using a free loopback port and a new private certificate directory. JAN serves HTTP on loopback. The harness starts the separate verifier HTTPS listener with mTLS. Leave the production listener untouched. Build before generating the challenge so both consumer calls fit inside its attempt window.

```sh
# In a separate terminal, following the Attestor deployment guide
sudo /path/to/attestor-server 127.0.0.1:18001 /private/new-certs sha256 --tls-hostname localhost

# In the Confido checkout with the recorded inputs and env above
python3 scripts/capture_genoa.py /private/new-attempt --port 18001
export CONFIDO_GENOA_WIRE=/private/new-attempt/wire.json
export CONFIDO_GENOA_NONCE=/private/new-attempt/nonce
export CONFIDO_GENOA_STARTED="$(cat /private/new-attempt/started)"
(cd hosted/veraison && go test -race -count=1 -run '^TestGenoaHardware$')
```

Stop the isolated collector after the run. The archive-only mode omits fresh collection. A stale challenge window, changed material pin or missing required artifact fails the selected qualification. The earlier acceptance documents and their private originals remain historical. Independent reproduction, other hosts/firmware, production rollout, application/model/GPU coverage and full trust-model inheritance remain open.
