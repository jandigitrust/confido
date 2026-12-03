# JAN replay and VCEK correspondence

The separate [platform-policy context `/4`](platform-policy.md) retains replay
and correspondence while making update acceptance and platform thresholds
explicit. The `/3` requirements below remain unchanged.

`attested-snapshot/3` requires `azure-hcl-rsa-sha256-ima-replay-vcek/3`,
configuration schema 4 and `snapshot-baseline/3`. The caller freezes these choices
through the SDK. Native request-v4, wire-v1, CoRIM material and C ABI 3 are shared
with the measured profile. The executable policy digest differs. Every affirming
strict EAR requires the measured profile's boot aggregate, exact ordered manifest,
enrolled log digest and PCR10, and both additional prerequisites below.

## PCR10

The selected JAN producer emits printable ASCII tokens from the kernel's ASCII log,
including a basename, filename hint, template, file digest and displayed SHA-1.
The adapter bounds the request, accepts 1–4096 records, checks every selected event
and preserves order and multiplicity. For this producer and kernel, the authenticated
wire fields reconstruct the complete `ima-ng` template data on little-endian x86.

```text
d = "sha256:" || NUL || 32 raw file-digest bytes
n = filename_hint ASCII bytes || NUL
template_data = LE32(len(d)) || d || LE32(len(n)) || n
display = SHA1(template_data)
event = SHA256(template_data)
PCR10[i+1] = SHA256(PCR10[i] || event)
```

The permitted initial value is 32 zero bytes on a cold boot with no preceding
PCR10 extensions. There is no prefix search, sorting, deduplication, carry-over
or kexec recovery. Only the complete sequence matching the original RSA quote can
affirm. The displayed value must agree for every entry. An all-zero violation
marker, unsupported template/bank, missing content or ambiguous name fails.
JAN tokenization loses arbitrary whitespace and filename encodings. The profile
requires a printable nonempty filename token and matching basename, and checks
the reconstructed bytes against both hashes. Other kernels and producers require
their own qualification. Collection races that produce inconsistent snapshots fail.

The signed replay facts include bank, method, initial-state assumption, processed
count, result and final comparison. Individual file contents and pathnames are
excluded from these diagnostics. The independent binary-log check compares JAN
field bytes directly to length-delimited kernel records. It prints only count and
input hashes. The static reference vector independently checks lengths, terminators,
both digests and the first extend. [JAN producer](https://github.com/jandigitrust/attestor/tree/75b1dd755ed5c18e7ddebb7915da09d43ce2a94b) · [template fields](https://github.com/torvalds/linux/blob/v6.8/security/integrity/ima/ima_template_lib.c) · [field hashing](https://github.com/torvalds/linux/blob/v6.8/security/integrity/ima/ima_crypto.c) · [queue and violations](https://github.com/torvalds/linux/blob/v6.8/security/integrity/ima/ima_queue.c)

## VCEK

The admitted ARK authorizes the ASK. Veraison's selected go-sev-guest verifier
checks the VCEK path and signed SNP projection. The same VCEK verifies the original
signed report bytes. Strict mode accepts VCEK signer info 0, known Milan/Genoa
product rules, KDS certificate structure version zero and the maintained parser's
required, uniquely encoded AMD extensions. The report's 64-byte ChipID must be
nonzero and match the authenticated HWID. VLEK and masked modes cannot affirm.

`validate.SnpAttestation` compares the individual ReportedTCB components to the
certified components and requires each certified component to be at most CurrentTCB.
Provisional firmware is disabled. CommittedTCB must match CurrentTCB, as must the
committed/current firmware build and API version. LaunchTCB is a separate historical
value with zero minimum in this model. Guest policy permits SMT, requires VMPL0
and prohibits debug, migration-agent and CXL allowances. CoMID key 647 independently
selects the minimum reported TCB components under the native SNP matcher.
No evidence fields initialize that floor. [Pinned validator](https://github.com/google/go-sev-guest/blob/af1c107a648f47253da23a9de7a7c82ec073cfdb/validate/validate.go) · [AMD extension decoder](https://github.com/google/go-sev-guest/blob/af1c107a648f47253da23a9de7a7c82ec073cfdb/kds/kds.go)

## Result and scope

Malformed or mismatched authenticated-platform inputs yield a signed negative EAR
without correspondence success facts. A supported snapshot with a replay mismatch
reaches OPA with a negative replay fact. Unknown contexts and unapproved selections
fail invocation. Invalid signatures, unrelated results or expired local attempts
fail relying-party admission. An archived quote retains its original challenge
even when the service signs a new EAR today.

The verifier uses its current clock and supplied offline collateral. Revocation,
protected AK creation/residency, workload TLS session binding, measurement of all
activity, current file contents, application/model/GPU coverage and production
deployment remain outside the qualified proposition. Firmware, the HCL metadata
creator, kernel measurement policy and the operator's reference authority are
trust assumptions. [Protected AK proposal](../proposals/protected-ak-design.md) · [workload TLS proposal](../proposals/workload-tls-design.md)
