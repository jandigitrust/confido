# SNP platform policy for strict snapshots

`attested-snapshot/4` uses `azure-hcl-rsa-sha256-ima-replay-tcb/4`, admission
schema 5 and the fixed `snapshot-baseline/4` model. It retains the
[strict snapshot](strict-snapshot.md) cryptographic correspondence, boot
aggregate, exact manifest and complete PCR10 replay requirements. It adds
independently configured platform policy. Existing `/3` behavior and its
policy digests remain unchanged.

## Admission

Supply an independently approved unsigned CoRIM and all model requirements to
the Go engine, native C ABI or service configuration. For example, the following
configuration uses deliberately small synthetic test-domain floors. Replace the
CoRIM and requirements with independently approved values for the selected
processor and deployment before use.

```json
{
  "schema_version": 5,
  "corim": "<base64 approved unsigned CoRIM>",
  "model": {
    "id": "snapshot-baseline/4",
    "minimum_guest_svn": 0,
    "platform": {
      "update_policy": "committed-only",
      "minimum_current_tcb": [4, 0, 0, 0],
      "minimum_committed_tcb": [4, 0, 0, 0],
      "minimum_launch_tcb": [1, 0, 0, 0],
      "required_current_mitigations": [],
      "required_launch_mitigations": []
    }
  }
}
```

All platform fields are required. TCB arrays contain exactly four integers in
`[bootloader, TEE, SNP, microcode]` order, each 0–255. Comparison is componentwise:
a higher microcode component cannot compensate for a lower SNP component.
Explicit zero floors are permitted. Missing/null fields, null array elements,
unknown members, malformed tuples and unsupported modes fail admission.

| Parameter | Meaning |
| --- | --- |
| `update_policy: committed-only` | Current and committed TCBs, firmware API versions and builds must match |
| `update_policy: allow-provisional` | Permit the maintained validator's monotonic provisional-update relationship; committed may be lower than current |
| `minimum_current_tcb` | Minimum current TCB in the authenticated report |
| `minimum_committed_tcb` | Minimum committed TCB in the authenticated report |
| `minimum_launch_tcb` | Minimum launch TCB recorded by SNP |
| `required_current_mitigations` | Required enabled mitigation bit indices in the current vector |
| `required_launch_mitigations` | Required enabled mitigation bit indices in the launch vector |

The reported-TCB floor remains in approved CoMID key 647, using the existing
native SNP matcher. The minimum Guest SVN is separate from CPU/firmware TCB
components. None of these minima is initialized from the attester's values.
Selecting `allow-provisional` does not bypass any floor, signature, VCEK/HWID
correspondence, quote or replay requirement.

Mitigation lists contain unique integers 0–63. Empty lists impose no mitigation
requirement. SNP report v5 supplies the two vectors; v2 does not supply supported
mitigation facts. Requiring any mitigation with a v2 report yields a signed
negative result. Bit indices are used instead of uint64 JSON masks so bit 63
survives OPA and JavaScript numeric handling exactly. Select the required bits
from the applicable vendor guidance for the enrolled platform.

## Reference and result identities

The composite reference profile is
`tag:github.com,2026:jandigitrust/confido/attested-snapshot/4`. Its CoMID selectors
and keys are the same as `/3`: approved AMD root, launch instance and key 641,
reported-TCB floor at key 647, enrolled PCR10/log digests at 10/11 and the exact
manifest at 12. Profile admission applies the same ambiguity and validity checks.
Previously approved stock-profile envelopes remain subject to explicit local
admission and these composite checks; a registry cannot authorize them itself.

`material_sha256` binds the exact approved CoRIM, including its reported-TCB
floor. `model_sha256` binds the entire rendered fixed Rego module, including
minimum Guest SVN and every platform parameter. The signed native association
binds both digests and the explicit context/profile to the original request and
evidence bytes. Replacing a policy needs a new engine and a newly retained
caller expectation. There is no request-time policy override or weaker fallback.

After original SNP signature, VCEK correspondence and TPM quote authentication,
`confido_authenticated_v1.platform` exposes current, committed, reported and
launch TCB arrays, `firmware_committed`, `mitigation_vectors_available`,
`current_mitigations` and `launch_mitigations`. Failed cryptographic prerequisites
do not emit these facts. OPA can return a signed negative platform decision with
authenticated observations intact. Its policy claims identify the selected
model, minimum Guest SVN and platform requirements. Replay and reference
requirements remain necessary for an affirming result.

## Callers and limits

Use `SnapshotContext::Platform` in Rust or `attested-snapshot/4` in the CLI,
Python and JavaScript SDKs. The producer remains Evidence wire-v1; request schema
4, C ABI 3 and `/v4/appraise` remain unchanged. The matching SDK must be rebuilt
to recognize the new context. Older SDKs reject it rather than selecting `/3`.
[Snapshot invocation examples](snapshot-sdk.md).

Go callers use `PlatformConfiguration` and `PlatformModelConfiguration` for
schema 5. Existing `Configuration` and `Model` retain their field counts and
positional-literal compatibility. Rust callers with exhaustive `SnapshotContext`
matches must handle the new `Platform` variant. Existing JSON admissions,
C ABI 3 calls and `/3` policy-source digests remain valid.

These rules evaluate the authenticated report, not host state measured anew for
every quote challenge. No revocation, protected-AK residency, workload TLS
ownership or production security baseline is added. An integration policy that
accepts older versions is not evidence that those versions include vendor
security fixes. Guest image rebuilds do not update or commit host firmware.

Protocol references: [AMD ABI, TCB/update/report semantics](https://docs.amd.com/api/khub/documents/NJQrpYY7KZGtlxDEdBGtzA/content),
[pinned SNP validator](https://github.com/google/go-sev-guest/blob/af1c107a648f47253da23a9de7a7c82ec073cfdb/validate/validate.go#L419).
