# Native stages acceptance — 2026-12-01

Reviewed predecessor: `c1328ddbdbb327f03a29f5a08f0c2048df26e941`.
The initial branch head matched that snapshot, with no subsequent local work.
The [machine report](acceptance-native-2026-12-01.json) records the final source
fingerprint, baseline/Veraison revisions, toolchains, passing test names and
produced executable/library/header SHA-256 values. Its fingerprint covers host,
Rust core/native code, lockfiles, oracle harness and build helpers; documentation
and this acceptance record are excluded.

Executed on Linux x86_64 using Rust 1.98.0, Go 1.26.11 and CPython 3.15.2:

| Executed check | Result |
| --- | --- |
| `check.py` with race detector | 18 top-level tests passed, no failures; includes 35 independent pre-migration comparison cases |
| Complete result or invocation-category comparison | All 35 cases identical, including exact-byte hashes, ordered/skipped checks, malformed/incomplete material, policy/context mismatches and negatives |
| Actual VTS hooks and selected material | Real untrusted evidence claims observed; chain/VCEK/policy/reference extensions independently substituted and rejected; normal integrity/appraisal hooks completed |
| Stage dependencies and native failures | Quote/appraisal before prerequisites and invalid native handles rejected as internal failures |
| Concurrent requests | Different policy/material requests remained isolated under the race detector |
| EAR/finalization | Signing failure, invalid signature, missing/modified payload, wrong association and handled VTS bad evidence returned invocation failures |
| Executable installation | Built and run outside checkout with no worker executable on PATH; verified mutual TLS appraisal and clean SIGTERM shutdown |
| Shared library installation | Built `c-shared` library loaded by an independent ctypes host with no executable PATH; ABI version, positive/negative results, concurrent calls, error categories and closed-handle failure checked |
| Native archive identity | Linked fingerprint matched the actual Rust archive, guarding against stale cgo build-cache reuse |
| Portable Rust | 29 unit tests, 11 session-binding tests and one doctest passed |
| Native client/CLI | Four client tests, CLI build and portable dependency guard passed |
| Installed Python wheel | Rebuilt wheel; 11 verifier, 19 client/console and 29 helper tests passed |
| Browser SDK | Rebuilt Chromium/Firefox packages; Python/CLI/WASM parity, signed invocation checks and Chromium installed MV3/CSP/replay/asset-identity checks passed |
| Artifact build | `build.py` produced executable, shared library and generated public C header; `ldd` showed system libm, libgcc_s, libc and the dynamic loader, with no Rust worker/shared-runtime dependency |

The final hosted command was:

```sh
python3 hosted/veraison/check.py --report /mnt/workspace/notes/confido/issue-19-native-stages.json
python3 hosted/veraison/build.py
```

Static inspection additionally traced the pinned VTS execution order, the absence
of a production whole-verifier call, private Rust facts/phase enforcement, C buffer
ownership and unwind containment. A panic was not fault-injected. No hardware TEE,
live registry/KDS, production deployment, other OS/libc platform or remote CI was
tested. Fixtures remain synthetic. Native cancellation is checked between stages;
it does not preempt an in-progress primitive. The C embedding is synchronous and
its Go runtime cannot be unloaded. The platform-policy gate remains inside the
integrity hook to preserve baseline early exits within upstream's linear lifecycle.

The complete change was reviewed against the predecessor after verification;
no blocking local finding remained. See the [architecture and API guide](README.md)
for the hook mapping, material extensions and deployment/runtime constraints.
