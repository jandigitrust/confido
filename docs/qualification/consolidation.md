# Veraison core acceptance

Qualified executable source `a80e77bdf3ea9028a9e7f43b344157faf99b3ef4` on Linux x86_64/glibc, 2026-12-02. Both distributed Go binaries embed this Git revision with `vcs.modified=false`. The [machine results](consolidation.json) identify the harness, contract and policy inputs, commands, signed-result digests and every review finding. The [release manifest](release-manifest.json) binds the native artifacts, CLI, installed wheel, JS/WASM, unsigned browser packages and native notices. The reviewed historical reports retain their original bytes.

| Context on JAN/Genoa | Archived evidence | Fresh caller challenge | Authenticated measurements |
| --- | --- | --- | --- |
| attested-snapshot/2 | Affirming via C and mTLS | Affirming via C and mTLS | 45 ordered entries, matching boot aggregate, exact manifest and enrolled PCR10 |
| attested-snapshot/3 | Affirming via C and mTLS | Affirming via C and mTLS | Same 45 entries, all reconstructed and replayed to PCR10, VCEK HWID and reported TCB correspondence |

Each fresh attempt used an isolated loopback JAN listener, a new certificate and independent 32-byte challenge within its retained 120-second window. The separate verifier HTTP facade used real mTLS. Rust, the installed CPython wheel and compiled WASM independently admitted original Go EARs. A changed approved PCR10 reference reached OPA after evidence authentication and produced a signed contraindicated EAR. Wrong selections, weakened contexts, invalid JWS signatures, expired expectations and mixing a recorded certificate with a fresh quote exercised separate rejection paths.

| Boundary | Executed checks |
| --- | --- |
| Engine and service | Whole Go module under the race detector. Concurrency and isolation, CoRIM admission, exact active policy, OPA and signer failures, relative deadline/cancel, closed handles, real installed service and C library |
| Embedded VTS | Both outcomes of the signed SNP test passed with all bind calls denied. No INET or UNIX socket bind attempted. The pinned VTS constructor and logger additions are identified in the release inputs |
| Contracts and SDKs | Eight draft-2020-12 schemas with golden examples. Rust checked all four native tiers, registered vector types and selection/time binding. Installed Python and compiled WASM exercised native Go results and typed failures |
| Packaging | Linux wheel workflow commands and external install, second byte-identical wheel, resolved dependency notices and release-gate checks. Unpacked Chromium, Firefox and Safari assets checked against their runtime manifests |

Native ABI 3 supports synchronous cancellation and shared capacity bounds. A verifier deployment serves one immutable offline selection. One Genoa environment and the Linux CPython 3.15 wheel were tested. Browser packaging and compiled-WASM/Node mTLS tests do not establish deployment behavior on a real browser or a macOS native verifier. AK creation/residency, workload TLS ownership, revocation and material withdrawal, broader software/GPU coverage and layered models remain separately scoped. [Architecture](../architecture.md) · [Capability and assumption catalog](../../contracts/capabilities.json)
