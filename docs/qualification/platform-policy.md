# Platform-policy qualification

Local qualification on 2026-12-03 covers Linux x86_64/glibc with Go 1.26.11,
Rust 1.98.0, CPython 3.15.2 and Node 24.12.0. All new platform evidence belongs
to an explicitly generated synthetic AMD trust domain. No live platform
baseline, vendor mitigation completeness or deployed browser TLS was qualified.

## Results

`scripts/check_snapshot.py` completed successfully: 196 Go test/subtest records
passed under `-race`, no failures. The two opt-in live Genoa cases were skipped.
The runner built the native executable/library, installed the Python wheel
outside the source checkout, compiled WASM, and tested Rust/Python native and
mTLS invocation plus JavaScript/WASM admission of original Go EAR.

The `/4` consumer case permits a provisional update and requires mitigation
bits 63 and 6. Applicable negative results retain their native outcome; results
from `/1`, `/2` and `/3` cannot satisfy the `/4` expectation. The input wire,
request-v4 and C ABI 3 are unchanged.

New native cases cover committed/provisional decisions, firmware builds,
componentwise current/committed/launch/reported minima, high mitigation bits,
missing/unavailable mitigations, bad SNP/TPM signatures, VCEK HWID/TCB mismatches,
and replay failure despite self-matching enrolled references. Admission cases
reject missing/null/malformed requirements. Changing any platform parameter
changes the policy digest; concurrent engines preserve distinct decisions and
signed identities. Existing `/3` provisional rejection and fixed model digests
remain covered. Legacy Go positional admission literals retain their original
field counts and JSON encoding.

Additional checks passed: five Rust core tests, the Rust client unit test,
23 Python repository tests, six installed-wheel tests, Rust format/Clippy with
warnings denied, JSON Schema validity and admission shape negatives, and the
Chromium extension build. The browser deployment boundary remains unqualified.

## Tested identities

The native runner computes these fingerprints using
`scripts/check_native.py`; Rust/consumer fingerprints use
`scripts/source_fingerprint.py`. Qualification documents are not runtime inputs.

| Input scope | SHA-256 |
| --- | --- |
| Native runtime | `2e0470d06e0ace5d1f1540b75afe5e83f69d3335ba2bcb1f75abd9366571844a` |
| Native harness | `60ee2df19937c59eab4937b2096d0e366e564685c49fabc8cb9fd442c232d52a` |
| Rust core | `794ef5a434a8bc6a288b63bb2428b7b77045b60ea6664510f361849763a02e65` |
| Rust client | `32003949b70b591950407b6a9949f47d9bc15f6746c4c0b6621fd52f30fc199a` |
| CLI | `b84b8a755a55116d4f642357ef9dafc17eac6f30eeb0895ece359118c3def29b` |
| Python | `a5eafc5f744e6be0e74fdba8e2dd7fde36676c6503327e7d1e6060871233c326` |
| WASM | `f020495e82bf3bc0affc7e55cffb5e761931cbe117bfc22b12e13610ae68771e` |

| Native artifact | SHA-256 |
| --- | --- |
| confido-verifier | `fce57f9d9f7bfb15573eacb89f2e5b83e66a9beeb7ad5a2916b2dc934e9326c9` |
| libconfido.so | `891a10098e9cc828008f9ac368a21763ee10b256a037e96d65064a3fb8ddf963` |
| libconfido.h | `3f9e9b603927d56010f8ae4d363c61eaa49d43906abfc06aaaf96549f76226bd` |

Repeat the [supported snapshot checks](../../BUILDING.md) with the matching
toolchain and installed consumers. Live hardware acceptance requires separately
approved roots, references and platform parameters; these synthetic results do
not supply that authority. [Platform policy contract](../protocols/platform-policy.md).
