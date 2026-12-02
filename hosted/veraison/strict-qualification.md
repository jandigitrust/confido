# JAN Genoa qualification, 2026-12-02

Tested clean executable source `1be2357040a5cfc80cbc14153c6affe82ee90b8e`,
SDK `0.3.0-alpha.2`. Both Go binaries embed this revision and
`vcs.modified=false`. The subsequent record commit changes reports and documentation.
The machine record contains the binary, wheel, WASM, harness and source fingerprints,
independent selections, input hashes, issue times, negative classifications and checks.
[Machine-readable outcomes](strict-qualification.json)

| Evidence | Requested context | Result |
| --- | --- | --- |
| Original November JAN archive and archived caller nonce | /2 and /3 | Both affirmed through C and mTLS at the current verification clock |
| Fresh JAN challenge at 03:56:42 UTC | /2 | Both affirmed at 03:56:58 UTC |
| Separate fresh JAN challenge at 03:57:04 UTC | /3 | Both affirmed at 03:57:23 UTC, with VCEK correspondence and 45 replayed events |

Rust/CLI, the installed Python SDK and compiled WASM/JS used ordinary public
collection or adaptation, independent expectation preparation and original EAR
admission. Rust and Python exercised both C and HTTPS. JavaScript used a real Node
mTLS transport. The fresh Python attempts used the installed release wheel. Each
fresh attempt used a 32-byte random nonce and a 120-second local window. Within
each attempt, the adapter calls shared that challenge for comparison and collected
through an mTLS frontend forwarding to the isolated JAN loopback listener.
The archived case used its saved response and original challenge.

The test retained the previously approved material SHA-256
`141bd4de4824a6c69267ae75ec7b3bd05cd5efef409204f5a97b45ee77fdbc78`.
Only the effective model changed across the two contexts. Verification used the
original VCEK and enrolled authority. The selected JAN binary, kernel and independent
publisher provenance match the [preceding hardware record](genoa-qualification.md).
All 45 filename and digest fields in the archived and both fresh responses also
matched the length-delimited kernel binary log, SHA-256
`e919d6ff3b1182f706e05bfed8a8d3cb66f9566a67abd92bb79217c431cdf719`.

All 101 named Go race tests/subtests passed, along with Rust admission, Python SDK
and 18 packaging tests. Signed test-domain cases isolated replay failure even with
matching enrolled PCR10 and manifest. Same-key cases exercised mismatching HWID,
masked identity, higher/lower TCB, malformed/missing extensions, provisional
firmware and an independent minimum TCB failure. Adapters preserved applicable
negative EARs and rejected invalid signatures, expired attempts, substituted
selections and genuine weaker-context EARs. Chromium and Firefox packages passed
asset and context-selection checks. Packaged UI checks used a scripted DOM and
worker boundary. Browser deployment, revocation, AK residency, workload TLS and
system-wide measurement coverage remain outside this qualification.
[Guarantees and assumptions](strict-snapshot.md)

## Reproduction

Use the [build procedure](../../BUILDING.md) at the tested source. With the pinned
private archive and policy, set `CONFIDO_GENOA_ARCHIVE` and `CONFIDO_GENOA_POLICY`.
Leave `CONFIDO_GENOA_WIRE` unset for recorded replay. Run
`scripts/check_snapshot.py` with the selected Python interpreter and wasm-bindgen.
For fresh attempts follow the [isolated JAN capture procedure](genoa-qualification.md).
Install the wheel and build the JS SDK before starting the challenge. Set
`CONFIDO_SNAPSHOT_PYTHON` to its interpreter, `CONFIDO_SNAPSHOT_PYTHON_TEST` to
the absolute path to `scripts/check_snapshot_python.py`, `CONFIDO_SNAPSHOT_BROWSER_SDK`
to the compiled ES module directory (with package type `module`) and
`CONFIDO_SNAPSHOT_BROWSER_TEST` to the absolute path to `scripts/check_snapshot_browser.mjs`.
Select the built CLI/library, captured wire, nonce, start time and private metadata
destination through the `CONFIDO_SNAPSHOT_CLI`, `CONFIDO_SNAPSHOT_LIBRARY` and
`CONFIDO_GENOA_*` variables documented in the preceding record.

Use `CONFIDO_JAN_LIVE=1` for actual JAN collection through the test frontend.
Run one fresh capture per selected context. In `hosted/veraison`, select the matching
subtest, for example `go test -race -count=1 -run '^TestGenoaHardware$/^attested-snapshot$/^3$'`.
The binary-log cross-check accepts a private wire file and its corresponding kernel
binary IMA log as `python3 scripts/check_jan_ima.py WIRE BINARY_LOG`.
