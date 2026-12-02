# Browser extension

The UI accepts a locally retained attempt, coordinated context selection, request bytes and pinned public key. The worker calls an explicitly allowed verifier origin. Build Chromium or Firefox packages with `extension/build.py`.

[Public API and examples](../docs/protocols/snapshot-sdk.md) · [Build](../BUILDING.md)

The default package requests optional HTTPS host access. The user selects a
verifier endpoint and grants its exact origin before appraisal. The worker
requests a live permission check from the owning UI over a private MessagePort
before sending bytes. The UI uses the browser extension permissions API. Supplying
--origins-config restricts runtime selection to those approved origins and
narrows the optional host declarations. Select the verifier key and retained
expectation independently. Browser permission grants transport access.
