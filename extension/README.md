# Confido 0.3: Explicit verifier service and authenticated native EAR display

See the [authoritative contract, migration and build procedures](../hosted/veraison/README.md).

This package no longer embeds a full Rust evidence appraiser or reconstructs
result-v2. Old 0.2 APIs, peer sessions, signed binding fixture and legacy archive
replay are retired. The native backend owns appraisal; the relying party
authenticates original signed EAR and its own expectation. An admitted result
is not application authorization or proof of the actual TLS session.

The default package requests optional HTTPS host access. The user selects a
verifier endpoint and grants its exact origin before appraisal. The worker
requests a live permission check from the owning UI over a private MessagePort
before sending bytes. The UI uses the browser extension permissions API. Supplying
--origins-config restricts runtime selection to those approved origins and
narrows the optional host declarations. Select the verifier key and retained
expectation independently. Browser permission grants transport access.
