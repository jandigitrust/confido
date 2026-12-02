# Confido 0.3: Rust collection and explicit native/service adapter

See the [authoritative contract, migration and build procedures](../hosted/veraison/README.md).

This package no longer embeds a full Rust evidence appraiser or reconstructs
result-v2. Old 0.2 APIs, peer sessions, signed binding fixture and legacy archive
replay are retired. The native backend owns appraisal; the relying party
authenticates original signed EAR and its own expectation. An admitted result
is not application authorization or proof of the actual TLS session.

Construct HttpsClient from a caller-configured reqwest::ClientBuilder and a
positive timeout of up to 120 seconds. The wrapper enforces HTTPS and rejects
redirects for both collection and appraisal before any POST can be redirected.
