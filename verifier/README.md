# Confido 0.3: Rust EAR admission and shared unsigned wire/request representation

See the [authoritative contract, migration and build procedures](../hosted/veraison/README.md).

This package no longer embeds a full Rust evidence appraiser or reconstructs
result-v2. Old 0.2 APIs, peer sessions, signed binding fixture and legacy archive
replay are retired. The native backend owns appraisal; the relying party
authenticates original signed EAR and its own expectation. An admitted result
is not application authorization or proof of the actual TLS session.
