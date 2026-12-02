# Rust client

Native applications supply a configured HTTPS client or a direct C engine and retain local request expectations.

[Public API and examples](../../../docs/protocols/snapshot-sdk.md) · [Build](../../../BUILDING.md)

Construct HttpsClient from a caller-configured reqwest::ClientBuilder and a
positive timeout of up to 120 seconds. The wrapper enforces HTTPS and rejects
redirects for both collection and appraisal before any POST can be redirected.
