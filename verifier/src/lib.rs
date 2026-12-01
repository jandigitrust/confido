//! Deterministic, local evidence and fixture binding verification. No I/O or admission.
mod crypto;
mod error;
mod pcr;
mod prepared;
mod reference;
pub mod request;
mod result;
pub mod session_binding;
pub mod staged;
mod support;
mod verify;
pub use error::{VerificationError, VerificationErrorKind};
pub(crate) use evidence_core::formats;
pub use evidence_core::verify_snapshot;
pub use evidence_protocol as protocol;
pub use prepared::{PreparedVerifier, VerificationMaterial, CONFIG_SCHEMA_VERSION};
pub use request::{decode_context_json, verify_request_json, VerificationRequest};
pub use result::{Check, Status, VerificationResult};
pub use support::{
    supported_profiles, SupportedProfile, VerifierSupport, ASSURANCE_SCOPE, INPUT_SCHEMA_VERSION,
    POLICY_SCHEMA_VERSION,
};
pub use verify::*;

/// Build identity is separate from deterministic verification results.
pub fn build_info() -> serde_json::Value {
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pipeline_revision": 2,
        "source_sha256": env!("CONFIDO_SOURCE_SHA256"),
        "target": env!("CONFIDO_TARGET"),
        "rustc": env!("CONFIDO_RUSTC"),
        "flags": env!("CONFIDO_BUILD_FLAGS"),
        "features": env!("CONFIDO_BUILD_FEATURES"),
        "build_profile": env!("CONFIDO_BUILD_PROFILE"),
    })
}
