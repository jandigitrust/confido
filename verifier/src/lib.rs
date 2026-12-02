//! Relying-party EAR authentication and applicability. No evidence appraisal.
mod admission;
pub use admission::*;
pub fn build_info() -> serde_json::Value {
    serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"pipeline_revision":3,"role":"EAR result admission","source_sha256":env!("CONFIDO_SOURCE_SHA256")})
}
mod request;
pub use request::{request_for_context, snapshot_request_from_wire};
