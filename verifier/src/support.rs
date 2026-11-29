//! Backend-owned invocation versions and evidence-only assurance metadata.
use crate::{VerificationError, VerificationErrorKind};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

pub const INPUT_SCHEMA_VERSION: u32 = 2;
pub const POLICY_SCHEMA_VERSION: u32 = 2;
pub const ASSURANCE_SCOPE: &str = "evidence_only";

#[derive(Clone, Copy, Debug, Serialize)]
pub struct SupportedProfile {
    pub profile: &'static str,
    pub wire_versions: &'static [u32],
}

/// The supported verifier subset, independently of lower-level parser formats.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct VerifierSupport {
    pub profiles: &'static [SupportedProfile],
    pub input_schema_versions: &'static [u32],
    pub policy_schema_versions: &'static [u32],
    pub scope: &'static str,
}

impl VerifierSupport {
    /// Rust-only prepared API schemas, without changing this struct's fields or
    /// existing serialized response.
    pub fn configuration_schema_versions(&self) -> &'static [u32] {
        &[crate::CONFIG_SCHEMA_VERSION]
    }
}

pub fn supported_profiles() -> VerifierSupport {
    VerifierSupport {
        profiles: &[SupportedProfile {
            profile: evidence_protocol::PROFILE,
            wire_versions: &[evidence_protocol::WIRE_VERSION],
        }],
        input_schema_versions: &[INPUT_SCHEMA_VERSION],
        policy_schema_versions: &[POLICY_SCHEMA_VERSION],
        scope: ASSURANCE_SCOPE,
    }
}

/// Identify versions before interpreting version-specific fields. Unknown fields
/// are checked by the selected model, and no alternate decoder is attempted.
pub(crate) fn check_schema_version(
    bytes: &[u8],
    expected: u32,
    malformed: VerificationErrorKind,
) -> Result<(), VerificationError> {
    #[derive(Deserialize)]
    struct Version<'a> {
        #[serde(borrow)]
        schema_version: &'a RawValue,
    }
    let version: Version<'_> = serde_json::from_slice(bytes)
        .map_err(|e| VerificationError::new(malformed).with_private_details(e.to_string()))?;
    // Inspect the validated JSON token without a machine-integer conversion:
    // unsupported integer versions can be arbitrarily large. Other JSON types
    // and fractional/exponent representations remain malformed invocations.
    let token = version.schema_version.get();
    let digits = token.strip_prefix('-').unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VerificationError::new(malformed));
    }
    if token != expected.to_string() {
        return Err(VerificationError::new(
            VerificationErrorKind::UnsupportedVersion,
        ));
    }
    Ok(())
}
