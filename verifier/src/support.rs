//! Backend-owned invocation versions and evidence-only assurance metadata.
use crate::{VerificationError, VerificationErrorKind};
use serde::{Deserialize, Serialize};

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
    struct Version {
        schema_version: u64,
    }
    let version: Version = serde_json::from_slice(bytes)
        .map_err(|e| VerificationError::new(malformed).with_private_details(e.to_string()))?;
    if version.schema_version != u64::from(expected) {
        return Err(VerificationError::new(
            VerificationErrorKind::UnsupportedVersion,
        ));
    }
    Ok(())
}
