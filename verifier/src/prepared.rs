//! Reusable locally selected material/policy, with evidence and context per call.
use crate::{
    request::decode, VerificationContext, VerificationError, VerificationErrorKind as ErrorKind,
    VerificationInput, VerificationResult, VerifierPolicy, MAX_BODY, MAX_BUNDLE, MAX_METADATA,
};
use serde::Deserialize;

/// Schema version of the separate report/context-free verifier configuration.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Owned exact appraisal material. Size checks do not establish its authenticity.
#[derive(Clone)]
pub struct VerificationMaterial {
    pub amd_chain_pem: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub reference_json: Vec<u8>,
}
impl VerificationMaterial {
    /// Borrow this material with the evidence selected for one invocation.
    pub fn as_input<'a>(&'a self, report_json: &'a [u8]) -> VerificationInput<'a> {
        VerificationInput {
            report_json,
            amd_chain_pem: &self.amd_chain_pem,
            vcek_der: &self.vcek_der,
            reference_json: &self.reference_json,
        }
    }
}

/// Immutable prepared local policy/material, reusable with fresh evidence/context.
///
/// The caller must independently approve the policy and select material. Creation
/// validates bounds and policy syntax/enrollment; cryptographic appraisal still
/// runs per call. This object stores no evidence, expected nonce/time, verdict,
/// transport state or permission to send application traffic.
pub struct PreparedVerifier {
    material: VerificationMaterial,
    policy_json: Vec<u8>,
    policy: VerifierPolicy,
}
impl std::fmt::Debug for PreparedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedVerifier").finish_non_exhaustive()
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema_version: u32,
    inputs: MaterialInput,
    policy: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialInput {
    amd_chain: String,
    vcek: String,
    reference: String,
}

impl PreparedVerifier {
    /// Prepare locally approved raw bytes once. Original policy bytes are retained
    /// unchanged for result hashes; the parsed policy remains private/immutable.
    pub fn new(
        material: VerificationMaterial,
        policy_json: Vec<u8>,
    ) -> Result<Self, VerificationError> {
        crate::verify::validate_input_sizes(material.as_input(&[]), &policy_json)?;
        let policy = VerifierPolicy::from_json(&policy_json)?;
        Ok(Self {
            material,
            policy_json,
            policy,
        })
    }

    /// Decode `verifier-configuration-v1`: base64 material/policy, without a report
    /// or context. This caller-owned configuration does not approve its own pins.
    pub fn from_json(bytes: &[u8]) -> Result<Self, VerificationError> {
        if bytes.len() > MAX_BUNDLE {
            return Err(VerificationError::new(ErrorKind::ResourceLimit));
        }
        crate::support::check_schema_version(
            bytes,
            CONFIG_SCHEMA_VERSION,
            ErrorKind::InvalidInput,
        )?;
        let config: Configuration = serde_json::from_slice(bytes).map_err(|e| {
            VerificationError::new(ErrorKind::InvalidInput).with_private_details(e.to_string())
        })?;
        debug_assert_eq!(config.schema_version, CONFIG_SCHEMA_VERSION);
        let material = VerificationMaterial {
            amd_chain_pem: decode(
                &config.inputs.amd_chain,
                MAX_METADATA,
                ErrorKind::InvalidInput,
            )?,
            vcek_der: decode(&config.inputs.vcek, MAX_METADATA, ErrorKind::InvalidInput)?,
            reference_json: decode(&config.inputs.reference, MAX_BODY, ErrorKind::InvalidInput)?,
        };
        Self::new(
            material,
            decode(&config.policy, MAX_METADATA, ErrorKind::InvalidInput)?,
        )
    }

    /// Appraise new evidence against the prepared material and explicit local
    /// expectations. Reuses the same appraisal implementation as the raw API.
    pub fn verify(
        &self,
        report_json: &[u8],
        context: &VerificationContext,
    ) -> Result<VerificationResult, VerificationError> {
        if report_json.len() > MAX_BODY {
            return Err(VerificationError::new(ErrorKind::ResourceLimit));
        }
        context.validate()?;
        Ok(crate::verify::appraise(
            self.material.as_input(report_json),
            &self.policy_json,
            &self.policy,
            context,
        ))
    }
}

#[cfg(test)]
mod tests;
