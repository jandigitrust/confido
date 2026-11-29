//! Canonical bounded decoder for `verification-input-v2`, distinct from archives.
//!
//! Adapted from ga4gh/ga4gh-sdk extensions/confido/src/lib.rs at d73ff1b541bf
//! (Apache-2.0). The import commit retains the original source and contract tests.
use crate::{
    VerificationContext, VerificationError, VerificationErrorKind as ErrorKind, VerificationInput,
    VerificationResult, INPUT_SCHEMA_VERSION, MAX_BODY, MAX_BUNDLE, MAX_METADATA,
};
use serde::Deserialize;
use serde_json::value::RawValue;

/// Owned exact bytes and independent context; decoding does not appraise evidence
/// or authorize the policy. Public fields support reuse with a new report slice.
/// The caller must independently approve `policy_json` and select `context`;
/// obtaining an envelope from a peer does not establish either value as trusted.
#[derive(Clone, Debug)]
pub struct VerificationRequest {
    pub report_json: Vec<u8>,
    pub amd_chain_pem: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub reference_json: Vec<u8>,
    pub policy_json: Vec<u8>,
    pub context: VerificationContext,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input<'a> {
    schema_version: u32,
    inputs: Inputs,
    policy: String,
    #[serde(borrow)]
    context: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    report: String,
    amd_chain: String,
    vcek: String,
    reference: String,
}

// Shared wire model for both public decoders. Extra fields are invalid, not
// ignored hints; the raw Rust VerificationContext has a different serde shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    expected_nonce_base64: String,
    evaluation_unix_seconds: i64,
}

impl VerificationRequest {
    /// Decode the published envelope, enforcing JSON/base64, field budgets, schema
    /// version and explicit context. Inner bytes are never parsed or reserialized.
    /// Policy validation and appraisal occur only when calling `verify`.
    /// Decoding never establishes trust in the envelope's policy or context.
    pub fn from_json(bytes: &[u8]) -> Result<Self, VerificationError> {
        if bytes.len() > MAX_BUNDLE {
            return Err(VerificationError::new(ErrorKind::ResourceLimit));
        }
        crate::support::check_schema_version(bytes, INPUT_SCHEMA_VERSION, ErrorKind::InvalidInput)?;
        let input: Input<'_> = serde_json::from_slice(bytes).map_err(|e| {
            VerificationError::new(ErrorKind::InvalidInput).with_private_details(e.to_string())
        })?;
        debug_assert_eq!(input.schema_version, INPUT_SCHEMA_VERSION);
        let raw_context = input
            .context
            .ok_or_else(|| VerificationError::new(ErrorKind::InvalidContext))?;
        let context = decode_context_json(raw_context.get().as_bytes())?;
        Ok(Self {
            report_json: decode(&input.inputs.report, MAX_BODY, ErrorKind::InvalidInput)?,
            amd_chain_pem: decode(
                &input.inputs.amd_chain,
                MAX_METADATA,
                ErrorKind::InvalidInput,
            )?,
            vcek_der: decode(&input.inputs.vcek, MAX_METADATA, ErrorKind::InvalidInput)?,
            reference_json: decode(&input.inputs.reference, MAX_BODY, ErrorKind::InvalidInput)?,
            policy_json: decode(&input.policy, MAX_METADATA, ErrorKind::InvalidInput)?,
            context,
        })
    }

    pub fn as_input(&self) -> VerificationInput<'_> {
        VerificationInput {
            report_json: &self.report_json,
            amd_chain_pem: &self.amd_chain_pem,
            vcek_der: &self.vcek_der,
            reference_json: &self.reference_json,
        }
    }

    /// Reuses the raw-byte verifier, including all policy and context validation.
    ///
    /// The caller must already trust this request's policy and expected context.
    /// For peer-supplied data, use [`crate::verify`] with independently supplied
    /// local policy/context instead of adopting those from the envelope.
    pub fn verify(&self) -> Result<VerificationResult, VerificationError> {
        crate::verify(self.as_input(), &self.policy_json, &self.context)
    }
}

/// Decode and appraise once, returning the typed result for the adapter to serialize.
///
/// # Trust boundary
/// This is a caller-controlled invocation, not a peer evidence document. The
/// caller must independently approve its policy and select its expected nonce
/// and evaluation time. A `Verified` result only applies to those supplied values;
/// the envelope cannot establish their authority. For peer-supplied evidence,
/// call [`crate::verify`] with independently supplied local policy and context.
pub fn verify_request_json(bytes: &[u8]) -> Result<VerificationResult, VerificationError> {
    verify_request_with(bytes, crate::verify)
}

// Private dependency seam migrated from the SDK operational-failure regression.
// Only tests supply another verifier; no input or configuration selects it.
fn verify_request_with(
    bytes: &[u8],
    verify: impl FnOnce(
        VerificationInput<'_>,
        &[u8],
        &VerificationContext,
    ) -> Result<VerificationResult, VerificationError>,
) -> Result<VerificationResult, VerificationError> {
    let request = VerificationRequest::from_json(bytes)?;
    verify(request.as_input(), &request.policy_json, &request.context)
}

/// Decode the explicit base64 nonce/time context used in verification-input-v2.
/// This is a wire-context decoder, not the struct's array-based serde view.
/// No clock, challenge generation or trust approval is inferred.
pub fn decode_context_json(bytes: &[u8]) -> Result<VerificationContext, VerificationError> {
    if bytes.len() > MAX_BUNDLE {
        return Err(VerificationError::new(ErrorKind::ResourceLimit));
    }
    let context: Context = serde_json::from_slice(bytes).map_err(|e| {
        VerificationError::new(ErrorKind::InvalidContext).with_private_details(e.to_string())
    })?;
    let nonce = decode(
        &context.expected_nonce_base64,
        32,
        ErrorKind::InvalidContext,
    )?;
    VerificationContext::new(&nonce, context.evaluation_unix_seconds)
}

/// Check encoded and exact decoded budgets before allocating a decoded buffer.
pub(crate) fn decode(
    value: &str,
    limit: usize,
    malformed: ErrorKind,
) -> Result<Vec<u8>, VerificationError> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(VerificationError::new(ErrorKind::ResourceLimit));
    }
    if !value.len().is_multiple_of(4) {
        return Err(VerificationError::new(malformed));
    }
    let padding = value.bytes().rev().take_while(|&b| b == b'=').count();
    let decoded_len = (value.len() / 4 * 3).saturating_sub(padding);
    if decoded_len > limit {
        return Err(VerificationError::new(ErrorKind::ResourceLimit));
    }
    base64::decode(value)
        .map_err(|e| VerificationError::new(malformed).with_private_details(e.to_string()))
}

#[cfg(test)]
mod tests;
