//! Explicit, request-owned verification stages for native orchestration.
//! Extracted claims are untrusted; private phase/fact fields enforce dependencies.
use crate::{
    verify as stages, VerificationError, VerificationErrorKind, VerificationRequest,
    VerificationResult, VerifierPolicy,
};
use evidence_protocol::AttestationResponse;
use serde_json::{json, Value};

#[derive(PartialEq, Debug)]
enum Phase {
    Ready,
    Extracted,
    PlatformAuthenticated,
    PlatformAppraised,
    QuoteAuthenticated,
    Complete,
}

/// One invocation. No caller can inject authenticated facts or skip a phase.
pub struct Session {
    request: VerificationRequest,
    policy: VerifierPolicy,
    result: VerificationResult,
    response: Option<AttestationResponse>,
    facts: Option<stages::PlatformFacts>,
    active: bool,
    phase: Phase,
}
fn internal() -> VerificationError {
    VerificationError::new(VerificationErrorKind::Internal)
}
impl Session {
    /// Validate policy/context early, retaining exact bytes without appraisal.
    pub fn new(bytes: &[u8]) -> Result<Self, VerificationError> {
        let request = VerificationRequest::from_json(bytes)?;
        let policy = VerifierPolicy::from_json(&request.policy_json)?;
        let result = stages::new_result(
            request.as_input(),
            &request.policy_json,
            &policy,
            &request.context,
        );
        Ok(Self {
            request,
            policy,
            result,
            response: None,
            facts: None,
            active: true,
            phase: Phase::Ready,
        })
    }
    fn require(&self, phase: Phase) -> Result<(), VerificationError> {
        if self.phase != phase {
            return Err(internal());
        }
        Ok(())
    }
    /// Parse evidence once; exposed selectors/measurements are explicitly untrusted.
    pub fn extract(&mut self) -> Result<Value, VerificationError> {
        self.require(Phase::Ready)?;
        self.response = stages::extract_evidence(self.request.as_input(), &mut self.result);
        self.active = self.response.is_some();
        self.phase = Phase::Extracted;
        Ok(match &self.response {
            Some(response) => {
                json!({"validation":"untrusted", "ima_entries":response.evidence.ima_measurements.len(),
                "certificate_sha256":crate::sha256(&response.certificate), "profile":self.policy.profile})
            }
            None => json!({"validation":"rejected", "reason":self.result.reason}),
        })
    }
    /// Consume the actual selected chain, VCEK and enrollment from material lookup.
    /// Substitution is an invocation failure; malformed original material remains
    /// a completed negative appraisal at its original position in the check list.
    pub fn platform_integrity(
        &mut self,
        chain: &[u8],
        vcek: &[u8],
        policy: &[u8],
    ) -> Result<(), VerificationError> {
        self.require(Phase::Extracted)?;
        if chain != self.request.amd_chain_pem
            || vcek != self.request.vcek_der
            || policy != self.request.policy_json
        {
            return Err(internal());
        }
        if self.active {
            let input = crate::VerificationInput {
                amd_chain_pem: chain,
                vcek_der: vcek,
                ..self.request.as_input()
            };
            self.facts = stages::verify_platform_integrity(
                input,
                &self.policy,
                &self.request.context,
                self.response.as_ref().ok_or_else(internal)?,
                &mut self.result,
            );
            self.active = self.facts.is_some();
        }
        self.phase = Phase::PlatformAuthenticated;
        Ok(())
    }
    /// Preserve the historical policy gate before any HCL/AK/quote processing.
    pub fn platform_policy(&mut self) -> Result<(), VerificationError> {
        self.require(Phase::PlatformAuthenticated)?;
        if self.active {
            self.active = stages::apply_platform_policy(
                &self.policy,
                self.facts.as_ref().ok_or_else(internal)?,
                &mut self.result,
            )
            .is_some();
        }
        self.phase = Phase::PlatformAppraised;
        Ok(())
    }
    /// Authenticate HCL, AK, quote and bound snapshot only after the platform gate.
    pub fn quote_integrity(&mut self) -> Result<(), VerificationError> {
        self.require(Phase::PlatformAppraised)?;
        if self.active {
            self.active = stages::verify_quote_integrity(
                &self.request.context,
                self.response.as_ref().ok_or_else(internal)?,
                &mut self.result,
            )
            .is_some();
        }
        self.phase = Phase::QuoteAuthenticated;
        Ok(())
    }
    /// Complete from established facts and selected reference bytes, never replay.
    pub fn appraise(&mut self, reference: &[u8]) -> Result<Vec<u8>, VerificationError> {
        self.require(Phase::QuoteAuthenticated)?;
        if reference != self.request.reference_json {
            return Err(internal());
        }
        if self.active {
            stages::appraise_reference(
                reference,
                &self.policy,
                self.response.as_ref().ok_or_else(internal)?,
                &mut self.result,
            );
        }
        self.phase = Phase::Complete;
        serde_json::to_vec(&self.result).map_err(|_| internal())
    }
}
