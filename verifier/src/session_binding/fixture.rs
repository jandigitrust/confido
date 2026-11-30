//! Original signed fixture transcript. This profile provides no TEE guarantees.
use super::{BindingContext, BindingError as Failure, FIXTURE_PROFILE as PROFILE};
use ring::digest;
use serde::Deserialize;
pub(super) const EXPORTER_LABEL: &str = "EXPORTER-ga4gh-sdk-fixture-v1";
fn commitment(context: &BindingContext) -> [u8; 32] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(PROFILE.as_bytes());
    hash.update(&context.challenge);
    hash.update(&context.exporter);
    hash.update(&context.peer_certificate_sha256);
    hash.finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes")
}
fn signing_input(binding: &[u8; 32], approved: bool) -> Vec<u8> {
    serde_json::to_vec(&(PROFILE, binding, approved)).expect("fixed tuple is serializable")
}
pub(super) struct FixtureVerifier {
    key: [u8; 32],
}
impl FixtureVerifier {
    pub(super) fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
    pub(super) fn verify(&self, expected: &BindingContext, evidence: &[u8]) -> Result<(), Failure> {
        let evidence: Evidence =
            serde_json::from_slice(evidence).map_err(|_| Failure::MalformedEvidence)?;
        if evidence.profile != PROFILE {
            return Err(Failure::UnsupportedProfile);
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, self.key)
            .verify(
                &signing_input(&evidence.binding, evidence.approved),
                &evidence.signature,
            )
            .map_err(|_| Failure::InvalidSignature)?;
        if evidence.binding != commitment(expected) {
            return Err(Failure::BindingMismatch);
        }
        if !evidence.approved {
            return Err(Failure::Rejected);
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    profile: String,
    binding: [u8; 32],
    approved: bool,
    signature: Vec<u8>,
}
