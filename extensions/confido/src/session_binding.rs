//! GA4GH JSON/ABI and HTTP settings around the portable Confido component.
use confido_core::session_binding::{self as core, BindingError, TlsContext};
use ga4gh_extension_protocol::connection::{
    self, Bootstrap, Complete, Decision, Exporter, Plan, Prepare,
};
use ring::rand::SecureRandom;
use serde::Deserialize;

// This adapter owns the compatibility protocol identifiers; the portable
// Confido component defaults to its own application-independent fixture.
const FIXTURE_PROFILE: &str = "ga4gh-sdk-fixture-v1";
const EXPORTER_LABEL: &str = "EXPORTER-ga4gh-sdk-fixture-v1";

/// Adapter-owned statuses; these semantics never enter the generic SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SessionError {
    MissingEvidence = 11,
    MalformedEvidence = 12,
    BindingMismatch = 13,
    InvalidSignature = 14,
    Rejected = 15,
    Unsupported = 16,
    Configuration = 17,
    Technical = 18,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub profile: String,
    pub bootstrap_path: String,
    pub verification_key: [u8; 32],
    pub root_certificate_pem: Option<String>,
}
pub fn configured<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Settings>, D::Error> {
    Settings::deserialize(decoder).map(Some)
}
pub struct SessionBinding {
    settings: Settings,
    verifier: core::SessionBinding,
}
impl SessionBinding {
    pub fn new(settings: Settings) -> Result<Self, SessionError> {
        if settings.profile != FIXTURE_PROFILE {
            return Err(SessionError::Unsupported);
        }
        let verifier = core::SessionBinding::with_fixture_profile(
            FIXTURE_PROFILE,
            EXPORTER_LABEL,
            settings.verification_key,
        )
        .map_err(status)?;
        if settings.bootstrap_path.is_empty()
            || settings
                .root_certificate_pem
                .as_ref()
                .is_some_and(|p| p.len() > 128 * 1024)
        {
            return Err(SessionError::Configuration);
        }
        Ok(Self { settings, verifier })
    }
    pub fn prepare(&self, input: Prepare) -> Result<Plan, SessionError> {
        let mut challenge = [0; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| SessionError::Technical)?;
        let pending = self
            .verifier
            .prepare(&input.origin, challenge)
            .map_err(status)?;
        Ok(Plan {
            exporter: Exporter {
                label: pending.exporter.label,
                context: pending.exporter.context,
                length: pending.exporter.length,
            },
            bootstrap: Bootstrap {
                path: self.settings.bootstrap_path.clone(),
                body: pending.request_body,
                content_type: "application/json".into(),
            },
            state: pending.state,
            root_certificate_pem: self.settings.root_certificate_pem.clone(),
        })
    }
    pub fn complete(&self, input: Complete) -> Result<Decision, SessionError> {
        if input.status != 200 || input.body.is_empty() {
            return Err(SessionError::MissingEvidence);
        }
        // The SDK's revision-1 transport enforces a TLS 1.3 handshake before
        // calling this provider; the DTO does not carry the negotiated version.
        let _verified = self
            .verifier
            .complete(
                &input.state,
                TlsContext {
                    negotiated_version: core::TLS_1_3,
                    exporter: &input.exporter,
                    peer_certificate_der: &input.peer_certificate_der,
                },
                &input.body,
            )
            .map_err(status)?;
        Ok(Decision { allow: true })
    }
    pub fn invoke(&self, operation: &[u8], input: &[u8]) -> Result<Vec<u8>, SessionError> {
        match operation {
            op if op == connection::PREPARE.as_bytes() => serde_json::to_vec(&self.prepare(
                serde_json::from_slice(input).map_err(|_| SessionError::Configuration)?,
            )?)
            .map_err(|_| SessionError::Technical),
            op if op == connection::COMPLETE.as_bytes() => {
                serde_json::to_vec(&self.complete(
                    serde_json::from_slice(input).map_err(|_| SessionError::Technical)?,
                )?)
                .map_err(|_| SessionError::Technical)
            }
            _ => Err(SessionError::Unsupported),
        }
    }
}

fn status(error: BindingError) -> SessionError {
    match error {
        BindingError::InvalidProfile => SessionError::Configuration,
        BindingError::MissingEvidence => SessionError::MissingEvidence,
        BindingError::MalformedEvidence => SessionError::MalformedEvidence,
        BindingError::BindingMismatch => SessionError::BindingMismatch,
        BindingError::InvalidSignature => SessionError::InvalidSignature,
        BindingError::Rejected => SessionError::Rejected,
        BindingError::UnsupportedProfile | BindingError::UnsupportedTlsVersion => {
            SessionError::Unsupported
        }
        _ => SessionError::Technical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumer_profile_preserves_original_wire_bytes() {
        let binding =
            core::SessionBinding::with_fixture_profile(FIXTURE_PROFILE, EXPORTER_LABEL, [0; 32])
                .unwrap();
        let pending = binding
            .prepare("https://service.example:443", [1; 32])
            .unwrap();
        assert_eq!(pending.exporter.label, "EXPORTER-ga4gh-sdk-fixture-v1");
        assert_eq!(pending.exporter.length, 32);
        assert_eq!(pending.exporter.context, br#"["ga4gh-sdk-fixture-v1","server","https://service.example:443",[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]]"#);
        assert_eq!(pending.request_body, br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"profile":"ga4gh-sdk-fixture-v1"}"#);
        assert_eq!(
            pending.state,
            br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]}"#
        );
        assert!(matches!(
            SessionBinding::new(Settings {
                profile: core::FIXTURE_PROFILE.to_owned(),
                bootstrap_path: "attest".to_owned(),
                verification_key: [0; 32],
                root_certificate_pem: None,
            }),
            Err(SessionError::Unsupported)
        ));
    }
}
