//! Experimental, portable TLS session-binding verification for a signed fixture.
//!
//! The caller supplies a fresh challenge and ordinary TLS 1.3 exporter bytes
//! from its authenticated, completed connection (RFC 8446 section 7.5). No TLS
//! implementation, HTTP, random source or application admission lives here.
//! This fixture provides no TEE assurance. See `docs/session-binding.md`.
//!
//! ```no_run
//! use confido::session_binding::{SessionBinding, TlsContext, FIXTURE_PROFILE};
//! # fn exchange(origin: &str, fresh_challenge: [u8; 32], approved_key: [u8; 32],
//! # negotiated_version: u16, exporter: &[u8], peer_der: &[u8], response: &[u8])
//! # -> Result<(), Box<dyn std::error::Error>> {
//! let binding = SessionBinding::new(approved_key);
//! let pending = binding.prepare(origin, fresh_challenge)?;
//! // Transport uses pending.exporter and sends pending.request_body on that TLS
//! // connection. It supplies the resulting local context and bounded response.
//! let verified = binding.complete(&pending.state, TlsContext {
//!     negotiated_version,
//!     exporter,
//!     peer_certificate_der: peer_der,
//! }, response)?;
//! assert_eq!(verified.profile(), FIXTURE_PROFILE);
//! # Ok(())
//! # }
//! ```
mod fixture;

use ring::digest;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Confido's signed-fixture wire identifier. This profile provides no TEE assurance.
pub const FIXTURE_PROFILE: &str = "confido-binding-fixture-v1";
/// Ordinary TLS exporter label for Confido's signed fixture.
pub const FIXTURE_EXPORTER_LABEL: &str = "EXPORTER-confido-binding-fixture-v1";
/// Negotiated TLS 1.3 version from RFC 8446, not the record's legacy version.
pub const TLS_1_3: u16 = 0x0304;
/// Byte budget for each evidence, local-state and peer-certificate input.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Byte budget for the caller's exact service identifier before JSON encoding.
pub const MAX_ORIGIN_BYTES: usize = 4096;

/// Safe semantic failures. Adapters own ABI numbers and transport status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindingError {
    MissingEvidence,
    MalformedEvidence,
    BindingMismatch,
    InvalidSignature,
    Rejected,
    InvalidProfile,
    UnsupportedProfile,
    UnsupportedTlsVersion,
    InvalidContext,
    ResourceLimit,
    Internal,
}

impl BindingError {
    /// Stable category for an adapter's error mapping, without supplied bytes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingEvidence => "missing_evidence",
            Self::MalformedEvidence => "malformed_evidence",
            Self::BindingMismatch => "binding_mismatch",
            Self::InvalidSignature => "invalid_signature",
            Self::Rejected => "rejected",
            Self::InvalidProfile => "invalid_profile",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::UnsupportedTlsVersion => "unsupported_tls_version",
            Self::InvalidContext => "invalid_context",
            Self::ResourceLimit => "resource_limit",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session binding: {}", self.as_str())
    }
}

impl std::error::Error for BindingError {}

/// Parameters for the ordinary TLS-Exporter defined in RFC 8446 section 7.5.
/// Use the exact context bytes, with no additional encoding or hashing.
pub struct ExporterRequest {
    pub label: String,
    pub context: Vec<u8>,
    pub length: usize,
}

impl fmt::Debug for ExporterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExporterRequest")
            .field("label_bytes", &self.label.len())
            .field("context_bytes", &self.context.len())
            .field("length", &self.length)
            .finish()
    }
}

/// A protocol request and caller-held state for exactly one connection attempt.
/// Send only `request_body` to the peer; retain `state` locally for completion.
/// The adapter owns the endpoint, media type (`application/json`) and I/O limits.
pub struct PreparedBinding {
    pub exporter: ExporterRequest,
    pub request_body: Vec<u8>,
    pub state: Vec<u8>,
}

impl fmt::Debug for PreparedBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedBinding")
            .field("exporter", &self.exporter)
            .field("request_bytes", &self.request_body.len())
            .field("state_bytes", &self.state.len())
            .finish()
    }
}

/// Trusted local observations from the same authenticated TLS connection.
/// Never construct this from peer-supplied JSON or an archived observation.
/// The transport must finish the handshake, authenticate the intended peer and
/// derive the requested ordinary exporter, never an early-data exporter.
pub struct TlsContext<'a> {
    pub negotiated_version: u16,
    pub exporter: &'a [u8],
    pub peer_certificate_der: &'a [u8],
}

impl fmt::Debug for TlsContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsContext")
            .field("negotiated_version", &self.negotiated_version)
            .field("exporter_bytes", &self.exporter.len())
            .field("certificate_bytes", &self.peer_certificate_der.len())
            .finish()
    }
}

/// The signed fixture matched this call's local binding context and was approved.
/// This is neither TEE appraisal nor permission to send application traffic.
#[derive(Clone, PartialEq, Eq)]
#[must_use]
pub struct VerifiedBinding {
    profile: String,
}

impl VerifiedBinding {
    /// The fixture profile actually verified, distinct from TEE support metadata.
    pub fn profile(&self) -> &str {
        &self.profile
    }
}

impl fmt::Debug for VerifiedBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedBinding").finish_non_exhaustive()
    }
}

/// Reusable immutable verifier with a caller-approved fixture verification key.
/// Each prepare/complete exchange has independent caller-held state.
pub struct SessionBinding {
    profile: String,
    exporter_label: String,
    verifier: fixture::FixtureVerifier,
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBinding")
            .field("profile_bytes", &self.profile.len())
            .field("label_bytes", &self.exporter_label.len())
            .finish_non_exhaustive()
    }
}

struct BindingContext {
    challenge: [u8; 32],
    exporter: [u8; 32],
    peer_certificate_sha256: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    challenge: [u8; 32],
}

// Fix the original default-serde_json field order even when a downstream crate
// unifies serde_json's preserve_order feature into this dependency graph.
#[derive(Serialize)]
struct Request<'a> {
    challenge: [u8; 32],
    profile: &'a str,
}

impl SessionBinding {
    /// Pin a locally approved Ed25519 key for Confido's signed-fixture protocol.
    pub fn new(verification_key: [u8; 32]) -> Self {
        Self {
            profile: FIXTURE_PROFILE.to_owned(),
            exporter_label: FIXTURE_EXPORTER_LABEL.to_owned(),
            verifier: fixture::FixtureVerifier::new(verification_key),
        }
    }

    /// Select a caller-owned version of the same signed-fixture wire layout.
    ///
    /// This is an explicit compatibility boundary, not a registry of attestation
    /// profiles. Both strings and the key must come from approved local settings,
    /// never evidence. There is no profile negotiation or automatic fallback.
    /// The ID must be 1..=128 graphic ASCII bytes; the exporter label must be
    /// graphic ASCII with a nonempty `EXPORTER-` suffix and at most 249 bytes
    /// (RFC 8446 section 7.1). Invalid settings return `InvalidProfile` before
    /// copying. This constructor does not add TEE assurance.
    pub fn with_fixture_profile(
        profile: &str,
        exporter_label: &str,
        verification_key: [u8; 32],
    ) -> Result<Self, BindingError> {
        if profile.is_empty()
            || profile.len() > 128
            || !profile.bytes().all(|b| b.is_ascii_graphic())
            || !exporter_label.starts_with("EXPORTER-")
            || exporter_label.len() <= "EXPORTER-".len()
            || exporter_label.len() > 249
            || !exporter_label.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BindingError::InvalidProfile);
        }
        Ok(Self {
            profile: profile.to_owned(),
            exporter_label: exporter_label.to_owned(),
            verifier: fixture::FixtureVerifier::new(verification_key),
        })
    }

    /// Prepare the locally selected fixture transcript deterministically.
    ///
    /// The caller must generate a fresh unpredictable challenge per attempt,
    /// enforce a deadline, retain the returned state locally and consume it once.
    /// `origin` is the caller's exact approved service identifier. URL validation
    /// and normalization belong to the transport adapter.
    /// Empty origins return `InvalidContext`; oversized origins `ResourceLimit`.
    pub fn prepare(
        &self,
        origin: &str,
        challenge: [u8; 32],
    ) -> Result<PreparedBinding, BindingError> {
        if origin.is_empty() {
            return Err(BindingError::InvalidContext);
        }
        if origin.len() > MAX_ORIGIN_BYTES {
            return Err(BindingError::ResourceLimit);
        }
        Ok(PreparedBinding {
            exporter: ExporterRequest {
                label: self.exporter_label.clone(),
                context: serde_json::to_vec(&(&self.profile, "server", origin, challenge))
                    .map_err(|_| BindingError::Internal)?,
                length: 32,
            },
            request_body: serde_json::to_vec(&Request {
                challenge,
                profile: &self.profile,
            })
            .map_err(|_| BindingError::Internal)?,
            state: serde_json::to_vec(&State { challenge }).map_err(|_| BindingError::Internal)?,
        })
    }

    /// Verify bounded fixture evidence against independently supplied local state
    /// and the actual connection. HTTP response classification stays in adapters.
    ///
    /// Only TLS 1.3 is supported. An absent/incorrectly sized exporter, empty
    /// certificate or invalid local state returns `InvalidContext`. Oversized
    /// inputs return `ResourceLimit` before parsing/hashing. Evidence failures
    /// preserve signature, binding, rejection and malformed/missing categories.
    /// This is deterministic verification: identical inputs produce the same
    /// result. Rechecking does not establish freshness, renew a deadline or
    /// consume a network attempt. The application owns fresh challenges and
    /// single-use attempt handling; it must not carry success to another context.
    pub fn complete(
        &self,
        state: &[u8],
        tls: TlsContext<'_>,
        evidence: &[u8],
    ) -> Result<VerifiedBinding, BindingError> {
        if tls.negotiated_version != TLS_1_3 {
            return Err(BindingError::UnsupportedTlsVersion);
        }
        if [state.len(), tls.peer_certificate_der.len(), evidence.len()]
            .into_iter()
            .any(|len| len > MAX_INPUT_BYTES)
        {
            return Err(BindingError::ResourceLimit);
        }
        if tls.peer_certificate_der.is_empty() {
            return Err(BindingError::InvalidContext);
        }
        let exporter = tls
            .exporter
            .try_into()
            .map_err(|_| BindingError::InvalidContext)?;
        let state: State =
            serde_json::from_slice(state).map_err(|_| BindingError::InvalidContext)?;
        if evidence.is_empty() {
            return Err(BindingError::MissingEvidence);
        }
        let expected = BindingContext {
            challenge: state.challenge,
            exporter,
            peer_certificate_sha256: digest::digest(&digest::SHA256, tls.peer_certificate_der)
                .as_ref()
                .try_into()
                .map_err(|_| BindingError::Internal)?,
        };
        self.verifier.verify(&self.profile, &expected, evidence)?;
        Ok(VerifiedBinding {
            profile: self.profile.clone(),
        })
    }
}
