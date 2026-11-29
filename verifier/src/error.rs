//! Invocation failures are separate from completed (including negative) appraisals.
use serde::Serialize;

/// Stable semantic categories; adapters own their language and ABI mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VerificationErrorKind {
    InvalidInput,
    InvalidPolicy,
    InvalidContext,
    UnsupportedProfile,
    UnsupportedVersion,
    ResourceLimit,
    Internal,
}

impl VerificationErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidContext => "invalid_context",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::UnsupportedVersion => "unsupported_version",
            Self::ResourceLimit => "resource_limit",
            Self::Internal => "internal",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::InvalidInput => "Invalid verifier input",
            Self::InvalidPolicy => "Invalid verifier policy",
            Self::InvalidContext => "Invalid verification context",
            Self::UnsupportedProfile => "Unsupported verifier profile",
            Self::UnsupportedVersion => "Unsupported verifier schema or wire version",
            Self::ResourceLimit => "Verifier input exceeds size limit",
            Self::Internal => "Internal verifier failure",
        }
    }
}

/// Safe by default, with explicit access to potentially sensitive diagnostics.
///
/// `Display`, `Debug` and `Error::source()` never expose private details. Callers
/// must opt in with [`Self::private_details`] and control where those details go.
#[derive(Clone)]
pub struct VerificationError {
    kind: VerificationErrorKind,
    private_details: Option<String>,
}

impl VerificationError {
    pub fn new(kind: VerificationErrorKind) -> Self {
        Self {
            kind,
            private_details: None,
        }
    }

    pub fn kind(&self) -> VerificationErrorKind {
        self.kind
    }

    /// Attach diagnostics which may include input data; never format by default.
    pub fn with_private_details(mut self, details: impl Into<String>) -> Self {
        self.private_details = Some(details.into());
        self
    }

    pub fn private_details(&self) -> Option<&str> {
        self.private_details.as_deref()
    }
}

impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind.message())
    }
}

impl std::fmt::Debug for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationError")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl std::error::Error for VerificationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn diagnostics_require_explicit_access() {
        let error = VerificationError::new(VerificationErrorKind::Internal)
            .with_private_details("PRIVATE_BACKEND_FAILURE");
        assert_eq!(error.kind(), VerificationErrorKind::Internal);
        assert_eq!(error.private_details(), Some("PRIVATE_BACKEND_FAILURE"));
        assert!(!format!("{error} {error:?} {error:#?}").contains("PRIVATE_BACKEND_FAILURE"));
        assert!(error.source().is_none());
    }
}
