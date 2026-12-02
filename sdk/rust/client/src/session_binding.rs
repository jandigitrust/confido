//! Thin C ABI 1 session-binding wrapper. Confido's native module owns the
//! protocol, transcript and cryptography; callers own TLS and attempt lifetimes.
use libloading::Library;
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, path::Path};

pub const MAX_INPUT_BYTES: usize = 65536;
pub const MAX_ORIGIN_BYTES: usize = 4096;
const MAX_ENVELOPE: usize = 1 << 20;

/// Safe semantic failures in the independent binding ABI namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BindingError {
    InvalidConfiguration = 1,
    InvalidProfile,
    UnsupportedProfile,
    UnsupportedTlsVersion,
    InvalidContext,
    MissingEvidence,
    MalformedEvidence,
    InvalidSignature,
    BindingMismatch,
    Rejected,
    ResourceLimit,
    Closed,
    Internal,
    Capacity,
    /// Local wrapper could not find the supported native binding ABI.
    UnsupportedAbi,
}
impl BindingError {
    /// Stable category without supplied evidence or local context.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfiguration => "invalid_configuration",
            Self::InvalidProfile => "invalid_profile",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::UnsupportedTlsVersion => "unsupported_tls_version",
            Self::InvalidContext => "invalid_context",
            Self::MissingEvidence => "missing_evidence",
            Self::MalformedEvidence => "malformed_evidence",
            Self::InvalidSignature => "invalid_signature",
            Self::BindingMismatch => "binding_mismatch",
            Self::Rejected => "rejected",
            Self::ResourceLimit => "resource_limit",
            Self::Closed => "closed",
            Self::Internal => "internal",
            Self::Capacity => "capacity",
            Self::UnsupportedAbi => "unsupported_abi",
        }
    }
}
impl std::fmt::Display for BindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "session binding: {}", self.as_str())
    }
}
impl std::error::Error for BindingError {}
fn status(code: u32) -> Result<(), BindingError> {
    let kind = match code {
        0 => return Ok(()),
        1 => BindingError::InvalidConfiguration,
        2 => BindingError::InvalidProfile,
        3 => BindingError::UnsupportedProfile,
        4 => BindingError::UnsupportedTlsVersion,
        5 => BindingError::InvalidContext,
        6 => BindingError::MissingEvidence,
        7 => BindingError::MalformedEvidence,
        8 => BindingError::InvalidSignature,
        9 => BindingError::BindingMismatch,
        10 => BindingError::Rejected,
        11 => BindingError::ResourceLimit,
        12 => BindingError::Closed,
        14 => BindingError::Capacity,
        _ => BindingError::Internal,
    };
    Err(kind)
}
/// Exact ordinary exporter parameters returned by native prepare.
#[derive(Deserialize)]
pub struct ExporterRequest {
    pub label: String,
    pub context: Vec<u8>,
    pub length: usize,
}
/// Peer request bytes and caller-retained state for one connection attempt.
#[must_use]
#[derive(Deserialize)]
pub struct PreparedBinding {
    pub exporter: ExporterRequest,
    pub request_body: Vec<u8>,
    pub state: Vec<u8>,
}
/// Trusted observations from the actual authenticated TLS 1.3 connection.
#[derive(Serialize)]
pub struct TlsContext<'a> {
    pub negotiated_version: u16,
    pub exporter: &'a [u8],
    pub peer_certificate_der: &'a [u8],
}
/// Native approval for the supplied TLS observations, without application admission.
#[must_use]
#[derive(PartialEq, Eq)]
pub struct VerifiedBinding {
    profile: String,
}
impl VerifiedBinding {
    /// The locally selected protocol that native Confido actually verified.
    pub fn profile(&self) -> &str {
        &self.profile
    }
}
impl std::fmt::Debug for VerifiedBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedBinding").finish_non_exhaustive()
    }
}

/// Immutable native verifier. The approved library remains loaded for process
/// lifetime; dropping this handle drains its admitted calls. No signing key,
/// TEE report, CoRIM, appraiser initialization or remote service is required.
pub struct SessionBinding {
    library: &'static Library,
    handle: u64,
}
impl SessionBinding {
    /// Load the approved native artifact and configure the historical protocol.
    pub fn new(path: &Path, verification_key: [u8; 32]) -> Result<Self, BindingError> {
        Self::from_configuration(
            path,
            serde_json::json!({"schema_version":1,"verification_key":verification_key}),
        )
    }
    /// Explicitly select caller-approved domain parameters for the same wire layout.
    pub fn with_profile(
        path: &Path,
        profile: &str,
        exporter_label: &str,
        verification_key: [u8; 32],
    ) -> Result<Self, BindingError> {
        if profile.len() > 128 || exporter_label.len() > 249 {
            return Err(BindingError::InvalidProfile);
        }
        Self::from_configuration(
            path,
            serde_json::json!({"schema_version":1,"verification_key":verification_key,"profile":profile,"exporter_label":exporter_label}),
        )
    }
    fn from_configuration(
        path: &Path,
        configuration: serde_json::Value,
    ) -> Result<Self, BindingError> {
        let library = super::load_library(path).map_err(|_| BindingError::Internal)?;
        unsafe {
            let abi = library
                .get::<unsafe extern "C" fn() -> u32>(b"confido_binding_abi_version")
                .map_err(|_| BindingError::UnsupportedAbi)?;
            if abi() != 1 {
                return Err(BindingError::UnsupportedAbi);
            }
            // Resolve every lifetime/output symbol before creating a handle.
            for name in [
                b"confido_binding_v1_close".as_slice(),
                b"confido_binding_v1_buffer_free",
                b"confido_binding_v1_prepare",
                b"confido_binding_v1_complete",
            ] {
                library
                    .get::<unsafe extern "C" fn()>(name)
                    .map_err(|_| BindingError::UnsupportedAbi)?;
            }
            let new = library
                .get::<unsafe extern "C" fn(*const u8, usize, *mut u64) -> u32>(
                    b"confido_binding_v1_new",
                )
                .map_err(|_| BindingError::UnsupportedAbi)?;
            let bytes = serde_json::to_vec(&configuration).map_err(|_| BindingError::Internal)?;
            let mut handle = 0;
            status(new(bytes.as_ptr(), bytes.len(), &mut handle))?;
            if handle == 0 {
                return Err(BindingError::Internal);
            }
            Ok(Self { library, handle })
        }
    }
    fn invoke<T: serde::de::DeserializeOwned>(
        &self,
        symbol: &[u8],
        request: &impl Serialize,
    ) -> Result<T, BindingError> {
        let input = serde_json::to_vec(request).map_err(|_| BindingError::Internal)?;
        if input.len() > MAX_ENVELOPE {
            return Err(BindingError::ResourceLimit);
        }
        unsafe {
            type Call =
                unsafe extern "C" fn(u64, *const u8, usize, *mut *mut u8, *mut usize) -> u32;
            let call = self
                .library
                .get::<Call>(symbol)
                .map_err(|_| BindingError::UnsupportedAbi)?;
            let free = self
                .library
                .get::<unsafe extern "C" fn(*mut c_void)>(b"confido_binding_v1_buffer_free")
                .map_err(|_| BindingError::UnsupportedAbi)?;
            let (mut out, mut size) = (std::ptr::null_mut(), 0);
            let code = call(
                self.handle,
                input.as_ptr(),
                input.len(),
                &mut out,
                &mut size,
            );
            let bytes = if code == 0 && !out.is_null() && size <= MAX_ENVELOPE {
                Some(std::slice::from_raw_parts(out, size).to_vec())
            } else {
                None
            };
            free(out.cast());
            status(code)?;
            serde_json::from_slice(&bytes.ok_or(BindingError::Internal)?)
                .map_err(|_| BindingError::Internal)
        }
    }
    /// Prepare exact exporter inputs; the caller supplies fresh randomness.
    pub fn prepare(
        &self,
        origin: &str,
        challenge: [u8; 32],
    ) -> Result<PreparedBinding, BindingError> {
        if origin.len() > MAX_ORIGIN_BYTES {
            return Err(BindingError::ResourceLimit);
        }
        self.invoke(
            b"confido_binding_v1_prepare",
            &serde_json::json!({"origin":origin,"challenge":challenge}),
        )
    }
    /// Delegate signature/binding checks to native Confido. The caller must
    /// discard expired/cancelled results before using its retained connection.
    pub fn complete(
        &self,
        state: &[u8],
        tls: TlsContext<'_>,
        response: &[u8],
    ) -> Result<VerifiedBinding, BindingError> {
        if [state.len(), tls.peer_certificate_der.len(), response.len()]
            .iter()
            .any(|n| *n > MAX_INPUT_BYTES)
        {
            return Err(BindingError::ResourceLimit);
        }
        // Bound the public exporter slice too, before serde allocates its array.
        if tls.exporter.len() != 32 {
            return Err(BindingError::InvalidContext);
        }
        #[derive(Deserialize)]
        struct Completed {
            profile: String,
        }
        let completed: Completed = self.invoke(
            b"confido_binding_v1_complete",
            &serde_json::json!({"state":state,"tls":tls,"response":response}),
        )?;
        Ok(VerifiedBinding {
            profile: completed.profile,
        })
    }
}
impl Drop for SessionBinding {
    fn drop(&mut self) {
        unsafe {
            if let Ok(close) = self
                .library
                .get::<unsafe extern "C" fn(u64)>(b"confido_binding_v1_close")
            {
                close(self.handle);
            }
        }
    }
}
