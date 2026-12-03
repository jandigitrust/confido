//! Explicit backend invocation followed by independent relying-party EAR admission.
use confido::{admit_result, AdmittedEar, Expectation, MAX_TOKEN};
use libloading::Library;
use std::{error::Error, ffi::c_void, path::Path};
pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub use confido;

/// The caller configures TLS credentials, CA roots and the connection pool.
pub struct HttpsClient(reqwest::Client);
impl HttpsClient {
    pub fn new(builder: reqwest::ClientBuilder, timeout: std::time::Duration) -> Result<Self> {
        if timeout.is_zero() || timeout > std::time::Duration::from_secs(120) {
            return Err(InvocationError("invalid_configuration").into());
        }
        Ok(Self(
            builder
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|_| InvocationError("invalid_configuration"))?,
        ))
    }
}
const ERROR_KINDS: &[&str] = &[
    "invalid_input",
    "invalid_context",
    "invalid_policy",
    "invalid_configuration",
    "invalid_material",
    "unsupported_profile",
    "unsupported_version",
    "unsupported_provider",
    "not_initialized",
    "closed",
    "capacity",
    "deadline",
    "cancelled",
    "resource_limit",
    "unauthorized",
    "transport",
    "internal",
];
#[derive(Debug)]
pub struct InvocationError(pub &'static str);
impl std::fmt::Display for InvocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "appraisal invocation failed: {}", self.0)
    }
}
impl Error for InvocationError {}
fn status(code: u32) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(InvocationError(
        ERROR_KINDS
            .get((code - 1) as usize)
            .copied()
            .unwrap_or("internal"),
    )
    .into())
}
fn transport(e: reqwest::Error) -> InvocationError {
    InvocationError(if e.is_timeout() {
        "deadline"
    } else {
        "transport"
    })
}
async fn response_bytes(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let success = response.status().is_success();
    let limit = if success { MAX_TOKEN } else { 4096 };
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        if chunk.len() > limit - bytes.len() {
            return Err(InvocationError("resource_limit").into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if !success {
        let error = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        let kind = error.as_ref().and_then(|e| e["kind"].as_str());
        return Err(InvocationError(
            ERROR_KINDS
                .iter()
                .copied()
                .find(|name| Some(*name) == kind)
                .unwrap_or("transport"),
        )
        .into());
    }
    Ok(bytes)
}
pub async fn appraise_remote(
    client: &HttpsClient,
    endpoint: &str,
    request: &[u8],
    key: &[u8],
    expected: &Expectation,
) -> Result<AdmittedEar> {
    validate_endpoint(endpoint)?;
    if request.len() > MAX_TOKEN {
        return Err(InvocationError("resource_limit").into());
    }
    if confido::sha256(request) != expected.request_sha256 {
        return Err(InvocationError("invalid_context").into());
    }
    let response = client
        .0
        .post(endpoint)
        .header("Content-Type", "application/json")
        .body(request.to_vec())
        .send()
        .await
        .map_err(transport)?;
    let token = response_bytes(response).await?;
    Ok(admit_result(&token, key, expected, now_unix()?)?)
}

/// Load an operator-approved native library once and retain its runtime for the
/// process lifetime. No evidence or peer key locator selects this path.
fn load_library(path: &Path) -> Result<&'static Library> {
    unsafe {
        static LIBS: std::sync::LazyLock<
            std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, &'static Library>>,
        > = std::sync::LazyLock::new(Default::default);
        let path = path
            .canonicalize()
            .map_err(|_| InvocationError("invalid_configuration"))?;
        let mut libs = LIBS.lock().map_err(|_| InvocationError("internal"))?;
        let library = match libs.get(&path) {
            Some(l) => *l,
            None => {
                let lib: &'static Library = Box::leak(Box::new(
                    Library::new(&path).map_err(|_| InvocationError("invalid_configuration"))?,
                ));
                libs.insert(path, lib);
                lib
            }
        };
        drop(libs);
        Ok(library)
    }
}

pub mod session_binding;

/// In-process Go C ABI 3. The library path and key/admission configuration are
/// operator-owned. The runtime stays loaded for process lifetime (Go requirement).
pub struct NativeEngine {
    library: &'static Library,
    handle: u64,
}
impl NativeEngine {
    pub fn new(path: &Path, configuration: &[u8]) -> Result<Self> {
        if configuration.len() > MAX_TOKEN {
            return Err(InvocationError("resource_limit").into());
        }
        unsafe {
            let library = load_library(path)?;
            let abi: libloading::Symbol<unsafe extern "C" fn() -> u32> =
                library.get(b"confido_abi_version")?;
            if abi() != 3 {
                return Err(InvocationError("unsupported_version").into());
            }
            let init: libloading::Symbol<unsafe extern "C" fn() -> u32> =
                library.get(b"confido_v3_runtime_init")?;
            status(init())?;
            let new: libloading::Symbol<unsafe extern "C" fn(*const u8, usize, *mut u64) -> u32> =
                library.get(b"confido_v3_engine_new")?;
            let mut handle = 0;
            status(new(
                configuration.as_ptr(),
                configuration.len(),
                &mut handle,
            ))?;
            Ok(Self { library, handle })
        }
    }
    /// Return the immutable selection already admitted by this local engine.
    /// The operator owns the library and configuration; this does not discover
    /// or authorize trust inputs from an attester or registry.
    pub fn selection(&self) -> Result<serde_json::Value> {
        unsafe {
            let selection: libloading::Symbol<
                unsafe extern "C" fn(u64, *mut *mut u8, *mut usize) -> u32,
            > = self.library.get(b"confido_v3_engine_selection")?;
            let free: libloading::Symbol<unsafe extern "C" fn(*mut c_void)> =
                self.library.get(b"confido_v3_buffer_free")?;
            let (mut output, mut length) = (std::ptr::null_mut(), 0usize);
            let code = selection(self.handle, &mut output, &mut length);
            let bytes = if output.is_null() || length > MAX_TOKEN {
                None
            } else {
                Some(std::slice::from_raw_parts(output, length).to_vec())
            };
            free(output.cast());
            status(code)?;
            Ok(serde_json::from_slice(
                &bytes.ok_or("invalid native selection")?,
            )?)
        }
    }
    pub fn appraise(
        &self,
        request: &[u8],
        key: &[u8],
        expected: &Expectation,
    ) -> Result<AdmittedEar> {
        static IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 63);
        let id = IDS
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |v| v.checked_add(1),
            )
            .map_err(|_| InvocationError("resource_limit"))?;
        self.invoke_attempt(id, 30000, request, key, expected)
    }
    pub fn cancel(&self, attempt: u64) -> Result<()> {
        unsafe {
            let cancel: libloading::Symbol<unsafe extern "C" fn(u64, u64) -> u32> =
                self.library.get(b"confido_v3_engine_cancel")?;
            status(cancel(self.handle, attempt))
        }
    }
    pub fn appraise_attempt(
        &self,
        attempt: u64,
        budget_ms: u32,
        request: &[u8],
        key: &[u8],
        expected: &Expectation,
    ) -> Result<AdmittedEar> {
        if attempt == 0 || attempt >= 1 << 63 {
            return Err(InvocationError("invalid_input").into());
        }
        self.invoke_attempt(attempt, budget_ms, request, key, expected)
    }
    fn invoke_attempt(
        &self,
        attempt: u64,
        budget_ms: u32,
        request: &[u8],
        key: &[u8],
        expected: &Expectation,
    ) -> Result<AdmittedEar> {
        if request.len() > MAX_TOKEN {
            return Err(InvocationError("resource_limit").into());
        }
        if confido::sha256(request) != expected.request_sha256 {
            return Err(InvocationError("invalid_context").into());
        }
        unsafe {
            let verify: libloading::Symbol<
                unsafe extern "C" fn(
                    u64,
                    u64,
                    u32,
                    *const u8,
                    usize,
                    *mut *mut u8,
                    *mut usize,
                ) -> u32,
            > = self.library.get(b"confido_v3_engine_verify")?;
            let free: libloading::Symbol<unsafe extern "C" fn(*mut c_void)> =
                self.library.get(b"confido_v3_buffer_free")?;
            let (mut output, mut length) = (std::ptr::null_mut(), 0usize);
            let code = verify(
                self.handle,
                attempt,
                budget_ms,
                request.as_ptr(),
                request.len(),
                &mut output,
                &mut length,
            );
            let token = if output.is_null() || length > MAX_TOKEN {
                None
            } else {
                Some(std::slice::from_raw_parts(output, length).to_vec())
            };
            free(output.cast());
            status(code)?;
            Ok(admit_result(
                &token.ok_or("invalid native output")?,
                key,
                expected,
                now_unix()?,
            )?)
        }
    }
}
impl Drop for NativeEngine {
    fn drop(&mut self) {
        unsafe {
            if let Ok(close) = self
                .library
                .get::<unsafe extern "C" fn(u64)>(b"confido_v3_engine_close")
            {
                close(self.handle)
            }
        }
    }
}
pub fn build_info() -> serde_json::Value {
    confido::build_info()
}

/// Collect from an explicitly selected producer, using caller-owned TLS/deadline
/// configuration. The returned wire container is untrusted until native appraisal.
pub async fn collect_snapshot(
    context: confido::SnapshotContext,
    client: &HttpsClient,
    endpoint: &str,
    nonce: &[u8],
    certificate_table: &[u8],
    material: &str,
    model: &str,
) -> Result<Vec<u8>> {
    validate_endpoint(endpoint)?;
    if nonce.len() != 32 {
        return Err(InvocationError("invalid_context").into());
    }
    let body = serde_json::to_vec(&serde_json::json!({"nonce":base64::encode(nonce)}))?;
    let response = client
        .0
        .post(endpoint)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(transport)?;
    let raw = response_bytes(response).await?;
    Ok(confido::snapshot_request_from_wire(
        context,
        &raw,
        certificate_table,
        nonce,
        material,
        model,
    )?)
}

pub fn now_unix() -> Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn validate_endpoint(endpoint: &str) -> Result<()> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| InvocationError("invalid_input"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(InvocationError("invalid_input").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_contract_and_abi_failures_preserve_categories() {
        for url in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/#key",
        ] {
            let err = validate_endpoint(url).unwrap_err();
            assert_eq!(
                err.downcast_ref::<InvocationError>().unwrap().0,
                "invalid_input"
            );
        }
        let catalog: serde_json::Value =
            serde_json::from_str(include_str!("../../../../contracts/capabilities.json")).unwrap();
        for (index, kind) in catalog["invocation_errors"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let err = status(index as u32 + 1).unwrap_err();
            assert_eq!(err.downcast_ref::<InvocationError>().unwrap().0, kind);
        }
    }
}
