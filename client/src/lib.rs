//! Explicit backend invocation followed by independent relying-party EAR admission.
use confido::{admit_result, AdmittedEar, Expectation, MAX_TOKEN};
use libloading::Library;
use std::{error::Error, ffi::c_void, path::Path};
pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub use confido;

/// Caller-configured TLS with mandatory HTTPS, no redirects and a bounded timeout.
pub struct HttpsClient(reqwest::Client);
impl HttpsClient {
    pub fn new(builder: reqwest::ClientBuilder, timeout: std::time::Duration) -> Result<Self> {
        if timeout.is_zero() || timeout > std::time::Duration::from_secs(120) {
            return Err("invalid HTTPS timeout".into());
        }
        Ok(Self(
            builder
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()?,
        ))
    }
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
        return Err("request size limit".into());
    }
    if confido::sha256(request) != expected.request_sha256 {
        return Err("request identity mismatch".into());
    }
    let mut response = client
        .0
        .post(endpoint)
        .header("Content-Type", "application/json")
        .body(request.to_vec())
        .send()
        .await?
        .error_for_status()?;
    let mut token = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if token.len() + chunk.len() > MAX_TOKEN {
            return Err("response size limit".into());
        };
        token.extend_from_slice(&chunk)
    }
    Ok(admit_result(&token, key, expected, now_unix()?)?)
}

/// In-process Go C ABI 2. The library path and key/admission configuration are
/// operator-owned. The runtime stays loaded for process lifetime (Go requirement).
pub struct NativeEngine {
    library: &'static Library,
    handle: u64,
}
impl NativeEngine {
    pub fn new(path: &Path, configuration: &[u8]) -> Result<Self> {
        if configuration.len() > MAX_TOKEN {
            return Err("configuration size limit".into());
        }
        unsafe {
            let library = Box::leak(Box::new(Library::new(path)?));
            let abi: libloading::Symbol<unsafe extern "C" fn() -> u32> =
                library.get(b"confido_abi_version")?;
            if abi() != 2 {
                return Err("unsupported native ABI".into());
            }
            let init: libloading::Symbol<unsafe extern "C" fn() -> u32> =
                library.get(b"confido_v2_runtime_init")?;
            if init() != 0 {
                return Err("runtime initialization failed".into());
            }
            let new: libloading::Symbol<unsafe extern "C" fn(*const u8, usize) -> u64> =
                library.get(b"confido_v2_engine_new")?;
            let handle = new(configuration.as_ptr(), configuration.len());
            if handle == 0 {
                return Err("engine admission failed".into());
            };
            Ok(Self { library, handle })
        }
    }
    pub fn appraise(
        &self,
        request: &[u8],
        key: &[u8],
        expected: &Expectation,
    ) -> Result<AdmittedEar> {
        if request.len() > MAX_TOKEN {
            return Err("request size limit".into());
        }
        if confido::sha256(request) != expected.request_sha256 {
            return Err("request identity mismatch".into());
        }
        unsafe {
            let verify: libloading::Symbol<
                unsafe extern "C" fn(u64, *const u8, usize, *mut *mut u8, *mut usize) -> u32,
            > = self.library.get(b"confido_v2_engine_verify")?;
            let free: libloading::Symbol<unsafe extern "C" fn(*mut c_void)> =
                self.library.get(b"confido_v2_buffer_free")?;
            let (mut output, mut length) = (std::ptr::null_mut(), 0usize);
            let code = verify(
                self.handle,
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
            if code != 0 {
                return Err("native invocation failed".into());
            }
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
                .get::<unsafe extern "C" fn(u64)>(b"confido_v2_engine_close")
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
        return Err("independent 32-byte challenge required".into());
    }
    let body = serde_json::to_vec(&serde_json::json!({"nonce":base64::encode(nonce)}))?;
    let mut response = client
        .0
        .post(endpoint)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if raw.len() + chunk.len() > MAX_TOKEN {
            return Err("producer response size limit".into());
        };
        raw.extend_from_slice(&chunk)
    }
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
    let url = reqwest::Url::parse(endpoint)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("explicit HTTPS endpoint without credentials/fragment required".into());
    }
    Ok(())
}
