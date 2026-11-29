//! Browser representation checks and safe JavaScript mappings of core errors.
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = Error)]
    type VerifierError;
    #[wasm_bindgen(constructor, js_class = Error)]
    fn new(message: &str) -> VerifierError;
    #[wasm_bindgen(method, setter, js_name = kind)]
    fn set_kind(this: &VerifierError, kind: &str);
}

fn error(failure: confido::VerificationError) -> JsValue {
    let error = VerifierError::new(&failure.to_string());
    error.set_kind(failure.kind().as_str());
    error.into()
}

fn internal(failure: impl ToString) -> JsValue {
    error(
        confido::VerificationError::new(confido::VerificationErrorKind::Internal)
            .with_private_details(failure.to_string()),
    )
}
#[wasm_bindgen]
pub fn verify(
    report: &[u8],
    amd_chain: &[u8],
    vcek: &[u8],
    reference: &[u8],
    policy: &[u8],
    expected_nonce: &[u8],
    evaluation_time: f64,
) -> Result<String, JsValue> {
    if !evaluation_time.is_finite()
        || evaluation_time.fract() != 0.0
        || evaluation_time.abs() > 9007199254740991.0
    {
        return Err(error(confido::VerificationError::new(
            confido::VerificationErrorKind::InvalidContext,
        )));
    }
    let context =
        confido::VerificationContext::new(expected_nonce, evaluation_time as i64).map_err(error)?;
    let r = confido::verify(
        confido::VerificationInput {
            report_json: report,
            amd_chain_pem: amd_chain,
            vcek_der: vcek,
            reference_json: reference,
        },
        policy,
        &context,
    )
    .map_err(error)?;
    serde_json::to_string(&r).map_err(internal)
}
#[wasm_bindgen]
pub fn inspect_requirements(report: &[u8]) -> Result<String, JsValue> {
    serde_json::to_string(&confido::inspect_requirements(report).map_err(error)?).map_err(internal)
}

#[wasm_bindgen]
/// Appraise a caller-controlled envelope whose policy and context are approved locally.
/// Peer evidence must use `verify` with independent local policy and context.
pub fn verify_request_json(request: &[u8]) -> Result<String, JsValue> {
    let result = confido::verify_request_json(request).map_err(error)?;
    serde_json::to_string(&result).map_err(internal)
}

/// Let the public JS adapter reject oversized requests before wasm-bindgen copies
/// their bytes into WASM memory. The portable verifier owns the actual budget.
#[wasm_bindgen]
pub fn max_request_json_bytes() -> usize {
    confido::MAX_BUNDLE
}

#[wasm_bindgen]
pub fn supported_profiles() -> Result<String, JsValue> {
    serde_json::to_string(&confido::supported_profiles()).map_err(internal)
}

#[wasm_bindgen]
pub fn build_info() -> String {
    serde_json::json!({
        "core": confido::build_info(),
        "wrapper": {
            "version": env!("CARGO_PKG_VERSION"),
            "source_sha256": env!("CONFIDO_SOURCE_SHA256"),
            "target": env!("CONFIDO_TARGET"),
            "rustc": env!("CONFIDO_RUSTC"),
            "flags": env!("CONFIDO_BUILD_FLAGS"),
            "features": env!("CONFIDO_BUILD_FEATURES"),
            "build_profile": env!("CONFIDO_BUILD_PROFILE"),
        },
    })
    .to_string()
}
