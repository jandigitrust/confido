//! Browser-side EAR admission only; platform appraisal requires an explicit service.
use wasm_bindgen::prelude::*;
#[wasm_bindgen]
pub fn admit_result(
    token: &[u8],
    verifier_key: &[u8],
    expectation_json: &str,
    observed_at: f64,
) -> Result<String, JsValue> {
    if !observed_at.is_finite()
        || observed_at.fract() != 0.0
        || observed_at.abs() > 9007199254740991.0
    {
        return Err(JsValue::from_str("invalid local observation time"));
    }
    let expected = serde_json::from_str(expectation_json)
        .map_err(|_| JsValue::from_str("invalid local expectation"))?;
    let admitted = confido::admit_result(token, verifier_key, &expected, observed_at as i64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&admitted).map_err(|_| JsValue::from_str("result encoding failed"))
}
#[wasm_bindgen]
pub fn build_info() -> String {
    serde_json::json!({"core":confido::build_info(),"wrapper":{"version":env!("CARGO_PKG_VERSION"),"source_sha256":env!("CONFIDO_SOURCE_SHA256")}}).to_string()
}

#[wasm_bindgen]
pub fn snapshot_request_from_wire(
    context: &str,
    response: &[u8],
    certificate_table: &[u8],
    nonce: &[u8],
    material: &str,
    model: &str,
) -> Result<Vec<u8>, JsValue> {
    confido::snapshot_request_from_wire(
        context
            .parse()
            .map_err(|_| JsValue::from_str("unsupported snapshot context"))?,
        response,
        certificate_table,
        nonce,
        material,
        model,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn prepare_expectation(
    context: &str,
    request: &[u8],
    nonce: &[u8],
    material: &str,
    model: &str,
    not_before: f64,
    not_after: f64,
) -> Result<String, JsValue> {
    for t in [not_before, not_after] {
        if !t.is_finite() || t.fract() != 0.0 || t.abs() > 9007199254740991.0 {
            return Err(JsValue::from_str("invalid local time bounds"));
        }
    }
    let e = confido::Expectation::for_request(
        context
            .parse()
            .map_err(|_| JsValue::from_str("unsupported snapshot context"))?,
        request,
        nonce,
        material,
        model,
        not_before as i64,
        not_after as i64,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&e).map_err(|_| JsValue::from_str("expectation encoding failed"))
}

#[wasm_bindgen]
pub fn snapshot_profile(context: &str) -> Result<String, JsValue> {
    context
        .parse::<confido::SnapshotContext>()
        .map(|c| c.profile().to_owned())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}
