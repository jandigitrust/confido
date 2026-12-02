//! Python maps the relying-party result API; evidence appraisal is a backend call.
use pyo3::{exceptions::PyValueError, prelude::*};
#[pyfunction]
fn admit_result(
    token: Vec<u8>,
    verifier_key: Vec<u8>,
    expectation_json: &str,
    observed_at: i64,
) -> PyResult<String> {
    let expected = serde_json::from_str(expectation_json)
        .map_err(|_| PyValueError::new_err("invalid local expectation"))?;
    let admitted = confido::admit_result(&token, &verifier_key, &expected, observed_at)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&admitted).map_err(|_| PyValueError::new_err("result encoding failed"))
}
#[pyfunction]
fn snapshot_profile(context: &str) -> PyResult<&'static str> {
    context
        .parse::<confido::SnapshotContext>()
        .map(|c| c.profile())
        .map_err(|e| PyValueError::new_err(e.to_string()))
}
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(snapshot_profile, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(admit_result, m)?)?;
    m.add_function(wrap_pyfunction!(build_info, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_expectation, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_request_from_wire, m)?)?;
    Ok(())
}

#[pyfunction]
fn snapshot_request_from_wire(
    context: &str,
    response: Vec<u8>,
    certificate_table: Vec<u8>,
    nonce: Vec<u8>,
    material: &str,
    model: &str,
) -> PyResult<Vec<u8>> {
    confido::snapshot_request_from_wire(
        context
            .parse()
            .map_err(|_| PyValueError::new_err("unsupported snapshot context"))?,
        &response,
        &certificate_table,
        &nonce,
        material,
        model,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn prepare_expectation(
    context: &str,
    request: Vec<u8>,
    nonce: Vec<u8>,
    material: &str,
    model: &str,
    not_before: i64,
    not_after: i64,
) -> PyResult<String> {
    let e = confido::Expectation::for_request(
        context
            .parse()
            .map_err(|_| PyValueError::new_err("unsupported snapshot context"))?,
        &request,
        &nonce,
        material,
        model,
        not_before,
        not_after,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&e).map_err(|_| PyValueError::new_err("expectation encoding failed"))
}

#[pyfunction]
fn build_info() -> String {
    serde_json::json!({"core":confido::build_info(),"wrapper":{"version":env!("CARGO_PKG_VERSION"),"source_sha256":env!("CONFIDO_SOURCE_SHA256")}}).to_string()
}
