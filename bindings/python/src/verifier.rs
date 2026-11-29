//! Offline verification API exposed by the unified Python SDK.
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

pyo3::create_exception!(_native, VerificationError, PyValueError);
pyo3::create_exception!(_native, VerificationInternalError, PyRuntimeError);

/// Preserve ValueError compatibility for invocation failures and expose the core
/// category without forwarding potentially sensitive parser/provider diagnostics.
fn error(py: Python<'_>, failure: confido::VerificationError) -> PyErr {
    let exception = if failure.kind() == confido::VerificationErrorKind::Internal {
        VerificationInternalError::new_err(failure.to_string())
    } else {
        VerificationError::new_err(failure.to_string())
    };
    match exception.value(py).setattr("kind", failure.kind().as_str()) {
        Ok(()) => exception,
        Err(error) => error,
    }
}

fn internal(py: Python<'_>, failure: impl ToString) -> PyErr {
    error(
        py,
        confido::VerificationError::new(confido::VerificationErrorKind::Internal)
            .with_private_details(failure.to_string()),
    )
}

fn json_value(py: Python<'_>, value: &impl serde::Serialize) -> PyResult<Py<PyAny>> {
    let encoded = serde_json::to_string(value).map_err(|e| internal(py, e))?;
    Ok(py
        .import("json")?
        .call_method1("loads", (encoded,))?
        .unbind())
}
#[pyfunction]
#[pyo3(signature=(report,amd_chain,vcek,reference,policy,expected_nonce,evaluation_time))]
// Preserve the stable Python call signature for verifier inputs and context.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    py: Python<'_>,
    report: &[u8],
    amd_chain: &[u8],
    vcek: &[u8],
    reference: &[u8],
    policy: &[u8],
    expected_nonce: &[u8],
    evaluation_time: i64,
) -> PyResult<Py<PyAny>> {
    let context = confido::VerificationContext::new(expected_nonce, evaluation_time)
        .map_err(|e| error(py, e))?;
    let r = py
        .detach(|| {
            confido::verify(
                confido::VerificationInput {
                    report_json: report,
                    amd_chain_pem: amd_chain,
                    vcek_der: vcek,
                    reference_json: reference,
                },
                policy,
                &context,
            )
        })
        .map_err(|e| error(py, e))?;
    json_value(py, &r)
}
#[pyfunction]
pub fn inspect_requirements(py: Python<'_>, report: &[u8]) -> PyResult<Py<PyAny>> {
    let r = confido::inspect_requirements(report).map_err(|e| error(py, e))?;
    json_value(py, &r)
}

/// Appraise Confido's canonical request envelope using the portable decoder.
/// The caller must approve its policy and select its expected nonce/time locally.
/// Do not adopt these values from a peer-supplied envelope. For peer evidence,
/// use verify with independently supplied local policy and context.
#[pyfunction]
pub fn verify_request_json(py: Python<'_>, request: &[u8]) -> PyResult<Py<PyAny>> {
    let result = py
        .detach(|| confido::verify_request_json(request))
        .map_err(|e| error(py, e))?;
    json_value(py, &result)
}

#[pyfunction]
pub fn supported_profiles(py: Python<'_>) -> PyResult<Py<PyAny>> {
    json_value(py, &confido::supported_profiles())
}
