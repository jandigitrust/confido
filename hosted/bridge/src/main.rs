//! One isolated invocation over stdin/stdout; no files, network or ambient policy.
//!
//! Protocol v1 returns exact serialized result bytes in base64, or only a safe
//! invocation category. Go owns process deadlines and the outer service limits.
use confido::{
    PreparedVerifier, VerificationError, VerificationErrorKind, VerificationMaterial,
    VerificationRequest, MAX_BUNDLE,
};
use serde_json::{json, Value};
use std::io::{self, Read, Write};

fn main() {
    // Neither a panic nor a parser/provider diagnostic may echo supplied material.
    std::panic::set_hook(Box::new(|_| {}));
    let response =
        std::panic::catch_unwind(run).unwrap_or_else(|_| failure(VerificationErrorKind::Internal));
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &response).is_err() || stdout.flush().is_err() {
        std::process::exit(1);
    }
}

fn failure(kind: VerificationErrorKind) -> Value {
    json!({"bridge_version": 1, "kind": kind.as_str()})
}

/// Read at most one invocation budget before delegating validation to the core.
fn run() -> Value {
    let mut bytes = Vec::new();
    if io::stdin()
        .take(MAX_BUNDLE as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return failure(VerificationErrorKind::Internal);
    }
    if bytes.len() > MAX_BUNDLE {
        return failure(VerificationErrorKind::ResourceLimit);
    }
    match invoke(std::env::args().nth(1).as_deref(), &bytes) {
        Ok(payload) => json!({"bridge_version": 1, "payload_base64": base64::encode(payload)}),
        Err(error) => failure(error.kind()),
    }
}

/// Validation operations never appraise evidence or authenticate configuration.
fn invoke(operation: Option<&str>, bytes: &[u8]) -> Result<Vec<u8>, VerificationError> {
    match operation {
        Some("verify") => {
            let result = confido::verify_request_json(bytes)?;
            serde_json::to_vec(&result)
                .map_err(|_| VerificationError::new(VerificationErrorKind::Internal))
        }
        Some("validate-request") => {
            let request = VerificationRequest::from_json(bytes)?;
            PreparedVerifier::new(
                VerificationMaterial {
                    amd_chain_pem: request.amd_chain_pem,
                    vcek_der: request.vcek_der,
                    reference_json: request.reference_json,
                },
                request.policy_json,
            )?;
            Ok(Vec::new())
        }
        Some("validate-configuration") => {
            PreparedVerifier::from_json(bytes)?;
            Ok(Vec::new())
        }
        _ => Err(VerificationError::new(VerificationErrorKind::Internal)),
    }
}
