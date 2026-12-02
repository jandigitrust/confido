//! Shared data-only adapter for Evidence wire-v1 Azure HCL snapshots.
//! This parses an unsigned container, never authenticates facts or appraises it.
use crate::{AdmissionError, CONTEXT, MAX_TOKEN, PRODUCER_PROFILE};
use serde_json::{json, Value};
fn bytes(value: &Value) -> Result<Vec<u8>, AdmissionError> {
    let array = value.as_array().ok_or(AdmissionError::Malformed)?;
    if array.len() > MAX_TOKEN {
        return Err(AdmissionError::Limit);
    };
    array
        .iter()
        .map(|v| {
            v.as_u64()
                .filter(|n| *n <= 255)
                .map(|n| n as u8)
                .ok_or(AdmissionError::Malformed)
        })
        .collect()
}
/// Caller supplies independently admitted selection and challenge; none is read
/// from a quote or fetched from the attester as authority. Single SHA256 bank.
pub fn snapshot_request_from_wire(
    response: &[u8],
    certificate_table: &[u8],
    nonce: &[u8],
    material: &str,
    model: &str,
) -> Result<Vec<u8>, AdmissionError> {
    request_for_context(response, certificate_table, nonce, material, model, CONTEXT)
}

/// Encode the same original wire bytes for an explicitly selected native context.
pub fn request_for_context(
    response: &[u8],
    certificate_table: &[u8],
    nonce: &[u8],
    material: &str,
    model: &str,
    context: &str,
) -> Result<Vec<u8>, AdmissionError> {
    let profile = match context {
        CONTEXT => PRODUCER_PROFILE,
        crate::MEASURED_CONTEXT => crate::MEASURED_PROFILE,
        _ => return Err(AdmissionError::Unsupported),
    };
    if response.len() > MAX_TOKEN || certificate_table.len() > MAX_TOKEN {
        return Err(AdmissionError::Limit);
    }
    if nonce.len() != 32 || material.len() != 64 || model.len() != 64 {
        return Err(AdmissionError::Malformed);
    }
    let wire: Value = serde_json::from_slice(response).map_err(|_| AdmissionError::Malformed)?;
    if wire["profile"] != "azure-snp-vtpm-ima/1" || wire["wireVersion"] != 1 {
        return Err(AdmissionError::Unsupported);
    }
    let ev = &wire["evidence"];
    let banks = ev["quote"]["pcr_banks"]
        .as_array()
        .ok_or(AdmissionError::Malformed)?;
    if banks.len() != 1 || banks[0]["algo"] != "Sha256" {
        return Err(AdmissionError::Unsupported);
    }
    let pcrs: Vec<String> = banks[0]["pcr_values"]
        .as_array()
        .ok_or(AdmissionError::Malformed)?
        .iter()
        .map(|v| bytes(v).map(base64::encode))
        .collect::<Result<_, _>>()?;
    let certificate = bytes(&wire["certificate"])?;
    // Wire-v1 transports PEM. Converting its public container is not X.509 trust.
    let text = std::str::from_utf8(&certificate).map_err(|_| AdmissionError::Malformed)?;
    let body = text
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or(AdmissionError::Malformed)?;
    let der = base64::decode(body.split_whitespace().collect::<String>())
        .map_err(|_| AdmissionError::Malformed)?;
    let request = json!({"schema_version":4,"context":context,"nonce":base64::encode(nonce),"material_sha256":material,"model_sha256":model,"evidence":{"profile":profile,"hcl":base64::encode(bytes(&ev["report"])?),"certificates":base64::encode(certificate_table),"certificate_der":base64::encode(der),"quote_message":base64::encode(bytes(&ev["quote"]["message"])?),"quote_signature":base64::encode(bytes(&ev["quote"]["signature"])?),"sha256_pcrs":pcrs,"ima":ev["ima_measurements"]}});
    let raw = serde_json::to_vec(&request).map_err(|_| AdmissionError::Malformed)?;
    if raw.len() > MAX_TOKEN {
        return Err(AdmissionError::Limit);
    };
    Ok(raw)
}

impl crate::Expectation {
    /// Freeze request/evidence byte identity while checking separately retained
    /// challenge and approved selectors. Parsing here establishes no evidence fact.
    pub fn for_request(
        raw: &[u8],
        nonce: &[u8],
        material: &str,
        model: &str,
        not_before: i64,
        not_after: i64,
    ) -> Result<Self, AdmissionError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request<'a> {
            schema_version: u32,
            context: String,
            nonce: String,
            material_sha256: String,
            model_sha256: String,
            #[serde(borrow)]
            evidence: &'a serde_json::value::RawValue,
        }
        if raw.len() > MAX_TOKEN {
            return Err(AdmissionError::Limit);
        }
        let r: Request<'_> = serde_json::from_slice(raw).map_err(|_| AdmissionError::Malformed)?;
        if r.schema_version != 4 || !matches!(r.context.as_str(), CONTEXT | crate::MEASURED_CONTEXT)
        {
            return Err(AdmissionError::Unsupported);
        }
        if nonce.len() != 32
            || base64::decode(r.nonce).map_err(|_| AdmissionError::Malformed)? != nonce
            || r.material_sha256 != material
            || r.model_sha256 != model
        {
            return Err(AdmissionError::Unrelated);
        }
        if not_before > not_after {
            return Err(AdmissionError::Time);
        }
        Ok(Self {
            context: r.context,
            nonce: base64::encode_config(nonce, base64::URL_SAFE),
            request_sha256: crate::sha256(raw),
            evidence_sha256: crate::sha256(r.evidence.get().as_bytes()),
            material_sha256: material.into(),
            model_sha256: model.into(),
            not_before,
            not_after,
        })
    }
}
