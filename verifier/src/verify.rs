use crate::{
    crypto, formats, reference::ReferenceValues, result::Stage, Status, VerificationError,
    VerificationErrorKind as ErrorKind, VerificationResult, ASSURANCE_SCOPE, POLICY_SCHEMA_VERSION,
};
use evidence_protocol::{AttestationResponse, EvidenceEnvelope, PROFILE, WIRE_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::json;
pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub const MAX_METADATA: usize = 64 * 1024;
pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
pub fn sha256(b: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub repository: String,
    pub commit: String,
    pub path: String,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPolicy {
    pub product: String,
    pub ark_sha256: String,
    pub minimum_tcb: [u8; 4],
    pub launch_measurement: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierPolicy {
    pub schema_version: u32,
    pub profile: String,
    pub platform: PlatformPolicy,
    pub reference: Reference,
}
impl VerifierPolicy {
    /// Decode and validate a bounded, locally selected policy without changing its bytes.
    pub fn from_json(bytes: &[u8]) -> Result<Self, VerificationError> {
        if bytes.len() > MAX_METADATA {
            return Err(VerificationError::new(ErrorKind::ResourceLimit));
        }
        crate::support::check_schema_version(
            bytes,
            POLICY_SCHEMA_VERSION,
            ErrorKind::InvalidPolicy,
        )?;
        let policy: Self = serde_json::from_slice(bytes).map_err(|e| {
            VerificationError::new(ErrorKind::InvalidPolicy).with_private_details(e.to_string())
        })?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), VerificationError> {
        fn hex(s: &str, n: usize) -> bool {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        fn safe(s: &str) -> bool {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        }
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(VerificationError::new(ErrorKind::UnsupportedVersion));
        }
        if self.profile != PROFILE {
            return Err(VerificationError::new(ErrorKind::UnsupportedProfile));
        }
        if !["Milan", "Genoa"].contains(&self.platform.product.as_str()) {
            return Err(VerificationError::new(ErrorKind::InvalidPolicy));
        }
        if !hex(&self.platform.ark_sha256, 64)
            || !hex(&self.platform.launch_measurement, 96)
            || !hex(&self.reference.sha256, 64)
            || !hex(&self.reference.commit, 40)
            || self.reference.repository.split('/').count() != 2
            || !self.reference.repository.split('/').all(safe)
            || !self.reference.path.split('/').all(safe)
        {
            return Err(VerificationError::new(ErrorKind::InvalidPolicy));
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug)]
pub struct VerificationInput<'a> {
    pub report_json: &'a [u8],
    pub amd_chain_pem: &'a [u8],
    pub vcek_der: &'a [u8],
    pub reference_json: &'a [u8],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationContext {
    pub expected_nonce: [u8; 32],
    pub evaluation_unix_seconds: i64,
}
impl VerificationContext {
    /// Construct context at a byte/language boundary; no clock or nonce is inferred.
    pub fn new(
        expected_nonce: &[u8],
        evaluation_unix_seconds: i64,
    ) -> Result<Self, VerificationError> {
        let expected_nonce = expected_nonce
            .try_into()
            .map_err(|_| VerificationError::new(ErrorKind::InvalidContext))?;
        let context = Self {
            expected_nonce,
            evaluation_unix_seconds,
        };
        context.validate()?;
        Ok(context)
    }

    pub fn validate(&self) -> Result<(), VerificationError> {
        if !(0..=253402300799).contains(&self.evaluation_unix_seconds) {
            return Err(VerificationError::new(ErrorKind::InvalidContext));
        }
        Ok(())
    }
}
#[derive(Serialize)]
pub struct Requirements {
    pub trusted: bool,
    pub profile: String,
    pub product: Option<String>,
    pub chip_id: String,
    pub tcb: [u8; 4],
}
pub fn inspect_requirements(report_json: &[u8]) -> Result<Requirements, VerificationError> {
    if report_json.len() > MAX_BODY {
        return Err(VerificationError::new(ErrorKind::ResourceLimit));
    }
    let envelope: EvidenceEnvelope = serde_json::from_slice(report_json).map_err(|e| {
        VerificationError::new(ErrorKind::InvalidInput).with_private_details(e.to_string())
    })?;
    if envelope.profile != PROFILE {
        return Err(VerificationError::new(ErrorKind::UnsupportedProfile));
    }
    if envelope.wire_version != WIRE_VERSION {
        return Err(VerificationError::new(ErrorKind::UnsupportedVersion));
    }
    let response: AttestationResponse = serde_json::from_slice(report_json).map_err(|e| {
        VerificationError::new(ErrorKind::InvalidInput).with_private_details(e.to_string())
    })?;
    let snp = formats::snp(&response.evidence.report)
        .map_err(|e| VerificationError::new(ErrorKind::InvalidInput).with_private_details(e))?;
    let product = snp.product_hint().map_err(|e| {
        VerificationError::new(ErrorKind::UnsupportedProfile).with_private_details(e)
    })?;
    Ok(Requirements {
        trusted: false,
        profile: PROFILE.into(),
        product: product.map(str::to_owned),
        chip_id: hex::encode(snp.chip),
        tcb: snp.tcb,
    })
}
/// Appraise exact input bytes against local policy and explicit context.
/// Invocation errors are typed; rejected or incomplete evidence is an `Ok` result.
pub fn verify(
    input: VerificationInput<'_>,
    policy_json: &[u8],
    context: &VerificationContext,
) -> Result<VerificationResult, VerificationError> {
    validate_input_sizes(input, policy_json)?;
    context.validate()?;
    let policy = VerifierPolicy::from_json(policy_json)?;
    Ok(appraise(input, policy_json, &policy, context))
}

pub(crate) fn validate_input_sizes(
    input: VerificationInput<'_>,
    policy_json: &[u8],
) -> Result<(), VerificationError> {
    if input.report_json.len() > MAX_BODY
        || input.reference_json.len() > MAX_BODY
        || input.amd_chain_pem.len() > MAX_METADATA
        || input.vcek_der.len() > MAX_METADATA
        || policy_json.len() > MAX_METADATA
    {
        return Err(VerificationError::new(ErrorKind::ResourceLimit));
    }
    Ok(())
}

// Called only after bounds/context checks and authoritative policy validation.
// PreparedVerifier holds its policy/material immutably after construction.
pub(crate) fn appraise(
    input: VerificationInput<'_>,
    policy_json: &[u8],
    p: &VerifierPolicy,
    context: &VerificationContext,
) -> VerificationResult {
    let mut r = new_result(input, policy_json, p, context);
    if let Some(response) = extract_evidence(input, &mut r) {
        if let Some(facts) = verify_platform_integrity(input, p, context, &response, &mut r) {
            if apply_platform_policy(p, &facts, &mut r).is_some()
                && verify_quote_integrity(context, &response, &mut r).is_some()
            {
                appraise_reference(input.reference_json, p, &response, &mut r);
            }
        }
    }
    r
}

pub(crate) fn new_result(
    input: VerificationInput<'_>,
    policy_json: &[u8],
    p: &VerifierPolicy,
    context: &VerificationContext,
) -> VerificationResult {
    VerificationResult {
        schema_version: 2,
        scope: ASSURANCE_SCOPE.into(),
        status: Status::InvalidEvidence,
        reason: "not_evaluated".into(),
        profile: PROFILE.into(),
        wire_version: WIRE_VERSION,
        evaluated_at: context.evaluation_unix_seconds,
        expected_nonce_base64: base64::encode(context.expected_nonce),
        report_sha256: sha256(input.report_json),
        policy_sha256: sha256(policy_json),
        input_sha256: json!({
            "amd_chain_pem": sha256(input.amd_chain_pem),
            "vcek_der": sha256(input.vcek_der),
            "reference_json": sha256(input.reference_json),
        }),
        reference: p.reference.clone(),
        checks: vec![],
        verified_claims: json!({}),
        verified_artifacts: json!({}),
        bindings: json!({
            "challenge_matches": false,
            "certificate_bound": false,
            "ima_log_bound": false,
        }),
        coverage: json!({
            "ima_entries": 0,
            "description": "Enrolled boot aggregate and kernel modules; no application/model/GPU coverage",
        }),
        limitations: vec![
            "Evidence only: transport peer, service identity and application admission are not evaluated".into(),
            "Challenge equality is not an independent freshness assertion".into(),
            "No TLS session binding or relay resistance claim".into(),
            "AMD revocation/security-advisory updates are not automatically checked".into(),
            "TCB floor and launch measurement are operator enrollments, not vulnerability-free certification".into(),
            "Guest collector/key custody and subsequent state changes remain assumptions".into(),
            "GPU and external inference are not appraised".into(),
        ],
    }
}
/// SNP facts may be constructed only after endorsement and SNP signature checks.
pub(crate) struct PlatformFacts {
    vmpl: u32,
    policy: u64,
    measurement: Vec<u8>,
    tcb: [u8; 4],
}
macro_rules! check {
    ($r:ident, $stage:expr,$status:expr,$reason:expr,$expr:expr) => {
        match $expr {
            Ok(v) => v,
            Err(e) => {
                $r.fail($stage, $status, $reason, e.to_string());
                return None;
            }
        }
    };
}

/// Decode untrusted evidence and enforce the original input/profile gates.
pub(crate) fn extract_evidence(
    i: VerificationInput<'_>,
    r: &mut VerificationResult,
) -> Option<AttestationResponse> {
    for (name, data) in [
        ("report", i.report_json),
        ("amd_chain", i.amd_chain_pem),
        ("vcek", i.vcek_der),
        ("reference", i.reference_json),
    ] {
        if data.is_empty() {
            r.fail(
                Stage::Input,
                Status::IncompleteInput,
                "missing_input",
                name.into(),
            );
            return None;
        }
    }
    let envelope: EvidenceEnvelope = check!(
        r,
        Stage::Profile,
        Status::InvalidEvidence,
        "malformed_evidence",
        serde_json::from_slice(i.report_json)
    );
    if !envelope.is_supported() {
        r.fail(
            Stage::Profile,
            Status::UnsupportedProfile,
            "unsupported_wire_version",
            "Unsupported report profile/version".into(),
        );
        return None;
    }
    let response: AttestationResponse = check!(
        r,
        Stage::Evidence,
        Status::InvalidEvidence,
        "malformed_evidence",
        serde_json::from_slice(i.report_json)
    );
    if response.certificate.len() > MAX_METADATA
        || response.evidence.ima_measurements.len() > 16384
        || response.evidence.module_load_order.order.len() > 16384
    {
        r.fail(
            Stage::Input,
            Status::InvalidEvidence,
            "input_too_large",
            "Certificate/IMA limits exceeded".into(),
        );
        return None;
    }
    Some(response)
}
/// Authenticate caller-selected endorsements and establish SNP facts.
pub(crate) fn verify_platform_integrity(
    i: VerificationInput<'_>,
    p: &VerifierPolicy,
    c: &VerificationContext,
    response: &AttestationResponse,
    r: &mut VerificationResult,
) -> Option<PlatformFacts> {
    let snp = check!(
        r,
        Stage::SnpReport,
        Status::InvalidEvidence,
        "malformed_hcl",
        formats::snp(&response.evidence.report)
    );
    let product_hint = check!(
        r,
        Stage::SnpReport,
        Status::UnsupportedProfile,
        "unsupported_processor",
        snp.product_hint()
    );
    if product_hint.is_some_and(|product| product != p.platform.product) {
        r.fail(
            Stage::SnpReport,
            Status::PolicyMismatch,
            "platform_product_mismatch",
            "Signed SNP processor differs from enrolled product".into(),
        );
        return None;
    }
    let chain = check!(
        r,
        Stage::Endorsements,
        Status::InvalidEvidence,
        "invalid_endorsements",
        crypto::pem(i.amd_chain_pem, 2)
    );
    if sha256(&chain[1]) != p.platform.ark_sha256 {
        r.fail(
            Stage::Endorsements,
            Status::InvalidEvidence,
            "endorsement_chain_invalid",
            "AMD root differs from enrolled anchor".into(),
        );
        return None;
    }
    let ask = check!(
        r,
        Stage::Endorsements,
        Status::InvalidEvidence,
        "invalid_endorsements",
        crypto::cert(&chain[0])
    );
    let ark = check!(
        r,
        Stage::Endorsements,
        Status::InvalidEvidence,
        "invalid_endorsements",
        crypto::cert(&chain[1])
    );
    let vcek = check!(
        r,
        Stage::Endorsements,
        Status::InvalidEvidence,
        "invalid_endorsements",
        crypto::cert(i.vcek_der)
    );
    check!(
        r,
        Stage::Endorsements,
        Status::InvalidEvidence,
        "endorsement_chain_invalid",
        crypto::chain(&ark, &ask, &vcek, c.evaluation_unix_seconds)
    );
    r.pass(
        Stage::Endorsements,
        "Pinned AMD ARK → ASK → VCEK chain and certificate validity verified",
    );
    check!(
        r,
        Stage::SnpSignature,
        Status::InvalidEvidence,
        "snp_signature_invalid",
        crypto::snp_signature(&snp, &vcek)
    );
    r.pass(
        Stage::SnpSignature,
        "VCEK verified the SNP report signature",
    );
    if snp.tcb != snp.committed {
        r.fail(
            Stage::VcekCorrespondence,
            Status::InvalidEvidence,
            "snp_tcb_inconsistent",
            "Reported/committed TCB mismatch".into(),
        );
        return None;
    }
    check!(
        r,
        Stage::VcekCorrespondence,
        Status::InvalidEvidence,
        "endorsement_report_mismatch",
        correspondence(&snp, &vcek, &p.platform.product)
    );
    r.pass(
        Stage::VcekCorrespondence,
        "Signed SNP product, chip ID and TCB match VCEK extensions",
    );
    Some(PlatformFacts {
        vmpl: snp.vmpl.into(),
        policy: snp.policy,
        measurement: snp.measurement.to_vec(),
        tcb: snp.tcb,
    })
}
/// Apply enrollment before attempting downstream HCL/quote checks, as before.
pub(crate) fn apply_platform_policy(
    p: &VerifierPolicy,
    facts: &PlatformFacts,
    r: &mut VerificationResult,
) -> Option<()> {
    if facts.vmpl != 0
        || facts.policy & (1 << 19 | 1 << 18) != 0
        || hex::encode(&facts.measurement) != p.platform.launch_measurement
        || facts
            .tcb
            .iter()
            .zip(p.platform.minimum_tcb)
            .any(|(a, b)| *a < b)
    {
        r.fail(
            Stage::PlatformPolicy,
            Status::PolicyMismatch,
            "platform_policy_mismatch",
            "VMPL/debug/migration/launch measurement/TCB policy mismatch".into(),
        );
        return None;
    }
    r.pass(
        Stage::PlatformPolicy,
        "Enrolled launch measurement and minimum TCB; VMPL 0, debug/migration disabled",
    );
    r.verified_claims = json!({
        "platform": {
            "stage": "snp_signature",
            "product": p.platform.product,
            "reported_tcb": facts.tcb,
            "launch_measurement": hex::encode(&facts.measurement),
        },
    });
    Some(())
}
/// Establish HCL -> AK -> quote -> nonce/certificate/IMA/PCR relationships.
pub(crate) fn verify_quote_integrity(
    c: &VerificationContext,
    response: &AttestationResponse,
    r: &mut VerificationResult,
) -> Option<()> {
    let h = check!(
        r,
        Stage::HclKey,
        Status::InvalidEvidence,
        "malformed_hcl",
        formats::hcl(&response.evidence.report)
    );
    if h.var_hash != h.snp.report_data[..32] {
        r.fail(
            Stage::HclKey,
            Status::InvalidEvidence,
            "hcl_binding_invalid",
            "HCL hash differs from SNP report_data".into(),
        );
        return None;
    }
    r.pass(
        Stage::HclKey,
        "AK extracted from SNP-authenticated HCL metadata",
    );
    r.verified_artifacts["vtpm_key_sha256"] = json!(sha256(&h.spki));
    let quote = check!(
        r,
        Stage::QuoteSignature,
        Status::InvalidEvidence,
        "quote_binding_invalid",
        formats::quote_signature(&response.evidence.quote, &h.n, &h.e)
    );
    r.pass(
        Stage::QuoteSignature,
        "AK signature and TPM quote header verified",
    );
    let cert_der = check!(
        r,
        Stage::Certificate,
        Status::InvalidEvidence,
        "invalid_certificate",
        crypto::pem(&response.certificate, 1)
    )
    .remove(0);
    let cert = check!(
        r,
        Stage::Certificate,
        Status::InvalidEvidence,
        "invalid_certificate",
        crypto::cert(&cert_der)
    );
    if cert.is_ca() {
        r.fail(
            Stage::Certificate,
            Status::UnsupportedProfile,
            "ca_certificate_unsupported",
            "Expected leaf certificate".into(),
        );
        return None;
    }
    check!(
        r,
        Stage::QuoteBinding,
        Status::InvalidEvidence,
        "quote_binding_invalid",
        formats::snapshot_binding(&quote, &response.evidence, &c.expected_nonce, &cert_der)
    );
    r.pass(
        Stage::QuoteBinding,
        "Signed transcript matches expected nonce, certificate DER and exact IMA entries",
    );
    r.bindings = json!({"challenge_matches":true,"certificate_bound":true,"ima_log_bound":true});
    r.verified_artifacts["certificate_der_base64"] = json!(base64::encode(&cert_der));
    r.verified_artifacts["certificate_sha256"] = json!(sha256(&cert_der));
    check!(
        r,
        Stage::QuotedPcrs,
        Status::InvalidEvidence,
        "quote_binding_invalid",
        formats::quoted_pcrs(&quote, &response.evidence.quote)
    );
    r.pass(
        Stage::QuotedPcrs,
        "Signed PCR banks, selection, positions and digest verified",
    );
    Some(())
}
/// Appraise only authenticated quote/IMA facts against exact selected references.
pub(crate) fn appraise_reference(
    reference_json: &[u8],
    p: &VerifierPolicy,
    response: &AttestationResponse,
    r: &mut VerificationResult,
) -> Option<()> {
    let Some(reference) = appraise_ima_reference(
        reference_json,
        &p.reference.sha256,
        &response.evidence.ima_measurements,
        r,
    ) else {
        return None;
    };
    let algo = check!(
        r,
        Stage::BootAggregate,
        Status::PolicyMismatch,
        "measurement_mismatch",
        reference.verify_boot_aggregate(&response.evidence.quote)
    );
    r.pass(
        Stage::BootAggregate,
        "Boot aggregate matches authenticated boot PCR values",
    );
    let method = if reference.pcr10_sha256.is_some() {
        "enrolled_sha256"
    } else {
        "template_digest_replay"
    };
    r.coverage["pcr10_method"] = json!(method);
    let bank = response
        .evidence
        .quote
        .get_pcr_bank(algo)
        .expect("bank validated by boot aggregate");
    check!(
        r,
        Stage::Pcr10,
        Status::PolicyMismatch,
        "measurement_mismatch",
        reference.verify_pcr10(
            &response.evidence.module_load_order,
            algo,
            bank.pcr_values.get(10).map(Vec::as_slice).unwrap_or(&[])
        )
    );
    r.pass(Stage::Pcr10, &format!("PCR 10 verified using {method}"));
    r.coverage["ima_entries"] = json!(response.evidence.ima_measurements.len());
    r.status = Status::Verified;
    r.reason = "reference_match".into();
    Some(())
}
/// Authenticate reference bytes and compare the already quote-bound IMA list.
///
/// Per-entry verdicts are emitted only after the selected digest and reference
/// format have passed. A count mismatch still rejects an otherwise matching prefix.
fn appraise_ima_reference(
    reference_bytes: &[u8],
    expected_digest: &str,
    entries: &[evidence_protocol::IMALogEntry],
    result: &mut VerificationResult,
) -> Option<ReferenceValues> {
    if sha256(reference_bytes) != expected_digest {
        result.fail(
            Stage::Reference,
            Status::PolicyMismatch,
            "reference_digest_mismatch",
            "Reference bytes differ from pinned digest".into(),
        );
        return None;
    }
    let reference: ReferenceValues = match serde_json::from_slice(reference_bytes) {
        Ok(reference) => reference,
        Err(error) => {
            result.fail(
                Stage::Reference,
                Status::PolicyMismatch,
                "reference_invalid",
                error.to_string(),
            );
            return None;
        }
    };
    result.pass(
        Stage::Reference,
        "Exact reference bytes match locally selected immutable reference",
    );
    let differences = reference.compare_measurements(entries);
    let matches = reference.measurement_matches(entries);
    if differences.is_empty() {
        result.pass(
            Stage::ImaReference,
            "Exact IMA entry count, content and order match the pinned reference",
        );
    } else {
        result.fail(
            Stage::ImaReference,
            Status::PolicyMismatch,
            "measurement_mismatch",
            format!(
                "{} differences: {}",
                differences.len(),
                differences
                    .iter()
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    result
        .checks
        .last_mut()
        .expect("IMA comparison recorded")
        .ima_matches = Some(matches);
    if differences.is_empty() {
        Some(reference)
    } else {
        None
    }
}

#[cfg(test)]
mod tests;

fn correspondence(
    s: &formats::Snp<'_>,
    v: &x509_parser::certificate::X509Certificate<'_>,
    expected_product: &str,
) -> Result<(), String> {
    let value = |suffix: &str| -> Result<&[u8], String> {
        let oid = format!("1.3.6.1.4.1.3704.1.{suffix}");
        let matches: Vec<_> = v
            .extensions()
            .iter()
            .filter(|e| e.oid.to_id_string() == oid)
            .collect();
        if matches.len() != 1 {
            return Err(format!("Missing/duplicate AMD extension {oid}"));
        }
        Ok(matches[0].value)
    };
    fn spl(b: &[u8]) -> Result<u8, String> {
        match b {
            [2, 1, n @ 0..=127] => Ok(*n),
            [2, 2, 0, n @ 128..=255] => Ok(*n),
            _ => Err("Invalid SPL DER integer".into()),
        }
    }
    if spl(value("1")?)? != 0 {
        return Err("Unsupported VCEK version".into());
    }
    let product = value("2")?;
    let name = product.get(2..).unwrap_or_default();
    let expected = expected_product.as_bytes();
    let revision = name.strip_prefix(expected).unwrap_or_default();
    if product.len() < 2
        || product[0] != 0x16
        || product[1] as usize != name.len()
        || !(name == expected
            || (revision.starts_with(b"-")
                && revision.len() > 1
                && revision[1..].iter().all(u8::is_ascii_alphanumeric)))
    {
        return Err("VCEK product mismatch".into());
    }
    if value("4")? != s.chip {
        return Err("VCEK chip mismatch".into());
    }
    for (oid, n) in [
        ("3.1", s.tcb[0]),
        ("3.2", s.tcb[1]),
        ("3.3", s.tcb[2]),
        ("3.8", s.tcb[3]),
        ("3.4", 0),
        ("3.5", 0),
        ("3.6", 0),
        ("3.7", 0),
    ] {
        if spl(value(oid)?)? != n {
            return Err("VCEK TCB mismatch".into());
        }
    }
    Ok(())
}
