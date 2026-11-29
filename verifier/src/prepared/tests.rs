use super::*;
use crate::{decode_context_json, sha256, Status, VerificationRequest};
use serde_json::{json, Value};
const SIGNED: &[u8] = include_bytes!("../../tests/fixtures/sdk-synthetic-request.json");
fn request() -> VerificationRequest {
    VerificationRequest::from_json(SIGNED).unwrap()
}
fn configuration() -> Value {
    let input: Value = serde_json::from_slice(SIGNED).unwrap();
    json!({"schema_version":1,"policy":input["policy"],"inputs":{
        "amd_chain":input["inputs"]["amd_chain"],"vcek":input["inputs"]["vcek"],
        "reference":input["inputs"]["reference"]}})
}
fn material(request: &VerificationRequest) -> VerificationMaterial {
    VerificationMaterial {
        amd_chain_pem: request.amd_chain_pem.clone(),
        vcek_der: request.vcek_der.clone(),
        reference_json: request.reference_json.clone(),
    }
}
#[test]
fn prepared_and_existing_entry_points_preserve_exact_results_and_policy_bytes() {
    let mut request = request();
    request.policy_json.extend_from_slice(b"\n  ");
    let prepared = PreparedVerifier::new(material(&request), request.policy_json.clone()).unwrap();
    let result = prepared
        .verify(&request.report_json, &request.context)
        .unwrap();
    assert_eq!(result.status, Status::Verified);
    assert_eq!(result.policy_sha256, sha256(&request.policy_json));
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        serde_json::to_value(request.verify().unwrap()).unwrap()
    );
    let parsed =
        PreparedVerifier::from_json(&serde_json::to_vec(&configuration()).unwrap()).unwrap();
    let original = self::request();
    assert_eq!(
        serde_json::to_value(
            parsed
                .verify(&original.report_json, &original.context)
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(original.verify().unwrap()).unwrap()
    );
    assert_eq!(format!("{prepared:?}"), "PreparedVerifier { .. }");
}
#[test]
fn one_prepared_object_accepts_independent_concurrent_contexts_without_caching_a_verdict() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<PreparedVerifier>();
    let request = request();
    let prepared = PreparedVerifier::new(material(&request), request.policy_json.clone()).unwrap();
    let mut wrong = request.context.clone();
    wrong.expected_nonce[0] ^= 1;
    std::thread::scope(|scope| {
        for context in [&request.context, &wrong] {
            let prepared = &prepared;
            let request = &request;
            scope.spawn(move || {
                let result = prepared.verify(&request.report_json, context).unwrap();
                let expected =
                    crate::verify(request.as_input(), &request.policy_json, context).unwrap();
                assert_eq!(
                    serde_json::to_value(result).unwrap(),
                    serde_json::to_value(expected).unwrap()
                );
            });
        }
    });
    assert_ne!(
        prepared
            .verify(&request.report_json, &wrong)
            .unwrap()
            .status,
        Status::Verified
    );
    assert_eq!(
        prepared
            .verify(&request.report_json, &request.context)
            .unwrap()
            .status,
        Status::Verified
    );
}
#[test]
fn configuration_carries_only_material_and_policy_and_rejects_invalid_local_inputs() {
    for field in ["report", "context"] {
        let mut config = configuration();
        config[field] = json!({});
        assert_eq!(
            PreparedVerifier::from_json(&serde_json::to_vec(&config).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let mut config = configuration();
    config["inputs"]["report"] = json!("");
    assert_eq!(
        PreparedVerifier::from_json(&serde_json::to_vec(&config).unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let encoded = serde_json::to_string(&configuration()).unwrap();
    for token in ["1.0", "1e0"] {
        let input = encoded.replace(
            "\"schema_version\":1",
            &format!("\"schema_version\":{token}"),
        );
        assert_eq!(
            PreparedVerifier::from_json(input.as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let mut config = configuration();
    config["schema_version"] = json!(99);
    assert_eq!(
        PreparedVerifier::from_json(&serde_json::to_vec(&config).unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::UnsupportedVersion
    );
    let mut config = configuration();
    config["policy"] = json!(base64::encode(b"PRIVATE_BAD_POLICY"));
    let error = PreparedVerifier::from_json(&serde_json::to_vec(&config).unwrap()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidPolicy);
    let formatted = format!("{error:?} {error}");
    assert!(!formatted.contains("PRIVATE_BAD_POLICY"));
    assert!(!formatted.contains(config["policy"].as_str().unwrap()));
    let mut config = configuration();
    config["inputs"]["vcek"] = json!("!");
    assert_eq!(
        PreparedVerifier::from_json(&serde_json::to_vec(&config).unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}
#[test]
fn prepared_limits_and_context_are_checked_at_their_owners() {
    let request = request();
    let mut oversized = material(&request);
    oversized.reference_json = vec![0; MAX_BODY + 1];
    assert_eq!(
        PreparedVerifier::new(oversized, request.policy_json.clone())
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(
        PreparedVerifier::from_json(&vec![b' '; MAX_BUNDLE + 1])
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    let prepared = PreparedVerifier::new(material(&request), request.policy_json.clone()).unwrap();
    assert_eq!(
        prepared
            .verify(&vec![0; MAX_BODY + 1], &request.context)
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    let mut invalid = request.context.clone();
    invalid.evaluation_unix_seconds = -1;
    assert_eq!(
        prepared
            .verify(&request.report_json, &invalid)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidContext
    );
    let empty = VerificationMaterial {
        amd_chain_pem: vec![],
        vcek_der: vec![],
        reference_json: vec![],
    };
    let incomplete = PreparedVerifier::new(empty, request.policy_json).unwrap();
    assert_eq!(
        incomplete
            .verify(&request.report_json, &request.context)
            .unwrap()
            .status,
        Status::IncompleteInput
    );
}
#[test]
fn explicit_context_wire_decoder_matches_request_without_an_implicit_clock() {
    for (nonce, at) in [([3; 32], 0), ([71; 32], 1_750_000_123)] {
        let bytes = serde_json::to_vec(&json!({
            "expected_nonce_base64":base64::encode(nonce), "evaluation_unix_seconds":at
        }))
        .unwrap();
        let context = decode_context_json(&bytes).unwrap();
        assert_eq!(context.expected_nonce, nonce);
        assert_eq!(context.evaluation_unix_seconds, at);
    }
    let envelope: Value = serde_json::from_slice(SIGNED).unwrap();
    assert_eq!(
        decode_context_json(br#"{"expected_nonce_base64":"bad","evaluation_unix_seconds":0}"#)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidContext
    );
    let mut unexpected = envelope["context"].clone();
    unexpected["unexpected"] = json!(true);
    assert_eq!(
        decode_context_json(&serde_json::to_vec(&unexpected).unwrap())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidContext
    );
    assert_eq!(
        decode_context_json(b"{}").unwrap_err().kind(),
        ErrorKind::InvalidContext
    );
}

#[test]
fn published_sdk_fixtures_cover_positive_negative_and_prepared_invocations() {
    let positive = request();
    let negative = VerificationRequest::from_json(include_bytes!(
        "../../tests/fixtures/sdk-negative-request.json"
    ))
    .unwrap();
    assert_eq!(positive.verify().unwrap().status, Status::Verified);
    assert_eq!(negative.verify().unwrap().status, Status::InvalidEvidence);
    let prepared = PreparedVerifier::from_json(include_bytes!(
        "../../tests/fixtures/sdk-prepared-configuration.json"
    ))
    .unwrap();
    let context = decode_context_json(include_bytes!(
        "../../tests/fixtures/sdk-expected-context.json"
    ))
    .unwrap();
    for input in [&positive, &negative] {
        assert_eq!(
            serde_json::to_value(prepared.verify(&input.report_json, &context).unwrap()).unwrap(),
            serde_json::to_value(input.verify().unwrap()).unwrap()
        );
    }
}

#[test]
fn prepared_support_is_available_in_rust_without_changing_serialized_metadata() {
    let support = crate::supported_profiles();
    // Existing public construction and exhaustive destructuring remain valid.
    let crate::VerifierSupport {
        profiles,
        input_schema_versions,
        policy_schema_versions,
        scope,
    } = support;
    let support = crate::VerifierSupport {
        profiles,
        input_schema_versions,
        policy_schema_versions,
        scope,
    };
    assert_eq!(
        support.configuration_schema_versions(),
        &[CONFIG_SCHEMA_VERSION]
    );
    assert_eq!(
        serde_json::to_value(support).unwrap(),
        json!({
            "profiles":[{"profile":"azure-snp-vtpm-ima/1","wire_versions":[1]}],
            "input_schema_versions":[2],"policy_schema_versions":[2],"scope":"evidence_only"
        })
    );
}
