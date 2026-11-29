//! Verifier contract cases migrated from GA4GH SDK d73ff1b541bf (Apache-2.0).
use super::*;
use crate::{sha256, supported_profiles, Status, VerifierPolicy};
use serde_json::{json, Value};

const SIGNED: &[u8] = include_bytes!("../../tests/fixtures/sdk-synthetic-request.json");

fn changed(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value = serde_json::from_slice(SIGNED).unwrap();
    edit(&mut value);
    serde_json::to_vec(&value).unwrap()
}

fn part(value: &mut Value, key: &str, edit: impl FnOnce(&mut Value)) {
    let bytes = base64::decode(value.as_str().unwrap()).unwrap();
    let mut decoded: Value = serde_json::from_slice(&bytes).unwrap();
    edit(&mut decoded[key]);
    *value = json!(base64::encode(serde_json::to_vec(&decoded).unwrap()));
}

fn assert_parity(bytes: &[u8], status: &str, reason: &str) -> Value {
    let request = VerificationRequest::from_json(bytes).unwrap();
    let raw = crate::verify(request.as_input(), &request.policy_json, &request.context).unwrap();
    let raw = serde_json::to_value(raw).unwrap();
    assert_eq!(
        raw,
        serde_json::to_value(request.verify().unwrap()).unwrap()
    );
    assert_eq!(
        raw,
        serde_json::to_value(verify_request_json(bytes).unwrap()).unwrap()
    );
    assert_eq!(raw["status"], status);
    assert_eq!(raw["reason"], reason);
    assert_eq!(raw["scope"], "evidence_only");
    assert_eq!(raw["report_sha256"], sha256(&request.report_json));
    assert_eq!(raw["policy_sha256"], sha256(&request.policy_json));
    for (key, value) in [
        ("amd_chain_pem", &request.amd_chain_pem),
        ("vcek_der", &request.vcek_der),
        ("reference_json", &request.reference_json),
    ] {
        assert_eq!(raw["input_sha256"][key], sha256(value));
    }
    raw
}

#[test]
fn signed_and_negative_appraisals_match_raw_invocation() {
    let corrupt = changed(|input| {
        part(&mut input["inputs"]["report"], "evidence", |evidence| {
            let byte = &mut evidence["quote"]["signature"][0];
            *byte = json!(byte.as_u64().unwrap() ^ 1);
        })
    });
    let wrong_reference = changed(|input| {
        part(
            &mut input["inputs"]["reference"],
            "ima_measurements",
            |entries| {
                entries[0]["filedata_hash"] = json!("00".repeat(32));
            },
        );
        let reference = base64::decode(input["inputs"]["reference"].as_str().unwrap()).unwrap();
        part(&mut input["policy"], "reference", |policy| {
            policy["sha256"] = json!(sha256(&reference));
        });
    });
    let nonce = changed(|input| {
        input["context"]["expected_nonce_base64"] = json!(base64::encode([255; 32]));
    });
    let unsupported = changed(|input| {
        part(&mut input["inputs"]["report"], "wireVersion", |v| {
            *v = json!(2)
        });
    });
    let unsupported_profile = changed(|input| {
        part(&mut input["inputs"]["report"], "profile", |v| {
            *v = json!("unsupported/99")
        });
    });
    let missing = changed(|input| input["inputs"]["amd_chain"] = json!(""));
    let malformed =
        changed(|input| input["inputs"]["report"] = json!(base64::encode(b"PRIVATE_BAD_REPORT")));
    for (input, status, reason) in [
        (SIGNED.to_vec(), "verified", "reference_match"),
        (corrupt, "invalid_evidence", "quote_binding_invalid"),
        (wrong_reference, "policy_mismatch", "measurement_mismatch"),
        (nonce, "invalid_evidence", "quote_binding_invalid"),
        (
            unsupported,
            "unsupported_profile",
            "unsupported_wire_version",
        ),
        (
            unsupported_profile,
            "unsupported_profile",
            "unsupported_wire_version",
        ),
        (missing, "incomplete_input", "missing_input"),
        (malformed, "invalid_evidence", "malformed_evidence"),
    ] {
        assert_parity(&input, status, reason);
    }
}

#[test]
fn whitespace_and_binary_endorsement_bytes_are_preserved() {
    let bytes = changed(|input| {
        for key in ["report", "reference"] {
            let raw = base64::decode(input["inputs"][key].as_str().unwrap()).unwrap();
            let value: Value = serde_json::from_slice(&raw).unwrap();
            let mut pretty = serde_json::to_vec_pretty(&value).unwrap();
            pretty.extend_from_slice(b"\n\t");
            input["inputs"][key] = json!(base64::encode(pretty));
        }
        let reference = base64::decode(input["inputs"]["reference"].as_str().unwrap()).unwrap();
        let policy_bytes = base64::decode(input["policy"].as_str().unwrap()).unwrap();
        let mut policy: Value = serde_json::from_slice(&policy_bytes).unwrap();
        policy["reference"]["sha256"] = json!(sha256(&reference));
        let mut pretty = serde_json::to_vec_pretty(&policy).unwrap();
        pretty.extend_from_slice(b"\n");
        input["policy"] = json!(base64::encode(pretty));
        let mut chain = base64::decode(input["inputs"]["amd_chain"].as_str().unwrap()).unwrap();
        chain.extend_from_slice(b"\n\t");
        input["inputs"]["amd_chain"] = json!(base64::encode(chain));
    });
    let decoded = VerificationRequest::from_json(&bytes).unwrap();
    assert!(decoded.report_json.ends_with(b"\n\t"));
    assert!(decoded.reference_json.ends_with(b"\n\t"));
    assert!(decoded.amd_chain_pem.ends_with(b"\n\t"));
    assert!(decoded.policy_json.ends_with(b"\n"));
    assert_parity(&bytes, "verified", "reference_match");
    let original = VerificationRequest::from_json(SIGNED).unwrap();
    assert_ne!(sha256(&decoded.report_json), sha256(&original.report_json));
    assert_ne!(sha256(&decoded.policy_json), sha256(&original.policy_json));
    assert_eq!(decoded.vcek_der, original.vcek_der);
}

#[test]
fn malformed_envelopes_are_safe_typed_errors() {
    for bytes in [
        b"PRIVATE_BAD_INPUT".as_slice(),
        b"{}",
        b"null",
        b"[]",
        b"{",
        b"{} {}",
    ] {
        let error = verify_request_json(bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(!format!("{error} {error:?}").contains("PRIVATE_BAD_INPUT"));
    }
    for bytes in [
        changed(|v| {
            v.as_object_mut().unwrap().remove("inputs");
        }),
        changed(|v| v["inputs"]["extra"] = json!("PRIVATE_UNKNOWN_FIELD")),
        changed(|v| v["extra"] = json!(true)),
        changed(|v| v["verification"] = json!({})), // Archives remain distinct.
        changed(|v| v["inputs"]["report"] = json!(null)),
        changed(|v| v["policy"] = json!(true)),
    ] {
        assert_eq!(
            verify_request_json(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    let duplicate = String::from_utf8(SIGNED.to_vec()).unwrap().replacen(
        "\"schema_version\":2",
        "\"schema_version\":2,\"schema_version\":2",
        1,
    );
    assert_eq!(
        verify_request_json(duplicate.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    for field in ["report", "amd_chain", "vcek", "reference", "policy"] {
        for value in ["%%%%", "Zg", "Zh==", "Zg===", "AA-_", "AA==\n"] {
            let bytes = changed(|v| {
                if field == "policy" {
                    v[field] = json!(value);
                } else {
                    v["inputs"][field] = json!(value);
                }
            });
            assert_eq!(
                verify_request_json(&bytes).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
    }
}

#[test]
fn explicit_context_is_required_and_validated_at_its_owner() {
    let missing = changed(|v| {
        v.as_object_mut().unwrap().remove("context");
    });
    assert_eq!(
        verify_request_json(&missing).unwrap_err().kind(),
        ErrorKind::InvalidContext
    );
    for context in [json!(null), json!([]), json!({}), json!(false)] {
        let bytes = changed(|v| v["context"] = context);
        assert_eq!(
            verify_request_json(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
    for field in ["expected_nonce_base64", "evaluation_unix_seconds"] {
        let bytes = changed(|v| {
            v["context"].as_object_mut().unwrap().remove(field);
        });
        assert_eq!(
            verify_request_json(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
    for at in [
        json!(-1),
        json!(253402300800i64),
        json!(1.5),
        json!(true),
        json!("1"),
        json!(u64::MAX),
    ] {
        let bytes = changed(|v| v["context"]["evaluation_unix_seconds"] = at);
        assert_eq!(
            verify_request_json(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
    for nonce in ["".to_owned(), "%%%%".to_owned(), base64::encode([0; 31])] {
        let bytes = changed(|v| v["context"]["expected_nonce_base64"] = json!(nonce));
        assert_eq!(
            verify_request_json(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
    let bytes = changed(|v| v["context"]["unexpected"] = json!(true));
    assert_eq!(
        verify_request_json(&bytes).unwrap_err().kind(),
        ErrorKind::InvalidContext
    );
    let mut request = VerificationRequest::from_json(SIGNED).unwrap();
    for at in [-1, 253402300800] {
        request.context.evaluation_unix_seconds = at;
        assert_eq!(
            request.verify().unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
    for at in [0, 253402300799] {
        VerificationContext::new(&[0; 32], at).unwrap();
    }
    for nonce in [vec![], vec![0; 31], vec![0; 33]] {
        assert_eq!(
            VerificationContext::new(&nonce, 0).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
    }
}

#[test]
fn policy_failures_have_the_same_authoritative_category_on_both_paths() {
    for (bytes, kind) in [
        (
            changed(|v| v["policy"] = json!(base64::encode(b"PRIVATE_BAD_POLICY"))),
            ErrorKind::InvalidPolicy,
        ),
        (
            changed(|v| {
                part(&mut v["policy"], "profile", |p| {
                    *p = json!("unsupported/99")
                })
            }),
            ErrorKind::UnsupportedProfile,
        ),
        (
            changed(|v| part(&mut v["policy"], "schema_version", |p| *p = json!(99))),
            ErrorKind::UnsupportedVersion,
        ),
        (
            changed(|v| {
                part(&mut v["policy"], "platform", |p| {
                    p["product"] = json!("Turin")
                })
            }),
            ErrorKind::InvalidPolicy,
        ),
        (
            changed(|v| {
                part(&mut v["policy"], "reference", |p| {
                    p["path"] = json!("../private")
                })
            }),
            ErrorKind::InvalidPolicy,
        ),
        (
            changed(|v| {
                part(&mut v["policy"], "platform", |p| {
                    p["ark_sha256"] = json!("bad")
                })
            }),
            ErrorKind::InvalidPolicy,
        ),
    ] {
        let request = VerificationRequest::from_json(&bytes).unwrap();
        let error = request.verify().unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(verify_request_json(&bytes).unwrap_err().kind(), kind);
        assert!(!format!("{error} {error:?}").contains("PRIVATE_BAD_POLICY"));
    }
    for bytes in [
        b"{\"schema_version\":99}".as_slice(),
        b"{\"schema_version\":4294967296}",
    ] {
        assert_eq!(
            VerifierPolicy::from_json(bytes).unwrap_err().kind(),
            ErrorKind::UnsupportedVersion
        );
        assert_eq!(
            verify_request_json(bytes).unwrap_err().kind(),
            ErrorKind::UnsupportedVersion
        );
    }
}

#[test]
fn peer_evidence_cannot_replace_separately_selected_policy_or_context() {
    // The envelope is an explicit test invocation with its own synthetic root
    // and expected nonce. Its success does not authorize those values elsewhere.
    let request = VerificationRequest::from_json(SIGNED).unwrap();
    assert_eq!(request.verify().unwrap().status, Status::Verified);

    let local_policy = include_bytes!("../../tests/fixtures/verifier-policy-v2.json");
    let result = crate::verify(request.as_input(), local_policy, &request.context).unwrap();
    assert_eq!(result.status, Status::InvalidEvidence);
    assert_eq!(result.reason, "endorsement_chain_invalid");
    assert_eq!(result.policy_sha256, sha256(local_policy));

    let local_context =
        VerificationContext::new(&[255; 32], request.context.evaluation_unix_seconds).unwrap();
    let result = crate::verify(request.as_input(), &request.policy_json, &local_context).unwrap();
    assert_eq!(result.status, Status::InvalidEvidence);
    assert_eq!(result.reason, "quote_binding_invalid");
    assert_eq!(
        result.expected_nonce_base64,
        base64::encode(local_context.expected_nonce)
    );
}

#[test]
fn integer_schema_versions_are_classified_without_machine_number_limits() {
    let huge = "9".repeat(1024);
    for version in [
        "0",
        "-1",
        "18446744073709551615",
        "18446744073709551616",
        huge.as_str(),
    ] {
        let bytes = format!("{{\"schema_version\":{version}}}");
        assert_eq!(
            verify_request_json(bytes.as_bytes()).unwrap_err().kind(),
            ErrorKind::UnsupportedVersion
        );
        assert_eq!(
            VerifierPolicy::from_json(bytes.as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedVersion
        );
    }
    for version in [
        "null", "true", "\"2\"", "[]", "{}", "2.0", "2e0", "1e400", "01", "-", "2,",
    ] {
        let bytes = format!("{{\"schema_version\":{version}}}");
        assert_eq!(
            verify_request_json(bytes.as_bytes()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            VerifierPolicy::from_json(bytes.as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidPolicy
        );
    }
}

#[test]
fn envelope_and_each_decoded_field_are_bounded() {
    assert_eq!(
        verify_request_json(&vec![b' '; MAX_BUNDLE + 1])
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    for (field, limit) in [
        ("report", MAX_BODY),
        ("reference", MAX_BODY),
        ("amd_chain", MAX_METADATA),
        ("vcek", MAX_METADATA),
        ("policy", MAX_METADATA),
    ] {
        for extra in [0, 1] {
            let bytes = changed(|v| {
                let encoded = json!(base64::encode(vec![0; limit + extra]));
                if field == "policy" {
                    v[field] = encoded;
                } else {
                    v["inputs"][field] = encoded;
                }
            });
            if extra == 0 {
                VerificationRequest::from_json(&bytes).unwrap();
            } else {
                assert_eq!(
                    VerificationRequest::from_json(&bytes).unwrap_err().kind(),
                    ErrorKind::ResourceLimit
                );
            }
        }
        let mut request = VerificationRequest::from_json(SIGNED).unwrap();
        let over = vec![0; limit + 1];
        match field {
            "report" => request.report_json = over,
            "reference" => request.reference_json = over,
            "amd_chain" => request.amd_chain_pem = over,
            "vcek" => request.vcek_der = over,
            "policy" => request.policy_json = over,
            _ => unreachable!(),
        }
        assert_eq!(
            request.verify().unwrap_err().kind(),
            ErrorKind::ResourceLimit
        );
    }
}

#[test]
fn support_metadata_matches_actual_verification() {
    let support = supported_profiles();
    assert_eq!(support.profiles.len(), 1);
    assert_eq!(support.scope, "evidence_only");
    for profile in support.profiles {
        for wire_version in profile.wire_versions {
            let bytes = changed(|v| {
                part(&mut v["inputs"]["report"], "profile", |p| {
                    *p = json!(profile.profile)
                });
                part(&mut v["inputs"]["report"], "wireVersion", |p| {
                    *p = json!(wire_version)
                });
            });
            let request = VerificationRequest::from_json(&bytes).unwrap();
            assert!(crate::inspect_requirements(&request.report_json).is_ok());
            assert_eq!(request.verify().unwrap().status, Status::Verified);
        }
    }
    for version in support.input_schema_versions {
        let bytes = changed(|v| v["schema_version"] = json!(version));
        assert_eq!(
            verify_request_json(&bytes).unwrap().status,
            Status::Verified
        );
    }
    for version in support.policy_schema_versions {
        let bytes = changed(|v| part(&mut v["policy"], "schema_version", |p| *p = json!(version)));
        assert_eq!(
            verify_request_json(&bytes).unwrap().status,
            Status::Verified
        );
    }
    for (field, value, kind) in [
        ("wireVersion", json!(2), ErrorKind::UnsupportedVersion),
        (
            "profile",
            json!("unsupported/99"),
            ErrorKind::UnsupportedProfile,
        ),
    ] {
        let bytes = changed(|v| part(&mut v["inputs"]["report"], field, |p| *p = value));
        let request = VerificationRequest::from_json(&bytes).unwrap();
        assert_eq!(
            crate::inspect_requirements(&request.report_json)
                .err()
                .unwrap()
                .kind(),
            kind
        );
        assert_eq!(request.verify().unwrap().status, Status::UnsupportedProfile);
    }
}

#[test]
fn operational_verifier_failure_is_not_malformed_input_or_an_appraisal() {
    let mut invoked = false;
    let result = verify_request_with(SIGNED, |_, _, _| {
        invoked = true;
        Err(VerificationError::new(ErrorKind::Internal)
            .with_private_details("PRIVATE_BACKEND_FAILURE"))
    });
    assert!(invoked);
    let error = result.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert!(!format!("{error} {error:?}").contains("PRIVATE_BACKEND_FAILURE"));
    assert_eq!(error.private_details(), Some("PRIVATE_BACKEND_FAILURE"));
}
