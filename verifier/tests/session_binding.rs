//! Public API and original fixture-wire interoperability, without a TLS runtime.
//! OpenSSL independently computes commitments; ephemeral signing keys stay in memory.
use confido::session_binding::{
    BindingError as Error, PreparedBinding, SessionBinding, TlsContext, FIXTURE_PROFILE,
    MAX_INPUT_BYTES, MAX_ORIGIN_BYTES, TLS_1_3,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

const ORIGIN: &str = "https://service.example:443";
const CHALLENGE: [u8; 32] = [1; 32];
const EXPORTER: [u8; 32] = [2; 32];
const CERTIFICATE: &[u8] = b"fixture leaf";

struct Fixture {
    key: Ed25519KeyPair,
    binding: SessionBinding,
    plan: PreparedBinding,
}

impl Fixture {
    fn new() -> Self {
        let document = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let binding = SessionBinding::new(
            FIXTURE_PROFILE,
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap();
        let plan = binding.prepare(ORIGIN, CHALLENGE).unwrap();
        Self { key, binding, plan }
    }

    fn evidence(
        &self,
        challenge: [u8; 32],
        exporter: [u8; 32],
        certificate: &[u8],
        approved: bool,
    ) -> Vec<u8> {
        let mut transcript = b"ga4gh-sdk-fixture-v1".to_vec();
        transcript.extend(challenge);
        transcript.extend(exporter);
        transcript.extend(openssl::sha::sha256(certificate));
        let binding = openssl::sha::sha256(&transcript);
        let signed =
            serde_json::to_vec(&json!(["ga4gh-sdk-fixture-v1", binding, approved])).unwrap();
        serde_json::to_vec(&json!({
            "profile":"ga4gh-sdk-fixture-v1", "binding":binding, "approved":approved,
            "signature":self.key.sign(&signed).as_ref(),
        }))
        .unwrap()
    }

    fn good_evidence(&self) -> Vec<u8> {
        self.evidence(CHALLENGE, EXPORTER, CERTIFICATE, true)
    }

    fn complete(
        &self,
        evidence: &[u8],
    ) -> Result<confido::session_binding::VerifiedBinding, Error> {
        self.binding.complete(&self.plan.state, tls(), evidence)
    }
}

fn tls() -> TlsContext<'static> {
    TlsContext {
        negotiated_version: TLS_1_3,
        exporter: &EXPORTER,
        peer_certificate_der: CERTIFICATE,
    }
}

#[test]
fn preserves_original_prepare_bytes_and_known_commitment() {
    let f = Fixture::new();
    assert_eq!(f.plan.exporter.label, "EXPORTER-ga4gh-sdk-fixture-v1");
    assert_eq!(f.plan.exporter.length, 32);
    assert_eq!(f.plan.exporter.context, br#"["ga4gh-sdk-fixture-v1","server","https://service.example:443",[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]]"#);
    assert_eq!(f.plan.request_body, br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"profile":"ga4gh-sdk-fixture-v1"}"#);
    assert_eq!(
        f.plan.state,
        br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]}"#
    );
    let evidence = f.good_evidence();
    let parsed: Value = serde_json::from_slice(&evidence).unwrap();
    let actual: Vec<u8> = serde_json::from_value(parsed["binding"].clone()).unwrap();
    // Independently calculated with Python hashlib, not the Rust implementation.
    assert_eq!(
        hex::encode(actual),
        "01a647a6d3d0a8be7cfadf1d79e9b16058d03fc379269c82eaa346cf0ed35b05"
    );
    assert_eq!(f.complete(&evidence).unwrap().profile(), FIXTURE_PROFILE);
}

#[test]
fn rejects_independent_challenge_exporter_and_certificate_substitution() {
    let f = Fixture::new();
    for evidence in [
        f.evidence([3; 32], EXPORTER, CERTIFICATE, true),
        f.evidence(CHALLENGE, [4; 32], CERTIFICATE, true),
        f.evidence(CHALLENGE, EXPORTER, b"other connection leaf", true),
    ] {
        assert_eq!(f.complete(&evidence), Err(Error::BindingMismatch));
    }
    // Same certificate across two sessions still cannot reuse the exporter.
    let other_connection = TlsContext {
        exporter: &[5; 32],
        ..tls()
    };
    assert_eq!(
        f.binding
            .complete(&f.plan.state, other_connection, &f.good_evidence()),
        Err(Error::BindingMismatch)
    );
}

#[test]
fn separates_signed_rejection_signature_failure_and_unknown_profile() {
    let f = Fixture::new();
    let rejected = f.evidence(CHALLENGE, EXPORTER, CERTIFICATE, false);
    assert_eq!(f.complete(&rejected), Err(Error::Rejected));
    let mut modified: Value = serde_json::from_slice(&rejected).unwrap();
    modified["approved"] = json!(true);
    assert_eq!(
        f.complete(&serde_json::to_vec(&modified).unwrap()),
        Err(Error::InvalidSignature)
    );
    let other = Fixture::new();
    assert_eq!(
        other.complete(&f.good_evidence()),
        Err(Error::InvalidSignature)
    );
    modified["profile"] = json!("future-profile");
    assert_eq!(
        f.complete(&serde_json::to_vec(&modified).unwrap()),
        Err(Error::UnsupportedProfile)
    );
    assert_eq!(
        SessionBinding::new("future-profile", [0; 32]).unwrap_err(),
        Error::UnsupportedProfile
    );
}

#[test]
fn rejects_missing_malformed_duplicate_and_unknown_evidence_fields() {
    let f = Fixture::new();
    assert_eq!(f.complete(b""), Err(Error::MissingEvidence));
    for bytes in [b"null".as_slice(), b"{}", b" ", b"{invalid"] {
        assert_eq!(f.complete(bytes), Err(Error::MalformedEvidence));
    }
    let original = f.good_evidence();
    let mut value: Value = serde_json::from_slice(&original).unwrap();
    value["unexpected"] = json!(true);
    assert_eq!(
        f.complete(&serde_json::to_vec(&value).unwrap()),
        Err(Error::MalformedEvidence)
    );
    let mut duplicate = br#"{"approved":true,"#.to_vec();
    duplicate.extend(&original[1..]);
    assert_eq!(f.complete(&duplicate), Err(Error::MalformedEvidence));
    value.as_object_mut().unwrap().remove("unexpected");
    value["signature"] = json!([1, 2]);
    assert_eq!(
        f.complete(&serde_json::to_vec(&value).unwrap()),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn rejects_unsupported_tls_and_invalid_local_context() {
    let f = Fixture::new();
    for version in [0, 0x0302, 0x0303, 0x0305] {
        let context = TlsContext {
            negotiated_version: version,
            ..tls()
        };
        assert_eq!(
            f.binding
                .complete(&f.plan.state, context, &f.good_evidence()),
            Err(Error::UnsupportedTlsVersion)
        );
    }
    for exporter in [&[][..], &[0; 31][..], &[0; 33][..]] {
        assert_eq!(
            f.binding.complete(
                &f.plan.state,
                TlsContext { exporter, ..tls() },
                &f.good_evidence()
            ),
            Err(Error::InvalidContext)
        );
    }
    assert_eq!(
        f.binding.complete(
            &f.plan.state,
            TlsContext {
                peer_certificate_der: b"",
                ..tls()
            },
            &f.good_evidence()
        ),
        Err(Error::InvalidContext)
    );
    let mut unknown: Value = serde_json::from_slice(&f.plan.state).unwrap();
    unknown["peer_challenge"] = json!(CHALLENGE);
    let mut duplicate = br#"{"challenge":[0],"#.to_vec();
    duplicate.extend(&f.plan.state[1..]);
    for state in [
        b"{}".to_vec(),
        b"null".to_vec(),
        duplicate,
        serde_json::to_vec(&unknown).unwrap(),
    ] {
        assert_eq!(
            f.binding.complete(&state, tls(), &f.good_evidence()),
            Err(Error::InvalidContext)
        );
    }
}

#[test]
fn enforces_resource_limits_and_accepts_exact_boundaries() {
    let f = Fixture::new();
    let mut evidence = f.good_evidence();
    evidence.resize(MAX_INPUT_BYTES, b' ');
    assert!(f.complete(&evidence).is_ok());
    evidence.push(b' ');
    assert_eq!(f.complete(&evidence), Err(Error::ResourceLimit));
    let mut state = f.plan.state.clone();
    state.resize(MAX_INPUT_BYTES, b' ');
    assert!(f
        .binding
        .complete(&state, tls(), &f.good_evidence())
        .is_ok());
    state.push(b' ');
    assert_eq!(
        f.binding.complete(&state, tls(), &f.good_evidence()),
        Err(Error::ResourceLimit)
    );
    let mut certificate = vec![0; MAX_INPUT_BYTES];
    let evidence = f.evidence(CHALLENGE, EXPORTER, &certificate, true);
    assert!(f
        .binding
        .complete(
            &f.plan.state,
            TlsContext {
                peer_certificate_der: &certificate,
                ..tls()
            },
            &evidence
        )
        .is_ok());
    certificate.push(0);
    assert_eq!(
        f.binding.complete(
            &f.plan.state,
            TlsContext {
                peer_certificate_der: &certificate,
                ..tls()
            },
            &evidence
        ),
        Err(Error::ResourceLimit)
    );
    assert_eq!(
        f.binding.prepare("", CHALLENGE).unwrap_err(),
        Error::InvalidContext
    );
    assert!(f
        .binding
        .prepare(&"x".repeat(MAX_ORIGIN_BYTES), CHALLENGE)
        .is_ok());
    assert_eq!(
        f.binding
            .prepare(&"x".repeat(MAX_ORIGIN_BYTES + 1), CHALLENGE)
            .unwrap_err(),
        Error::ResourceLimit
    );
}

#[test]
fn origin_encoding_is_exact_and_separate_attempts_do_not_share_verdicts() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SessionBinding>();
    let f = Fixture::new();
    let plan = f
        .binding
        .prepare("https://service.example", CHALLENGE)
        .unwrap();
    assert_ne!(f.plan.exporter.context, plan.exporter.context);
    let origin = "\\\"\n\u{0000}é".repeat(500);
    let escaped = f.binding.prepare(&origin, CHALLENGE).unwrap();
    assert!(escaped.exporter.context.len() < MAX_INPUT_BYTES);
    let context: Value = serde_json::from_slice(&escaped.exporter.context).unwrap();
    assert_eq!(context[2], origin);
    let second = f.binding.prepare(ORIGIN, [3; 32]).unwrap();
    let second_evidence = f.evidence([3; 32], EXPORTER, CERTIFICATE, true);
    assert_eq!(
        f.binding.complete(&second.state, tls(), &f.good_evidence()),
        Err(Error::BindingMismatch)
    );
    assert!(f
        .binding
        .complete(&second.state, tls(), &second_evidence)
        .is_ok());
    assert!(f.complete(&f.good_evidence()).is_ok());
    assert_eq!(f.complete(&second_evidence), Err(Error::BindingMismatch));
}

#[test]
fn default_diagnostics_do_not_disclose_supplied_material() {
    let f = Fixture::new();
    let marker = "PRIVATE-DIAGNOSTIC-MARKER";
    let plan = f.binding.prepare(marker, CHALLENGE).unwrap();
    let context = TlsContext {
        exporter: marker.as_bytes(),
        peer_certificate_der: marker.as_bytes(),
        ..tls()
    };
    for diagnostic in [
        format!("{plan:?}"),
        format!("{context:?}"),
        format!("{:?}", f.binding),
    ] {
        assert!(!diagnostic.contains(marker));
    }
    let error = f.complete(marker.as_bytes()).unwrap_err();
    assert_eq!(error, Error::MalformedEvidence);
    assert_eq!(error.as_str(), "malformed_evidence");
    assert!(!format!("{error} {error:?}").contains(marker));
    assert!(std::error::Error::source(&error).is_none());
}
