//! Public API, neutral fixture vectors and caller-selected protocol boundaries.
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
        let binding = SessionBinding::new(key.public_key().as_ref().try_into().unwrap());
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
        self.evidence_for_profile(
            "confido-binding-fixture-v1",
            challenge,
            exporter,
            certificate,
            approved,
        )
    }

    fn evidence_for_profile(
        &self,
        profile: &str,
        challenge: [u8; 32],
        exporter: [u8; 32],
        certificate: &[u8],
        approved: bool,
    ) -> Vec<u8> {
        let mut transcript = profile.as_bytes().to_vec();
        transcript.extend(challenge);
        transcript.extend(exporter);
        transcript.extend(openssl::sha::sha256(certificate));
        let binding = openssl::sha::sha256(&transcript);
        let signed = serde_json::to_vec(&json!([profile, binding, approved])).unwrap();
        serde_json::to_vec(&json!({
            "profile":profile, "binding":binding, "approved":approved,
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
fn pins_confido_fixture_bytes_and_known_commitment() {
    let f = Fixture::new();
    assert_eq!(f.plan.exporter.label, "EXPORTER-confido-binding-fixture-v1");
    assert_eq!(f.plan.exporter.length, 32);
    assert_eq!(f.plan.exporter.context, br#"["confido-binding-fixture-v1","server","https://service.example:443",[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]]"#);
    assert_eq!(f.plan.request_body, br#"{"challenge":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"profile":"confido-binding-fixture-v1"}"#);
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
        "f3e6b0993148f7e7a473e6c60f82ff692133fd46ae4fdaeb60b47721e019cbf7"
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
}

#[test]
fn caller_owned_fixture_profile_is_explicit_and_domain_separated() {
    let f = Fixture::new();
    let profile = "consumer-fixture-v7";
    let binding = SessionBinding::with_fixture_profile(
        profile,
        "EXPORTER-consumer-fixture-v7",
        f.key.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    let pending = binding.prepare(ORIGIN, CHALLENGE).unwrap();
    assert_eq!(pending.exporter.label, "EXPORTER-consumer-fixture-v7");
    let context: Value = serde_json::from_slice(&pending.exporter.context).unwrap();
    assert_eq!(context[0], profile);
    assert_eq!(pending.state, f.plan.state);
    let evidence = f.evidence_for_profile(profile, CHALLENGE, EXPORTER, CERTIFICATE, true);
    assert_eq!(
        binding
            .complete(&pending.state, tls(), &evidence)
            .unwrap()
            .profile(),
        profile
    );
    assert_eq!(f.complete(&evidence), Err(Error::UnsupportedProfile));
    assert_eq!(
        binding.complete(&pending.state, tls(), &f.good_evidence()),
        Err(Error::UnsupportedProfile)
    );

    let mut modified: Value = serde_json::from_slice(&evidence).unwrap();
    modified["profile"] = json!(FIXTURE_PROFILE);
    assert_eq!(
        f.complete(&serde_json::to_vec(&modified).unwrap()),
        Err(Error::InvalidSignature)
    );
    let binding_bytes: Vec<u8> = serde_json::from_value(modified["binding"].clone()).unwrap();
    let signed = serde_json::to_vec(&json!([FIXTURE_PROFILE, binding_bytes, true])).unwrap();
    modified["signature"] = json!(f.key.sign(&signed).as_ref());
    assert_eq!(
        f.complete(&serde_json::to_vec(&modified).unwrap()),
        Err(Error::BindingMismatch)
    );
}

#[test]
fn fixture_configuration_is_bounded_and_never_selected_by_evidence() {
    for (profile, label) in [
        ("".to_owned(), "EXPORTER-test".to_owned()),
        ("p".repeat(129), "EXPORTER-test".to_owned()),
        ("control\ncharacter".to_owned(), "EXPORTER-test".to_owned()),
        ("non-ascii-é".to_owned(), "EXPORTER-test".to_owned()),
        ("profile".to_owned(), "not-an-exporter-label".to_owned()),
        ("profile".to_owned(), "EXPORTER-".to_owned()),
        (
            "profile".to_owned(),
            format!("EXPORTER-{}", "x".repeat(241)),
        ),
        (
            "profile".to_owned(),
            "EXPORTER-control\ncharacter".to_owned(),
        ),
    ] {
        assert_eq!(
            SessionBinding::with_fixture_profile(&profile, &label, [0; 32]).unwrap_err(),
            Error::InvalidProfile
        );
    }
    assert!(SessionBinding::with_fixture_profile(
        &"p".repeat(128),
        &format!("EXPORTER-{}", "x".repeat(240)),
        [0; 32]
    )
    .is_ok());
    assert_eq!(Error::InvalidProfile.as_str(), "invalid_profile");

    let f = Fixture::new();
    let marker = "PRIVATE-PROFILE-MARKER";
    let binding = SessionBinding::with_fixture_profile(
        marker,
        &format!("EXPORTER-{marker}"),
        f.key.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    let pending = binding.prepare(ORIGIN, CHALLENGE).unwrap();
    let evidence = f.evidence_for_profile(marker, CHALLENGE, EXPORTER, CERTIFICATE, true);
    let verified = binding.complete(&pending.state, tls(), &evidence).unwrap();
    assert_eq!(verified.profile(), marker);
    assert!(!format!("{binding:?} {pending:?} {verified:?}").contains(marker));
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
fn rechecking_is_deterministic_and_never_renews_an_attempt() {
    let f = Fixture::new();
    let evidence = f.good_evidence();
    let first = f.complete(&evidence).unwrap();
    assert_eq!(f.complete(&evidence), Ok(first));

    // A successful check must not cache a verdict for a subsequent context.
    let next = f.binding.prepare(ORIGIN, [7; 32]).unwrap();
    assert_eq!(
        f.binding.complete(&next.state, tls(), &evidence),
        Err(Error::BindingMismatch)
    );
    assert_eq!(
        f.binding.complete(
            &f.plan.state,
            TlsContext {
                exporter: &[8; 32],
                ..tls()
            },
            &evidence,
        ),
        Err(Error::BindingMismatch)
    );
    let rejected = f.evidence(CHALLENGE, EXPORTER, CERTIFICATE, false);
    assert_eq!(f.complete(&rejected), Err(Error::Rejected));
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
