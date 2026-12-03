//! Exercise the public selection API against an installed native ABI library.
use confido_client::NativeEngine;
use ring::{rand::SecureRandom, signature::KeyPair};
use serde_json::json;
use std::path::Path;

#[test]
fn admitted_selection_exposes_hashes_without_private_configuration() {
    let Ok(library) = std::env::var("CONFIDO_NATIVE_LIBRARY") else {
        eprintln!("set CONFIDO_NATIVE_LIBRARY to exercise native selection");
        return;
    };
    let admission: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../contracts/examples/admission.json"
    ))
    .unwrap();
    let mut seed = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut seed).unwrap();
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let encode = |bytes: &[u8]| base64::encode_config(bytes, base64::URL_SAFE_NO_PAD);
    let configuration = serde_json::to_vec(&json!({
        "key":{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"selection-test",
               "d":encode(&seed),"x":encode(key.public_key().as_ref())},
        "admission":admission
    }))
    .unwrap();
    let engine = NativeEngine::new(Path::new(&library), &configuration).unwrap();
    let selected = engine.selection().unwrap();
    let corim = base64::decode(admission["corim"].as_str().unwrap()).unwrap();
    assert_eq!(
        selected["material_sha256"],
        confido_client::confido::sha256(&corim)
    );
    assert_eq!(selected["model_id"], "snp-baseline/1");
    assert_eq!(selected["context"], "snp-platform-challenge/1");
    assert_eq!(selected["model_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(engine.selection().unwrap(), selected);
    assert!(selected.get("key").is_none());
    assert!(selected.get("corim").is_none());
}
