//! Relying-party authentication of the ORIGINAL Go-produced EAR JWS.
//! No platform evidence parsing, TPM/IMA processing, policy or traffic decision.
use ring::{digest, signature};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_TOKEN: usize = 16 * 1024 * 1024;
pub const EAR_PROFILE: &str = "tag:github.com,2023:veraison/ear";
pub const CONTEXT: &str = "attested-snapshot/1";
pub const MEASURED_CONTEXT: &str = "attested-snapshot/2";
pub const MEASURED_PROFILE: &str = "azure-hcl-rsa-sha256-boot-ima/2";
pub const STRICT_CONTEXT: &str = "attested-snapshot/3";
pub const STRICT_PROFILE: &str = "azure-hcl-rsa-sha256-ima-replay-vcek/3";
pub const PRODUCER_PROFILE: &str = "azure-hcl-rsa-sha256-enrolled-pcr10/1";

/// Caller-selected native appraisal contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotContext {
    #[serde(rename = "attested-snapshot/1")]
    Enrolled,
    #[serde(rename = "attested-snapshot/2")]
    Measured,
    #[serde(rename = "attested-snapshot/3")]
    Strict,
}
impl std::str::FromStr for SnapshotContext {
    type Err = AdmissionError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            CONTEXT => Ok(Self::Enrolled),
            MEASURED_CONTEXT => Ok(Self::Measured),
            STRICT_CONTEXT => Ok(Self::Strict),
            _ => Err(AdmissionError::Unsupported),
        }
    }
}
impl SnapshotContext {
    pub fn profile(self) -> &'static str {
        match self {
            Self::Enrolled => PRODUCER_PROFILE,
            Self::Measured => MEASURED_PROFILE,
            Self::Strict => STRICT_PROFILE,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    pub context: SnapshotContext,
    pub profile: String,
    pub nonce: String,
    pub request_sha256: String,
    pub evidence_sha256: String,
    pub material_sha256: String,
    pub model_sha256: String,
    pub not_before: i64,
    pub not_after: i64,
}
#[derive(Debug, Clone, Serialize)]
pub struct AdmittedEar {
    token: String,
    claims: Value,
}
impl AdmittedEar {
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn claims(&self) -> &Value {
        &self.claims
    }
    /// Native EAR status is preserved, including negative/no-conclusion results.
    pub fn status(&self) -> &str {
        self.claims["submods"]["SEVSNP"]["ear.status"]
            .as_str()
            .unwrap()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    Limit,
    Signature,
    Unsupported,
    Unrelated,
    Time,
    Malformed,
}
impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EAR admission failed: {:?}", self)
    }
}
impl std::error::Error for AdmissionError {}
fn decode(s: &str) -> Result<Vec<u8>, AdmissionError> {
    base64::decode_config(s, base64::URL_SAFE)
        .or_else(|_| base64::decode_config(s, base64::URL_SAFE_NO_PAD))
        .map_err(|_| AdmissionError::Malformed)
}
pub fn sha256(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The public key is independently pinned verifier authority, never token input.
/// Time bounds and expectation belong to the local attempt, not the service.
pub fn admit_result(
    token: &[u8],
    verifier_key: &[u8],
    expected: &Expectation,
    observed_at: i64,
) -> Result<AdmittedEar, AdmissionError> {
    if token.len() > MAX_TOKEN {
        return Err(AdmissionError::Limit);
    }
    let text = std::str::from_utf8(token).map_err(|_| AdmissionError::Malformed)?;
    let parts: Vec<_> = text.split('.').collect();
    if parts.len() != 3 || parts[0].len() > 4096 {
        return Err(AdmissionError::Malformed);
    }
    let signature_bytes = decode(parts[2])?;
    let signed = &token[..parts[0].len() + 1 + parts[1].len()];
    signature::UnparsedPublicKey::new(&signature::ED25519, verifier_key)
        .verify(signed, &signature_bytes)
        .map_err(|_| AdmissionError::Signature)?;
    let header: Value =
        serde_json::from_slice(&decode(parts[0])?).map_err(|_| AdmissionError::Malformed)?;
    if header["alg"] != "EdDSA" || header.get("crit").is_some() || header.get("b64").is_some() {
        return Err(AdmissionError::Unsupported);
    }
    let claims: Value =
        serde_json::from_slice(&decode(parts[1])?).map_err(|_| AdmissionError::Malformed)?;
    if claims["eat_profile"] != EAR_PROFILE {
        return Err(AdmissionError::Unsupported);
    }
    if decode(&expected.nonce)?.len() != 32 {
        return Err(AdmissionError::Unrelated);
    }
    let iat = claims["iat"].as_i64().ok_or(AdmissionError::Malformed)?;
    if observed_at < expected.not_before
        || observed_at > expected.not_after
        || expected.not_before > expected.not_after
        || iat > observed_at
        || iat < expected.not_before
        || iat > expected.not_after
    {
        return Err(AdmissionError::Time);
    }
    if claims["eat_nonce"] != expected.nonce {
        return Err(AdmissionError::Unrelated);
    }
    let submods = claims["submods"]
        .as_object()
        .ok_or(AdmissionError::Malformed)?;
    if submods.len() != 1 || !submods.contains_key("SEVSNP") {
        return Err(AdmissionError::Unsupported);
    }
    let app = &submods["SEVSNP"];
    if !matches!(
        app["ear.status"].as_str(),
        Some("none" | "affirming" | "warning" | "contraindicated")
    ) || !app["ear.trustworthiness-vector"].is_object()
    {
        return Err(AdmissionError::Malformed);
    }
    let association = &app["ear.veraison.annotated-evidence"]["confido-native-v4"];
    if expected.profile != expected.context.profile()
        || association["context"] != serde_json::json!(expected.context)
        || association["profile"] != expected.profile
    {
        return Err(AdmissionError::Unsupported);
    }
    for (key, want) in [
        ("request_sha256", &expected.request_sha256),
        ("evidence_sha256", &expected.evidence_sha256),
        ("material_sha256", &expected.material_sha256),
        ("model_sha256", &expected.model_sha256),
    ] {
        if want.len() != 64
            || !want
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || association[key] != want.as_str()
        {
            return Err(AdmissionError::Unrelated);
        }
    }
    Ok(AdmittedEar {
        token: text.to_owned(),
        claims,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    fn fixture(status: &str) -> (Vec<u8>, Vec<u8>, Expectation) {
        let key = signature::Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let e = Expectation {
            context: SnapshotContext::Enrolled,
            profile: PRODUCER_PROFILE.into(),
            nonce: base64::encode_config([7; 32], base64::URL_SAFE),
            request_sha256: "1".repeat(64),
            evidence_sha256: "2".repeat(64),
            material_sha256: "3".repeat(64),
            model_sha256: "4".repeat(64),
            not_before: 10,
            not_after: 20,
        };
        let claims = serde_json::json!({"eat_profile":EAR_PROFILE,"iat":15,"eat_nonce":e.nonce,"submods":{"SEVSNP":{"ear.status":status,"ear.trustworthiness-vector":{},"ear.veraison.annotated-evidence":{"confido-native-v4":{"context":CONTEXT,"profile":PRODUCER_PROFILE,"request_sha256":e.request_sha256,"evidence_sha256":e.evidence_sha256,"material_sha256":e.material_sha256,"model_sha256":e.model_sha256}}}}});
        let head = base64::encode_config(br#"{"alg":"EdDSA"}"#, base64::URL_SAFE_NO_PAD);
        let body = base64::encode_config(
            serde_json::to_vec(&claims).unwrap(),
            base64::URL_SAFE_NO_PAD,
        );
        let signed = format!("{head}.{body}");
        let token = format!(
            "{signed}.{}",
            base64::encode_config(
                key.sign(signed.as_bytes()).as_ref(),
                base64::URL_SAFE_NO_PAD
            )
        );
        (token.into_bytes(), key.public_key().as_ref().to_vec(), e)
    }
    #[test]
    fn preserves_all_native_outcomes() {
        for status in ["none", "affirming", "warning", "contraindicated"] {
            let (token, key, e) = fixture(status);
            assert_eq!(admit_result(&token, &key, &e, 15).unwrap().status(), status)
        }
    }
    #[test]
    fn separates_authenticity_applicability_and_time() {
        let (token, key, mut e) = fixture("contraindicated");
        assert_eq!(
            admit_result(&token, &key, &e, 21).unwrap_err(),
            AdmissionError::Time
        );
        assert_eq!(
            admit_result(&token, &[0; 32], &e, 15).unwrap_err(),
            AdmissionError::Signature
        );
        e.request_sha256 = "5".repeat(64);
        assert_eq!(
            admit_result(&token, &key, &e, 15).unwrap_err(),
            AdmissionError::Unrelated
        );
        e.request_sha256 = "1".repeat(64);
        e.not_before = 16;
        assert_eq!(
            admit_result(&token, &key, &e, 15).unwrap_err(),
            AdmissionError::Time
        )
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    fn signed(mut claims: Value, change: impl FnOnce(&mut Value)) -> Vec<u8> {
        change(&mut claims);
        let key = signature::Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let head = base64::encode_config(br#"{"alg":"EdDSA"}"#, base64::URL_SAFE_NO_PAD);
        let body = base64::encode_config(
            serde_json::to_vec(&claims).unwrap(),
            base64::URL_SAFE_NO_PAD,
        );
        let message = format!("{head}.{body}");
        format!(
            "{message}.{}",
            base64::encode_config(
                key.sign(message.as_bytes()).as_ref(),
                base64::URL_SAFE_NO_PAD
            )
        )
        .into_bytes()
    }
    #[test]
    fn independently_retained_request_bytes_and_nonce() {
        let nonce = [7; 32];
        let inner = br#"{ "profile" : "azure-hcl-rsa-sha256-enrolled-pcr10/1" }"#;
        let raw = format!(
            r#"{{"schema_version":4,"context":"attested-snapshot/1","nonce":"{}","evidence":{},"material_sha256":"{}","model_sha256":"{}"}}"#,
            base64::encode(nonce),
            std::str::from_utf8(inner).unwrap(),
            "1".repeat(64),
            "2".repeat(64)
        );
        let e = Expectation::for_request(
            SnapshotContext::Enrolled,
            raw.as_bytes(),
            &nonce,
            &"1".repeat(64),
            &"2".repeat(64),
            10,
            20,
        )
        .unwrap();
        assert_eq!(e.evidence_sha256, sha256(inner));
        assert!(Expectation::for_request(
            SnapshotContext::Enrolled,
            raw.as_bytes(),
            &[8; 32],
            &"1".repeat(64),
            &"2".repeat(64),
            10,
            20
        )
        .is_err());
    }
    #[test]
    fn signed_child_nonce_selection_and_generation_swaps_are_not_admitted() {
        use ring::signature::KeyPair;
        let key = signature::Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let e = Expectation {
            context: SnapshotContext::Enrolled,
            profile: PRODUCER_PROFILE.into(),
            nonce: base64::encode_config([7; 32], base64::URL_SAFE),
            request_sha256: "1".repeat(64),
            evidence_sha256: "2".repeat(64),
            material_sha256: "3".repeat(64),
            model_sha256: "4".repeat(64),
            not_before: 10,
            not_after: 20,
        };
        let claims = serde_json::json!({"eat_profile":EAR_PROFILE,"iat":15,"eat_nonce":e.nonce,"submods":{"SEVSNP":{"ear.status":"none","ear.trustworthiness-vector":{},"ear.veraison.annotated-evidence":{"confido-native-v4":{"context":CONTEXT,"profile":PRODUCER_PROFILE,"request_sha256":e.request_sha256,"evidence_sha256":e.evidence_sha256,"material_sha256":e.material_sha256,"model_sha256":e.model_sha256}}}}});
        let mut stronger = e.clone();
        stronger.context = SnapshotContext::Measured;
        stronger.profile = MEASURED_PROFILE.into();
        let original = signed(claims.clone(), |_| {});
        assert_eq!(
            admit_result(&original, key.public_key().as_ref(), &stronger, 15).unwrap_err(),
            AdmissionError::Unsupported
        );
        for variant in [
            "nonce",
            "material_sha256",
            "model_sha256",
            "evidence_sha256",
            "child",
            "profile",
        ] {
            let token = signed(claims.clone(), |c| match variant {
                "nonce" => c["eat_nonce"] = Value::String("another challenge".into()),
                "child" => {
                    let app = c["submods"]["SEVSNP"].clone();
                    c["submods"]["OTHER"] = app;
                }
                "profile" => c["eat_profile"] = Value::String("future EAR generation".into()),
                field => {
                    c["submods"]["SEVSNP"]["ear.veraison.annotated-evidence"]["confido-native-v4"]
                        [field] = Value::String("0".repeat(64))
                }
            });
            assert!(
                admit_result(&token, key.public_key().as_ref(), &e, 15).is_err(),
                "{variant}"
            );
        }
    }
}
