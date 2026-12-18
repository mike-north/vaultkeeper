use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use vaultkeeper_change_set::{VerificationError, build_revocation, verify_seal};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../packages/change-set/test/verification.json"
    ))
    .unwrap()
}

#[test]
fn shared_seal_verification() {
    let vector = vectors();
    let mut failures = Vec::new();
    for case in vector["cases"].as_array().unwrap() {
        let mut seal = vector["seal"].clone();
        seal.as_object_mut()
            .unwrap()
            .extend(case["seal"].as_object().unwrap().clone());
        if let Some(proof) = case["proofJson"].as_str() {
            seal["proof"] = serde_json::from_str(proof).unwrap();
        }
        let mut settings = vector["config"].clone();
        settings
            .as_object_mut()
            .unwrap()
            .extend(case["config"].as_object().unwrap().clone());
        if let Some(indexes) = case["config"]["revocations"].as_array() {
            settings["revocations"] = Value::Array(
                indexes
                    .iter()
                    .map(|index| vector["revocations"][index.as_u64().unwrap() as usize].clone())
                    .collect(),
            );
        }
        if case["assurancePin"] == true {
            settings["pins"] = Value::Array(vec![vector["assurancePin"].clone()]);
        }
        if let Some(pin) = case["pin"].as_object() {
            settings["pins"][0]
                .as_object_mut()
                .unwrap()
                .extend(pin.clone());
        }
        let expected_subject = &vector["seal"]["subject"];
        let id = case["id"]
            .as_str()
            .unwrap_or_else(|| expected_subject["id"].as_str().unwrap());
        let digest = case["digest"]
            .as_str()
            .unwrap_or_else(|| expected_subject["digest"].as_str().unwrap());
        let code = match serde_json::from_value(settings) {
            Ok(config) => match verify_seal(
                &serde_json::from_value(seal).unwrap(),
                id,
                &Base64UrlUnpadded::decode_vec(digest).unwrap(),
                &config,
            ) {
                Ok(()) => None,
                Err(VerificationError::Refused(code)) => Some(code),
                Err(VerificationError::InvalidRevocationSet) => Some("load-error"),
            },
            Err(_) => Some("config-error"),
        };
        let expected = case["expected"].as_str();
        if code != expected {
            failures.push(format!(
                "{}: expected {expected:?}, got {code:?}",
                case["name"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn shared_revocation_payloads() {
    for signed in vectors()["revocations"].as_array().unwrap() {
        let payload = signed["payload"].as_str().unwrap();
        let mut fields: Value = serde_json::from_str(payload).unwrap();
        let object = fields.as_object_mut().unwrap();
        object.remove("v");
        object.remove("typ");
        assert_eq!(build_revocation(&fields).unwrap(), payload);
    }
}
