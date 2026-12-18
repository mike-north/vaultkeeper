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
    check_cases(vectors());
}

#[test]
fn shared_spec_004_vectors() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../packages/change-set/test/spec-004.json"
    ))
    .unwrap();
    for tree in vector["trees"].as_array().unwrap() {
        let (payload, proofs) = vaultkeeper_change_set::build_statement(
            &tree["fields"],
            tree["subjects"].as_array().unwrap(),
        )
        .unwrap();
        assert_eq!(payload, tree["payload"].as_str().unwrap());
        assert_eq!(Value::Array(proofs), tree["proofs"]);
    }
    check_cases(vector);
}

fn check_cases(vector: Value) {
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
                Err(VerificationError::InvalidConfig) => Some("config-error"),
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

#[test]
fn rejects_number_outside_f64_range() {
    let vector = vectors();
    let mut seal = vector["seal"].clone();
    seal["payload"] = serde_json::json!(r#"{"x":1e400}"#);
    assert_eq!(
        verify_seal(
            &serde_json::from_value(seal).unwrap(),
            vector["seal"]["subject"]["id"].as_str().unwrap(),
            &Base64UrlUnpadded::decode_vec(vector["seal"]["subject"]["digest"].as_str().unwrap())
                .unwrap(),
            &serde_json::from_value(vector["config"].clone()).unwrap(),
        ),
        Err(VerificationError::Refused("seal-malformed"))
    );
}

#[test]
fn rejects_positional_verification_config() {
    assert!(
        serde_json::from_str::<vaultkeeper_change_set::VerificationConfig>(
            r#"[[], 0, 1, "caller", {}, [], {}]"#
        )
        .is_err()
    );
}

#[test]
fn shared_builder_depths() {
    let tree: Value =
        serde_json::from_str(include_str!("../../../packages/change-set/test/tree.json")).unwrap();
    for case in vectors()["builderDepths"].as_array().unwrap() {
        let containers = case["assuranceContainers"].as_u64().unwrap();
        let mut assurance = serde_json::json!({});
        for _ in 1..containers {
            assurance = serde_json::json!({"nested": assurance});
        }
        let mut fields = tree["fields"].clone();
        fields["assurance"] = assurance;
        let built =
            vaultkeeper_change_set::build_statement(&fields, tree["subjects"].as_array().unwrap());
        if case["accepted"] == true {
            assert!(built.is_ok(), "payload depth {}", containers + 1);
        } else {
            assert_eq!(
                built,
                Err("seal-malformed"),
                "payload depth {}",
                containers + 1
            );
        }
    }
}

#[test]
fn rejects_unsafe_clock_in_programmatic_config() {
    let vector = vectors();
    let mut config: vaultkeeper_change_set::VerificationConfig =
        serde_json::from_value(vector["config"].clone()).unwrap();
    config.now = 9_007_199_254_740_992;
    assert_eq!(
        verify_seal(
            &serde_json::from_value(vector["seal"].clone()).unwrap(),
            vector["seal"]["subject"]["id"].as_str().unwrap(),
            &Base64UrlUnpadded::decode_vec(vector["seal"]["subject"]["digest"].as_str().unwrap())
                .unwrap(),
            &config,
        ),
        Err(VerificationError::InvalidConfig)
    );
}

#[test]
fn rejects_duplicate_verification_config_fields() {
    let input = r#"{"pins":[],"now":0,"minimumSequences":{"target":1},"minimumSequences":{}}"#;
    assert!(serde_json::from_str::<vaultkeeper_change_set::VerificationConfig>(input).is_err());
}

#[test]
fn rejects_duplicate_pin_fields() {
    let input =
        r#"{"kid":"key","suite":"suite","publicKey":"key","role":"revoke","role":"approve"}"#;
    assert!(serde_json::from_str::<vaultkeeper_change_set::Pin>(input).is_err());
    let config = format!(r#"{{"pins":[{input}],"now":0}}"#);
    assert!(serde_json::from_str::<vaultkeeper_change_set::VerificationConfig>(&config).is_err());
}

#[test]
fn rejects_duplicate_minimum_sequence_targets() {
    let input = r#"{"pins":[],"now":0,"minimumSequences":{"target":1,"target":0}}"#;
    assert!(serde_json::from_str::<vaultkeeper_change_set::VerificationConfig>(input).is_err());
}

#[test]
fn validates_ignored_revocation_fields_in_raw_json() {
    for (extra, valid) in [(r#""valid""#, true), (r#"{"nested":"\uD800"}"#, false)] {
        let input = format!(
            r#"{{"pins":[],"now":0,"revocations":[{{"payload":"","jws":"","extra":{extra}}}]}}"#
        );
        assert_eq!(
            serde_json::from_str::<vaultkeeper_change_set::VerificationConfig>(&input).is_ok(),
            valid
        );
    }
}
