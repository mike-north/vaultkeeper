//! The policy configuration has the same accepted values in both readers.

use vaultkeeper_core::config::load_config_from_str;

#[test]
fn shared_policy_cases_are_checked_at_load() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/policy-config-cases.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let mut config = serde_json::to_value(vaultkeeper_core::config::default_config()).unwrap();
        config["policy"] = case["policy"].clone();
        let result = load_config_from_str(&config.to_string());
        assert_eq!(
            result.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}: {result:?}",
            case["name"]
        );
        if let Err(error) = result {
            let message = error.to_string();
            assert!(message.contains("policy"), "{message}");
            assert!(
                message.contains("fix") || message.contains("Fix"),
                "{message}"
            );
        }
    }
}

#[test]
fn duplicate_config_fields_are_refused() {
    let json = r#"{"version":1,"version":1,"backends":[{"type":"file","enabled":true}],"keyRotation":{"gracePeriodDays":7},"defaults":{"ttlMinutes":60,"trustTier":3}}"#;
    assert!(load_config_from_str(json).is_err());
}
