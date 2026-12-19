//! Policy grants fixed second-based expiries and reports its audit reason.

use vaultkeeper_custody::config::PolicyConfig;
use vaultkeeper_keeper::lease::{Lease, LeaseLedger, LeaseState};
use vaultkeeper_keeper::policy::LeasePolicy;

#[test]
fn default_and_configured_lengths_have_exact_exclusive_expiries() {
    let default = LeasePolicy::new(None).unwrap();
    assert_eq!(default.lease_seconds(), 3600);
    assert_eq!(default.expiry(100).unwrap(), 3700);
    assert_eq!(default.reason_code(), "policy-v1-lease-seconds");
    assert_eq!(default.reason().as_str(), "policy-v1-lease-seconds");
    let policy = LeasePolicy::new(Some(&PolicyConfig {
        lease_seconds: Some(12),
    }))
    .unwrap();
    assert_eq!(policy.lease_seconds(), 12);
    let expiry = policy.expiry(100).unwrap();
    assert_eq!(expiry, 112);
    let ledger = LeaseLedger::new();
    ledger
        .issue(
            "ref".into(),
            Lease {
                subject: "subject".into(),
                asset: "asset".into(),
                operation: "reveal".into(),
                expires_at: expiry,
                use_limit: 1,
                issued_under: vec![],
                policy: vec![],
            },
            100,
        )
        .unwrap();
    assert_eq!(ledger.inspect("ref", 111).unwrap().state, LeaseState::Live);
    assert_eq!(
        ledger.inspect("ref", 112).unwrap().state,
        LeaseState::Expired
    );
    let changed = LeasePolicy::new(Some(&PolicyConfig {
        lease_seconds: Some(5),
    }))
    .unwrap();
    assert_eq!(changed.expiry(100).unwrap(), 105);
    assert_eq!(ledger.inspect("ref", 111).unwrap().state, LeaseState::Live);
}

#[test]
fn invalid_values_and_expiry_overflow_are_refused() {
    for seconds in [0, 31_536_001] {
        let error = LeasePolicy::new(Some(&PolicyConfig {
            lease_seconds: Some(seconds),
        }))
        .unwrap_err();
        assert_eq!(error.reason_code(), "policy-error");
    }
    let err = LeasePolicy::new(None)
        .unwrap()
        .expiry(u64::MAX)
        .unwrap_err();
    assert!(err.to_string().contains("clock"));
    assert_eq!(err.reason_code(), "policy-error");
}
