//! Downstream backends can construct outcomes without inventing third-party claims.

use vaultkeeper_custody::{CustodyOutcome, PresenceEvidence, VouchingParty};

#[test]
fn downstream_backend_constructs_observed_and_unobserved_outcomes() {
    let evidence = PresenceEvidence::new("hardware-touch".into(), 123);
    assert_eq!(evidence.mechanism, "hardware-touch");
    assert_eq!(evidence.at, 123);
    assert!(evidence.per_approval_action());
    match evidence.vouched_by {
        VouchingParty::Vaultkeeper => (),
    }

    let mut outcome = CustodyOutcome::new("secret");
    assert!(outcome.version.is_none());
    assert!(outcome.evidence.is_none());
    outcome.version = Some("revision".into());
    outcome.evidence = Some(evidence);
    assert_eq!(outcome.value, "secret");
    assert_eq!(outcome.version.as_deref(), Some("revision"));
    assert!(outcome.evidence.is_some());
}
