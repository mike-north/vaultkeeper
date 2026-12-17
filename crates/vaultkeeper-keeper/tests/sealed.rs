//! Sealed release failures retain correlated, material-free audit outcomes.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Mutex;
use vaultkeeper_custody::{SecretValue, VaultError};
use vaultkeeper_keeper::{
    AuditRecord, AuditSink, Decision, Outcome, Reason, SealedToken, SealedTokenAdmission,
};

/// Admission may fail even after a durable reservation has been spent.
struct FailedAdmission;

#[async_trait::async_trait]
impl SealedTokenAdmission for FailedAdmission {
    async fn admit(&mut self) -> Result<(), VaultError> {
        Err(VaultError::KeyRevoked {
            message: "revoked during admission".into(),
        })
    }

    async fn recheck(&mut self) -> Result<(), VaultError> {
        panic!("failed admission must not reach recheck")
    }
}

/// Captures attempted records and can refuse the terminal acknowledgement.
struct Audit {
    records: Mutex<Vec<AuditRecord>>,
    fail_terminal: bool,
}

#[async_trait::async_trait]
impl AuditSink for Audit {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
        self.records.lock().unwrap().push(record.clone());
        if self.fail_terminal && record.outcome == Outcome::Voided {
            return Err(VaultError::Other("private audit failure".into()));
        }
        Ok(())
    }
}

/// A refused admission has one correlated terminal record; an unacknowledged
/// terminal record takes precedence over the admission error.
#[tokio::test]
async fn failed_admission_is_voided_and_audit_failure_takes_precedence() {
    for fail_terminal in [false, true] {
        let audit = Audit {
            records: Mutex::new(Vec::new()),
            fail_terminal,
        };
        let pending = SealedToken::new(
            "jwe",
            "SECRET",
            [7; 16],
            SecretValue::from(b"secret".to_vec()),
        );
        let error = pending
            .release(&mut FailedAdmission, &audit)
            .await
            .unwrap_err();
        if fail_terminal {
            assert!(
                matches!(error, VaultError::Other(ref message) if message.contains("audit") && !message.contains("private audit failure"))
            );
        } else {
            assert!(matches!(error, VaultError::KeyRevoked { .. }));
        }
        let records = audit.records.lock().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            (records[0].decision, records[0].outcome, records[0].reason),
            (Decision::Allow, Outcome::Decision, Reason::Allowed)
        );
        assert_eq!(
            (records[1].decision, records[1].outcome, records[1].reason),
            (Decision::Allow, Outcome::Voided, Reason::LeaseEnded)
        );
        assert_eq!(records[0].attempt_id, Some([7; 16]));
        assert_eq!(records[1].attempt_id, records[0].attempt_id);
        assert_eq!(records[1].request_digest, records[0].request_digest);
    }
}
