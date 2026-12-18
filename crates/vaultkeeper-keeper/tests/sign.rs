//! The keeper binds one audited request to a detached signature and its handoff.

use std::sync::{Arc, Mutex};
use vaultkeeper_custody::backend::{SecretBackend, SigningBackend};
use vaultkeeper_custody::{SigningAlgorithm, VaultError, backend::InMemoryBackend};
use vaultkeeper_keeper::{
    AuditRecord, AuditSink, Decision, Outcome, Reason, SignRequest, SigningKeeper, Sink,
};

#[derive(Default, Clone)]
struct Audit {
    records: Arc<Mutex<Vec<AuditRecord>>>,
    fail_at: Option<Outcome>,
}

#[async_trait::async_trait]
impl AuditSink for Audit {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
        self.records.lock().unwrap().push(record.clone());
        if self.fail_at == Some(record.outcome) {
            return Err(VaultError::Other("simulated audit failure".into()));
        }
        Ok(())
    }
}

async fn fixture(audit: Audit) -> (SigningKeeper<Audit>, String, String) {
    let backend = InMemoryBackend::new();
    for id in ["release-key", "other-key"] {
        backend
            .generate_signing_key(id, SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
    }
    let kid = backend.get_public_key("release-key").await.unwrap().kid;
    let backend_type = backend.backend_type().to_owned();
    (
        SigningKeeper::new(Box::new(backend), audit),
        backend_type,
        kid,
    )
}

/// A different enrolled key cannot stand in for the pinned key. A suite or
/// sink the keeper does not support is denied before it issues custody authority.
#[tokio::test]
async fn refuses_key_suite_and_sink_substitution() {
    let audit = Audit::default();
    let (keeper, backend, kid) = fixture(audit.clone()).await;
    let request = SignRequest {
        backend: &backend,
        key_ref: "release-key",
        kid: &kid,
        suite: "ML-DSA-87",
        payload: b"payload",
        sink: Sink::TrustedEmbedder,
        require_presence: false,
    };
    let wrong_suite = SignRequest {
        suite: "ES256",
        ..request
    };
    let error = keeper
        .sign(wrong_suite, [1; 16], async || {
            panic!("unsupported suite reached live authority check")
        })
        .await
        .unwrap_err();
    assert!(matches!(error, VaultError::InvalidAlgorithm { .. }));
    let wrong_sink = SignRequest {
        sink: Sink::Other,
        ..request
    };
    let error = keeper
        .sign(wrong_sink, [2; 16], async || {
            panic!("wrong sink reached live authority check")
        })
        .await
        .unwrap_err();
    assert!(matches!(error, VaultError::AuthorizationDenied { .. }));
    let wrong_key = SignRequest {
        key_ref: "other-key",
        ..request
    };
    let error = keeper
        .sign(wrong_key, [3; 16], async || Ok(()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultError::AuthorizationDenied { ref message } if message.contains("key does not match"))
    );
    let records = audit.records.lock().unwrap();
    assert_eq!(records[0].decision, Decision::Deny);
    assert_eq!(records[1].reason, Reason::SinkNotAllowed);
    assert_eq!(records.last().unwrap().outcome, Outcome::BackendFailed);
    assert!(
        records
            .iter()
            .all(|record| record.outcome != Outcome::Released)
    );
}

/// A signature can cross the keeper only when both records reached the sink.
#[tokio::test]
async fn requires_both_audit_acknowledgements() {
    for failed in [Outcome::Decision, Outcome::Released] {
        let audit = Audit {
            fail_at: Some(failed),
            ..Audit::default()
        };
        let (keeper, backend, kid) = fixture(audit.clone()).await;
        let mut went_live = false;
        let error = keeper
            .sign(
                SignRequest {
                    backend: &backend,
                    key_ref: "release-key",
                    kid: &kid,
                    suite: "ML-DSA-87",
                    payload: b"payload",
                    sink: Sink::TrustedEmbedder,
                    require_presence: false,
                },
                [1; 16],
                async || {
                    went_live = true;
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("audit record was not acknowledged")
        );
        assert_eq!(went_live, failed == Outcome::Released);
        let records = audit.records.lock().unwrap();
        if failed == Outcome::Decision {
            assert_eq!(records.len(), 1);
        } else {
            assert_eq!(records.last().unwrap().outcome, Outcome::Voided);
        }
    }
}

/// An acknowledged release is provisional until the last live check. A
/// revocation between append and acknowledgement must supersede the release.
#[tokio::test]
async fn authority_lost_at_release_acknowledgement_voids_the_signature() {
    let audit = Audit::default();
    let (keeper, backend, kid) = fixture(audit.clone()).await;
    let payload = b"release payload with embedded \x00";
    let error = keeper
        .sign(
            SignRequest {
                backend: &backend,
                key_ref: "release-key",
                kid: &kid,
                suite: "ML-DSA-87",
                payload,
                sink: Sink::TrustedEmbedder,
                require_presence: false,
            },
            [9; 16],
            async || {
                if audit.records.lock().unwrap().last().unwrap().outcome == Outcome::Released {
                    Err(VaultError::TokenRevoked {
                        message: "test lease revoked during append".into(),
                    })
                } else {
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, VaultError::TokenRevoked { .. }));

    use sha2::{Digest, Sha384};
    let payload_digest = Sha384::digest(payload);
    let mut expected = Sha384::new();
    for field in [
        b"vaultkeeper-sign-jws-v1".as_slice(),
        backend.as_bytes(),
        b"release-key",
        kid.as_bytes(),
        b"ML-DSA-87",
        payload_digest.as_slice(),
        b"trusted-embedder",
        b"",
    ] {
        expected.update((field.len() as u64).to_be_bytes());
        expected.update(field);
    }
    let expected: [u8; 48] = expected.finalize().into();
    let records = audit.records.lock().unwrap();
    assert_eq!(
        records
            .iter()
            .map(|record| record.outcome)
            .collect::<Vec<_>>(),
        [Outcome::Decision, Outcome::Released, Outcome::Voided]
    );
    assert!(
        records
            .iter()
            .all(|record| record.request_digest.as_bytes() == &expected
                && record.attempt_id == Some([9; 16]))
    );
    assert_eq!(records[2].reason, Reason::LeaseEnded);
}
