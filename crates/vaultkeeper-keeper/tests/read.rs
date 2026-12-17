//! The public embedding boundary records both decisions and releases.
use std::sync::{Arc, Mutex};
use vaultkeeper_custody::{CustodyOutcome, SecretValue, VaultError, backend::SecretBackend};
use vaultkeeper_keeper::{
    AuditRecord, AuditSink, Decision, Keeper, Operation, Outcome, ReadRequest, Reason, Sink,
};

const SECRET: &[u8] = b"sentinel-secret\xff";

#[derive(Default)]
struct State {
    events: Vec<String>,
    records: Vec<AuditRecord>,
    fail_audit: usize,
    backend_fails: bool,
}
struct Audit(Arc<Mutex<State>>);
impl AuditSink for Audit {
    fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
        let mut state = self.0.lock().unwrap();
        state.events.push(
            match record.outcome {
                Outcome::Decision => "decision",
                _ => "release",
            }
            .into(),
        );
        state.records.push(record.clone());
        if state.fail_audit == state.records.len() {
            Err(VaultError::Other("audit unavailable".into()))
        } else {
            Ok(())
        }
    }
}
struct Backend(Arc<Mutex<State>>);
#[async_trait::async_trait]
impl SecretBackend for Backend {
    fn backend_type(&self) -> &str {
        "test"
    }
    fn display_name(&self) -> &str {
        "test"
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn store(&self, _: &str, _: &SecretValue) -> Result<(), VaultError> {
        unreachable!()
    }
    async fn retrieve(&self, _: &str) -> Result<SecretValue, VaultError> {
        panic!("outcome must be retained")
    }
    async fn delete(&self, _: &str) -> Result<(), VaultError> {
        unreachable!()
    }
    async fn exists(&self, _: &str) -> Result<bool, VaultError> {
        unreachable!()
    }
    async fn retrieve_with_outcome(
        &self,
        id: &str,
    ) -> Result<CustodyOutcome<SecretValue>, VaultError> {
        let mut state = self.0.lock().unwrap();
        state.events.push(format!("retrieve:{id}"));
        if state.backend_fails {
            return Err(VaultError::Other(
                String::from_utf8_lossy(SECRET).into_owned(),
            ));
        }
        let mut outcome = CustodyOutcome::new(SecretValue::from(SECRET.to_vec()));
        outcome.version = Some("revision-7".into());
        outcome.evidence = Some(vaultkeeper_custody::PresenceEvidence::new(
            "touch".into(),
            42,
        ));
        Ok(outcome)
    }
}
fn request() -> ReadRequest {
    ReadRequest {
        backend: "test".into(),
        asset: "asset-a".into(),
        operation: Operation::Reveal,
        sink: Sink::TrustedEmbedder,
    }
}
fn keeper(state: &Arc<Mutex<State>>) -> Keeper<Backend, Audit> {
    Keeper::new(Backend(state.clone()), Audit(state.clone()))
}

#[tokio::test]
async fn allowed_read_records_before_each_boundary() {
    let state = Arc::new(Mutex::new(State::default()));
    let value = keeper(&state).read(request()).await.unwrap();
    assert_eq!(value.as_bytes(), SECRET);
    let state = state.lock().unwrap();
    assert_eq!(state.events, ["decision", "retrieve:asset-a", "release"]);
    assert_eq!(state.records[0].decision, Decision::Allow);
    assert_eq!(state.records[0].reason, Reason::Allowed);
    assert_eq!(state.records[1].outcome, Outcome::Released);
    assert_eq!(state.records[1].version.as_deref(), Some("revision-7"));
    assert_eq!(
        state.records[1].evidence.as_ref().unwrap().mechanism,
        "touch"
    );
    assert_eq!(
        state.records[0].request_digest,
        state.records[1].request_digest
    );
    assert!(!format!("{:?}", state.records).contains("sentinel-secret"));
}

#[tokio::test]
async fn floor_denies_untrusted_sink_and_wrong_backend() {
    for request in [
        ReadRequest {
            sink: Sink::Other,
            ..request()
        },
        ReadRequest {
            backend: "other".into(),
            ..request()
        },
    ] {
        let state = Arc::new(Mutex::new(State::default()));
        assert!(keeper(&state).read(request).await.is_err());
        let state = state.lock().unwrap();
        assert_eq!(state.events, ["decision"]);
        assert_eq!(state.records[0].decision, Decision::Deny);
        assert_ne!(state.records[0].reason, Reason::Allowed);
    }
}

#[tokio::test]
async fn audit_failure_prevents_or_discards_material() {
    for (fail_audit, expected) in [
        (1, vec!["decision"]),
        (2, vec!["decision", "retrieve:asset-a", "release"]),
    ] {
        let state = Arc::new(Mutex::new(State {
            fail_audit,
            ..State::default()
        }));
        let error = keeper(&state).read(request()).await.unwrap_err();
        assert!(!format!("{error:?} {error}").contains("sentinel-secret"));
        assert_eq!(state.lock().unwrap().events, expected);
    }
}

#[tokio::test]
async fn backend_failure_is_recorded_without_exposing_diagnostics() {
    let state = Arc::new(Mutex::new(State {
        backend_fails: true,
        ..State::default()
    }));
    let error = keeper(&state).read(request()).await.unwrap_err();
    assert!(!format!("{error:?} {error}").contains("sentinel-secret"));
    let state = state.lock().unwrap();
    assert_eq!(state.events, ["decision", "retrieve:asset-a", "release"]);
    assert_eq!(state.records[1].outcome, Outcome::BackendFailed);
    assert!(!format!("{:?}", state.records).contains("sentinel-secret"));
}

#[tokio::test]
async fn digest_binds_each_request_field() {
    let state = Arc::new(Mutex::new(State::default()));
    let keeper = keeper(&state);
    for request in [
        request(),
        ReadRequest {
            asset: "asset-b".into(),
            ..request()
        },
        ReadRequest {
            backend: "other".into(),
            ..request()
        },
        ReadRequest {
            sink: Sink::Other,
            ..request()
        },
    ] {
        let _ = keeper.read(request).await;
    }
    let state = state.lock().unwrap();
    let digests: std::collections::HashSet<_> = state
        .records
        .iter()
        .filter(|record| record.outcome == Outcome::Decision)
        .map(|record| record.request_digest)
        .collect();
    assert_eq!(digests.len(), 4);
}
