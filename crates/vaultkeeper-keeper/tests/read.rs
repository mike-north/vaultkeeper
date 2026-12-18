//! The secret keeper records decisions before each call into its owned backend.
use std::sync::{Arc, Mutex};
use vaultkeeper_custody::{
    BackendCapabilities, CustodyOutcome, PresenceCapableBackend, SecretValue, VaultError,
    backend::SecretBackend,
};
use vaultkeeper_keeper::{
    AuditRecord, AuditSink, Decision, Keeper, KeeperError, Operation, Outcome, ReadRequest, Reason,
    RequestDigest, Sink,
};

const SECRET: &[u8] = b"sentinel-secret\xff";

#[derive(Default)]
struct State {
    events: Vec<String>,
    records: Vec<AuditRecord>,
    fail_audit: usize,
    backend_fails: bool,
    presence_capable: bool,
    probe_fails: bool,
    omit_evidence: bool,
}
struct Audit(Arc<Mutex<State>>);
#[async_trait::async_trait]
impl AuditSink for Audit {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
        tokio::task::yield_now().await;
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
    async fn store(&self, id: &str, value: &SecretValue) -> Result<(), VaultError> {
        assert_eq!(value.as_bytes(), SECRET);
        self.0.lock().unwrap().events.push(format!("store:{id}"));
        Ok(())
    }
    async fn retrieve(&self, _: &str) -> Result<SecretValue, VaultError> {
        panic!("outcome must be retained")
    }
    async fn delete(&self, id: &str) -> Result<(), VaultError> {
        self.0.lock().unwrap().events.push(format!("delete:{id}"));
        Ok(())
    }
    async fn exists(&self, id: &str) -> Result<bool, VaultError> {
        self.0.lock().unwrap().events.push(format!("exists:{id}"));
        Ok(id == "asset-a")
    }
    fn as_presence_capable(&self) -> Option<&dyn PresenceCapableBackend> {
        Some(self)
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
        if !state.omit_evidence {
            outcome.evidence = Some(vaultkeeper_custody::PresenceEvidence::new(
                "touch".into(),
                42,
            ));
        }
        Ok(outcome)
    }
}

#[async_trait::async_trait]
impl PresenceCapableBackend for Backend {
    async fn get_capabilities(&self) -> Result<BackendCapabilities, VaultError> {
        let mut state = self.0.lock().unwrap();
        state.events.push("probe".into());
        if state.probe_fails {
            return Err(VaultError::Filesystem {
                message: "capability probe failed".into(),
                path: "probe-path".into(),
                permission: "read".into(),
                code: Some("EIO".into()),
            });
        }
        Ok(BackendCapabilities {
            presence_per_use: state.presence_capable,
            presence_enforced_operations: None,
        })
    }
}

/// Probe failures retain their diagnostics and still produce an audited denial.
#[tokio::test]
async fn profile_read_preserves_capability_probe_failure() {
    let state = Arc::new(Mutex::new(State {
        probe_fails: true,
        ..State::default()
    }));
    let error = keeper(&state)
        .read_profile_secret("asset-a", true)
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultError::Filesystem { ref path, ref code, .. }
        if path == "probe-path" && code.as_deref() == Some("EIO"))
    );
    let state = state.lock().unwrap();
    assert_eq!(state.events, ["decision", "probe", "decision"]);
    let [probe, read] = state.records.as_slice() else {
        panic!("expected two distinct decisions")
    };
    assert_eq!(probe.decision, Decision::Allow);
    assert_eq!(read.decision, Decision::Deny);
    assert_eq!(read.reason, Reason::PresenceUnavailable);
    assert_eq!(read.outcome, Outcome::Decision);
}

/// Each operation sees its own allow, and custody sees the exact asset that
/// was selected. No two operation/target pairs share a digest.
#[tokio::test]
async fn administration_admits_each_custody_call_once() {
    let state = Arc::new(Mutex::new(State {
        presence_capable: true,
        ..State::default()
    }));
    let keeper = keeper(&state);
    let value = SecretValue::from(SECRET.to_vec());
    keeper.store_secret("asset-a", &value, true).await.unwrap();
    keeper.store_secret("asset-b", &value, false).await.unwrap();
    keeper.delete_secret("asset-b", false).await.unwrap();
    assert!(keeper.secret_exists("asset-a").await.unwrap());
    assert!(!keeper.secret_exists("asset-b").await.unwrap());
    let (kind, _, capabilities) = keeper.inspect_capabilities().await.unwrap();
    assert_eq!(kind, "test");
    assert!(capabilities.presence_per_use);
    let state = state.lock().unwrap();
    assert_eq!(
        state.events,
        [
            "decision",
            "probe",
            "decision",
            "store:asset-a",
            "decision",
            "store:asset-b",
            "decision",
            "delete:asset-b",
            "decision",
            "exists:asset-a",
            "decision",
            "exists:asset-b",
            "decision",
            "probe",
        ]
    );
    let digests: std::collections::HashSet<_> =
        state.records.iter().map(|r| r.request_digest).collect();
    assert_eq!(digests.len(), state.records.len());
    for record in &state.records {
        assert_eq!(record.decision, Decision::Allow);
        assert!(record.evidence.is_none());
        assert!(!record.to_json_line().contains("sentinel-secret"));
    }
}

/// A failed acknowledgement prevents the operation whose decision failed.
#[tokio::test]
async fn read_presence_probe_requires_its_own_acknowledgement() {
    let state = Arc::new(Mutex::new(State {
        fail_audit: 1,
        ..State::default()
    }));
    let error = keeper(&state)
        .read_profile_secret("asset-a", true)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("audit record was not acknowledged")
    );
    let state = state.lock().unwrap();
    assert!(state.events.iter().all(|event| event == "decision"));
}

/// Acknowledging a capability probe grants no authority to perform the write.
#[tokio::test]
async fn store_needs_an_acknowledgement_after_its_presence_probe() {
    let state = Arc::new(Mutex::new(State {
        fail_audit: 2,
        presence_capable: true,
        ..State::default()
    }));
    let error = keeper(&state)
        .store_secret("asset-a", &SecretValue::from(SECRET.to_vec()), true)
        .await
        .unwrap_err();
    assert!(matches!(error, VaultError::AuthorizationDenied { .. }));
    assert_eq!(
        state.lock().unwrap().events,
        ["decision", "probe", "decision"]
    );
}

fn request() -> ReadRequest {
    ReadRequest::new(
        "test".into(),
        "asset-a".into(),
        Operation::Reveal,
        Sink::TrustedEmbedder,
    )
}
fn keeper(state: &Arc<Mutex<State>>) -> Keeper<Audit> {
    Keeper::new(Box::new(Backend(state.clone())), Audit(state.clone()))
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

/// Capability authorizes attempting custody; only the resulting evidence permits handoff.
#[tokio::test]
async fn profile_read_requires_capability_and_evidence_for_this_call() {
    let state = Arc::new(Mutex::new(State::default()));
    let keeper = keeper(&state);
    assert!(matches!(
        keeper.read_profile_secret("asset-a", true).await,
        Err(VaultError::NotCapable { .. })
    ));
    {
        let mut state = state.lock().unwrap();
        assert_eq!(state.events, ["decision", "probe", "decision"]);
        assert_eq!(state.records[1].decision, Decision::Deny);
        assert_eq!(state.records[1].reason.as_str(), "presence-unavailable");
        state.presence_capable = true;
        state.events.clear();
        state.records.clear();
    }
    assert_eq!(
        keeper
            .read_profile_secret("asset-a", true)
            .await
            .unwrap()
            .as_bytes(),
        SECRET
    );
    {
        let mut state = state.lock().unwrap();
        assert_eq!(
            state.events,
            [
                "decision",
                "probe",
                "decision",
                "retrieve:asset-a",
                "release"
            ]
        );
        assert_ne!(
            state.records[1].request_digest,
            RequestDigest::for_request(&request())
        );
        assert_eq!(state.records[2].outcome, Outcome::Released);
        assert!(state.records[2].evidence.is_some());
        state.omit_evidence = true;
        state.events.clear();
        state.records.clear();
    }
    let error = keeper
        .read_profile_secret("asset-a", true)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("fresh presence"));
    assert!(error.to_string().contains("retry"));
    let state = state.lock().unwrap();
    assert_eq!(
        state.events,
        [
            "decision",
            "probe",
            "decision",
            "retrieve:asset-a",
            "release"
        ]
    );
    assert_eq!(state.records[2].reason.as_str(), "presence-not-proven");
    assert_eq!(state.records[2].outcome, Outcome::Voided);
    assert!(state.records[2].evidence.is_none());
}

#[tokio::test]
async fn floor_denies_untrusted_sink_and_wrong_backend() {
    for (request, reason) in [
        (
            ReadRequest::new(
                "test".into(),
                "asset-a".into(),
                Operation::Reveal,
                Sink::Other,
            ),
            Reason::SinkNotAllowed,
        ),
        (
            ReadRequest::new(
                "other".into(),
                "asset-a".into(),
                Operation::Reveal,
                Sink::TrustedEmbedder,
            ),
            Reason::NotConfigured,
        ),
        (
            ReadRequest::new(
                "test".into(),
                "".into(),
                Operation::Reveal,
                Sink::TrustedEmbedder,
            ),
            Reason::PolicyError,
        ),
    ] {
        let state = Arc::new(Mutex::new(State::default()));
        assert_eq!(
            keeper(&state).read(request).await.unwrap_err(),
            KeeperError::Denied(reason)
        );
        let state = state.lock().unwrap();
        assert_eq!(state.events, ["decision"]);
        assert_eq!(state.records[0].decision, Decision::Deny);
        assert_ne!(state.records[0].reason, Reason::Allowed);
    }
}

#[test]
fn denial_reasons_expose_specified_stable_codes() {
    assert_eq!(Reason::SinkNotAllowed.as_str(), "sink-not-allowed");
    assert_eq!(Reason::NotConfigured.as_str(), "not-configured");
    assert_eq!(Reason::PolicyError.as_str(), "policy-error");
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
        assert_eq!(error, KeeperError::AuditUnacknowledged);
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
    assert_eq!(error, KeeperError::CustodyFailed);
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
        ReadRequest::new(
            "test".into(),
            "asset-b".into(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        ),
        ReadRequest::new(
            "other".into(),
            "asset-a".into(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        ),
        ReadRequest::new(
            "test".into(),
            "asset-a".into(),
            Operation::Reveal,
            Sink::Other,
        ),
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
    assert_eq!(
        state.records[0].request_digest,
        RequestDigest::for_request(&request())
    );
    assert_eq!(state.records[0].request_digest.as_bytes().len(), 48);
    let expected = "a92d0f51e6311f2f1a0ae39714fa25d6333da7433a02ca7fa6b12293055fa53452ee6f51f9be5db5c460da1ed961fd29";
    let actual: String = RequestDigest::for_request(&request())
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(actual, expected);
    let left = ReadRequest::new("ab".into(), "c".into(), Operation::Reveal, Sink::Other);
    let right = ReadRequest::new("a".into(), "bc".into(), Operation::Reveal, Sink::Other);
    assert_ne!(
        RequestDigest::for_request(&left),
        RequestDigest::for_request(&right)
    );
}

#[tokio::test]
async fn unacknowledged_records_take_precedence_over_denial_and_custody_failure() {
    let denied_state = Arc::new(Mutex::new(State {
        fail_audit: 1,
        ..State::default()
    }));
    let denied = ReadRequest::new(
        "test".into(),
        "asset-a".into(),
        Operation::Reveal,
        Sink::Other,
    );
    assert_eq!(
        keeper(&denied_state).read(denied).await.unwrap_err(),
        KeeperError::AuditUnacknowledged
    );
    assert_eq!(denied_state.lock().unwrap().events, ["decision"]);

    let failed_state = Arc::new(Mutex::new(State {
        fail_audit: 2,
        backend_fails: true,
        ..State::default()
    }));
    assert_eq!(
        keeper(&failed_state).read(request()).await.unwrap_err(),
        KeeperError::AuditUnacknowledged
    );
    assert_eq!(
        failed_state.lock().unwrap().records[1].outcome,
        Outcome::BackendFailed
    );
}
