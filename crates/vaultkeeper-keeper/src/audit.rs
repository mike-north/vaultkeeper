//! Material-free events and the acknowledgement boundary for each use.
use crate::flow::RequestDigest;
use vaultkeeper_custody::{PresenceEvidence, VaultError};

/// Decision made by the native floor for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    Allow,
    Deny,
}

/// Stable reason for a decision; it never contains material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    Allowed,
    SinkNotAllowed,
    NotConfigured,
    PolicyError,
    /// The configured backend could not establish capability for this read.
    PresenceUnavailable,
    /// Custody yielded material without evidence of the required action.
    PresenceNotProven,
    /// The sealed token expired or lost key eligibility before handoff.
    #[cfg(not(target_arch = "wasm32"))]
    LeaseEnded,
}

impl Reason {
    /// Return the stable decision code; denial codes follow spec 003 §5.3.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::SinkNotAllowed => "sink-not-allowed",
            Self::NotConfigured => "not-configured",
            Self::PolicyError => "policy-error",
            Self::PresenceUnavailable => "presence-unavailable",
            Self::PresenceNotProven => "presence-not-proven",
            #[cfg(not(target_arch = "wasm32"))]
            Self::LeaseEnded => "lease-ended",
        }
    }
}

/// Stage or result of an attempt represented by an audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    Decision,
    Released,
    BackendFailed,
    /// The keeper withheld material after retrieval or during sealed-token admission.
    Voided,
}

/// An attempt's digest and decision, plus facts available at this stage.
/// The optional policy hash is absent until policy evaluation is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditRecord {
    /// Digest of the complete request evaluated by the floor.
    pub request_digest: RequestDigest,
    /// Correlates records of one sealed release when identical requests overlap.
    #[cfg(not(target_arch = "wasm32"))]
    pub attempt_id: Option<[u8; 16]>,
    /// The decision that governs this attempt.
    pub decision: Decision,
    /// Why the floor reached that decision.
    pub reason: Reason,
    /// Digest of evaluated policy, when policy is available.
    pub policy_hash: Option<[u8; 48]>,
    /// Fresh action observed by custody for this operation, if any.
    pub evidence: Option<PresenceEvidence>,
    /// Backend-assigned asset revision, if custody supplied one.
    pub version: Option<String>,
    /// The event's position or terminal result in the use flow.
    pub outcome: Outcome,
}

impl AuditRecord {
    /// Create a record with only the facts known at the decision boundary.
    pub fn new(
        request_digest: RequestDigest,
        decision: Decision,
        reason: Reason,
        outcome: Outcome,
    ) -> Self {
        Self {
            request_digest,
            #[cfg(not(target_arch = "wasm32"))]
            attempt_id: None,
            decision,
            reason,
            policy_hash: None,
            evidence: None,
            version: None,
            outcome,
        }
    }
}

/// Acknowledges a record only when it has been accepted by the audit system.
/// Errors are deliberately not propagated because sink diagnostics may be sensitive.
// A JavaScript-backed sink awaits futures that are not `Send` on wasm32.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait AuditSink: Send + Sync {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError>;
}
