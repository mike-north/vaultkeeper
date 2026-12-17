//! Material-free events and the acknowledgement boundary for each use.
use vaultkeeper_custody::{PresenceEvidence, VaultError};

/// Decision made by the native floor for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Stable reason for a decision; it never contains material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Allowed,
    SinkNotAllowed,
    NotConfigured,
    PolicyError,
}

/// Stage or result of an attempt represented by an audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Decision,
    Released,
    BackendFailed,
}

/// An attempt's digest and decision, plus facts available at this stage.
/// The optional policy hash is absent until policy evaluation is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Digest of the complete request evaluated by the floor.
    pub request_digest: [u8; 32],
    /// The decision that governs this attempt.
    pub decision: Decision,
    /// Why the floor reached that decision.
    pub reason: Reason,
    /// Digest of evaluated policy, when policy is available.
    pub policy_hash: Option<[u8; 32]>,
    /// Fresh action observed by custody for this operation, if any.
    pub evidence: Option<PresenceEvidence>,
    /// Backend-assigned asset revision, if custody supplied one.
    pub version: Option<String>,
    /// The event's position or terminal result in the use flow.
    pub outcome: Outcome,
}

/// Acknowledges a record only when it has been accepted by the audit system.
/// Errors are deliberately not propagated because sink diagnostics may be sensitive.
pub trait AuditSink: Send + Sync {
    fn record(&self, record: &AuditRecord) -> Result<(), VaultError>;
}
