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
    /// A lease lifetime was granted under the vault's seconds-based policy.
    PolicyV1LeaseSeconds,
    /// The configured backend could not establish capability for this operation.
    PresenceUnavailable,
    /// Custody yielded material without evidence of the required action.
    PresenceNotProven,
    /// The sealed token expired or lost key eligibility before handoff.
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
            Self::PolicyV1LeaseSeconds => "policy-v1-lease-seconds",
            Self::PresenceUnavailable => "presence-unavailable",
            Self::PresenceNotProven => "presence-not-proven",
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
    /// The keeper cancelled a use before handoff, including a provisional release.
    Voided,
}

/// An attempt's digest and decision, plus facts available at this stage.
/// The optional policy hash is absent until policy evaluation is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditRecord {
    /// Digest of the complete request evaluated by the floor.
    pub request_digest: RequestDigest,
    /// Correlates one attempt's records when identical requests overlap.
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

impl AuditRecord {
    /// Render one schema-versioned JSON Lines record, including its trailing newline.
    /// The field allowlist is shared by the native CLI and embedded hosts.
    pub fn to_json_line(&self) -> String {
        let hex = |bytes: &[u8]| -> String {
            use std::fmt::Write;
            let mut out = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                write!(out, "{byte:02x}").expect("writing to a String cannot fail");
            }
            out
        };
        let decision = match self.decision {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        };
        let outcome = match self.outcome {
            Outcome::Decision => "decision",
            Outcome::Released => "released",
            Outcome::BackendFailed => "backend-failed",
            Outcome::Voided => "voided",
        };
        let evidence = self.evidence.as_ref().map(|evidence| {
            serde_json::json!({
                "mechanism": evidence.mechanism,
                "at": evidence.at,
                "vouchedBy": match evidence.vouched_by {
                    vaultkeeper_custody::backend::VouchingParty::Vaultkeeper => "vaultkeeper",
                },
                "perApprovalAction": evidence.per_approval_action(),
            })
        });
        let mut fields = serde_json::json!({
            "schemaVersion": 1,
            "requestDigest": hex(self.request_digest.as_bytes()),
            "decision": decision,
            "reason": self.reason.as_str(),
            "outcome": outcome,
            "policyHash": self.policy_hash.as_ref().map(|value| hex(value)),
            "assetVersion": self.version,
            "evidence": evidence,
        });
        if let Some(attempt_id) = self.attempt_id.as_ref() {
            fields["attemptId"] = serde_json::Value::String(hex(attempt_id));
        }
        let mut line = fields.to_string();
        line.push('\n');
        line
    }
}

/// Sink failures must never expose underlying host diagnostics.
pub(crate) fn audit_refusal() -> VaultError {
    VaultError::AuthorizationDenied {
        message: "Secret release was refused because the audit record was not acknowledged. \
                  Restore a working audit sink and retry with a new authorization."
            .into(),
    }
}

/// Record a decision without including the value or host diagnostics.
pub(crate) async fn acknowledge_administration(
    audit: &dyn AuditSink,
    digest: RequestDigest,
    decision: Decision,
    reason: Reason,
) -> Result<(), VaultError> {
    audit
        .record(&AuditRecord::new(
            digest,
            decision,
            reason,
            Outcome::Decision,
        ))
        .await
        .map_err(|_| VaultError::AuthorizationDenied {
            message:
                "The custody operation was refused because the audit record was not acknowledged. \
                      Restore a working audit sink and retry."
                    .into(),
        })
}

/// Acknowledges a record only when it has been accepted by the audit system.
/// Errors are deliberately not propagated because sink diagnostics may be sensitive.
// A JavaScript-backed sink awaits futures that are not `Send` on wasm32.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait AuditSink: Send + Sync {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError>;
}
