//! The release gate for the current native, secret-bearing JWE format.
//!
//! The trusted adapter authenticates the claims and supplies the existing
//! admission ledger and key checks. The keeper owns the pending value and
//! orders admission, audit and recheck before handing it to delivery.

use crate::{AuditRecord, AuditSink, Decision, KeeperError, Outcome, Reason, RequestDigest};
use vaultkeeper_custody::{SecretValue, VaultError};

/// Native authority checks bound by the embedding vault to one authenticated JWE.
#[async_trait::async_trait]
pub trait SealedTokenAdmission: Send {
    /// Admit at most one use, durably spending it if the token is finite.
    async fn admit(&mut self) -> Result<(), VaultError>;

    /// Recheck the admitted token's key eligibility and expiry without spending a use.
    async fn recheck(&mut self) -> Result<(), VaultError>;
}

/// Pending material for one native launch. Only the release gate can take the
/// bytes. Dropping a pending attempt discards its material.
///
/// ```compile_fail
/// use vaultkeeper_keeper::SealedToken;
/// fn bypass(pending: SealedToken) {
///     let _ = pending.value;
/// }
/// ```
pub struct SealedToken {
    digest: RequestDigest,
    /// Unique among admissions, even for the same JWE and destination.
    attempt_id: [u8; 16],
    value: SecretValue,
}

impl SealedToken {
    /// Stage the value of an authenticated compact JWE for one child environment variable.
    /// The caller supplies a fresh attempt ID so overlapping requests can be audited independently.
    pub fn new(jwe: &str, variable: &str, attempt_id: [u8; 16], value: SecretValue) -> Self {
        Self {
            digest: RequestDigest::for_sealed_release(jwe, variable),
            attempt_id,
            value,
        }
    }

    /// Consume this attempt. Audit acknowledgement can wait, so the final
    /// authority check happens after it and before the bytes leave the keeper.
    pub async fn release(
        self,
        admission: &mut impl SealedTokenAdmission,
        audit: &impl AuditSink,
    ) -> Result<SecretValue, VaultError> {
        let mut record = AuditRecord::new(
            self.digest,
            Decision::Allow,
            Reason::Allowed,
            Outcome::Decision,
        );
        record.attempt_id = Some(self.attempt_id);
        acknowledge(audit, &record).await?;
        if let Err(error) = admission.admit().await {
            // Admission may have committed a use before failing its final check.
            // Withhold the material without asserting that the use was refunded.
            record.outcome = Outcome::Voided;
            record.reason = refusal_reason(&error);
            acknowledge(audit, &record).await?;
            return Err(error);
        }

        record.outcome = Outcome::Released;
        if let Err(error) = acknowledge(audit, &record).await {
            // A failed acknowledgement may follow an append that is already
            // visible. Attempt to cancel that record before discarding the value.
            record.outcome = Outcome::Voided;
            record.reason = Reason::PolicyError;
            let _ = acknowledge(audit, &record).await;
            return Err(error);
        }

        if let Err(error) = admission.recheck().await {
            record.outcome = Outcome::Voided;
            record.reason = refusal_reason(&error);
            acknowledge(audit, &record).await?;
            return Err(error);
        }

        Ok(self.value)
    }
}

/// Report loss of token eligibility distinctly from other admission failures.
fn refusal_reason(error: &VaultError) -> Reason {
    match error {
        VaultError::KeyRevoked { .. }
        | VaultError::TokenRevoked { .. }
        | VaultError::TokenExpired { .. } => Reason::LeaseEnded,
        _ => Reason::PolicyError,
    }
}

/// Keep audit implementation diagnostics out of launcher errors.
async fn acknowledge(audit: &impl AuditSink, record: &AuditRecord) -> Result<(), VaultError> {
    audit
        .record(record)
        .await
        .map_err(|_| VaultError::Other(KeeperError::AuditUnacknowledged.to_string()))
}
