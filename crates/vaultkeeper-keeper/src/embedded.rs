//! Synchronous release of one already-admitted sealed token to its embedder.

use crate::audit::audit_refusal;
use crate::{AuditRecord, Decision, Outcome, Reason, RequestDigest};
use vaultkeeper_custody::VaultError;
use zeroize::Zeroizing;

/// A move-only release request for an authenticated token aimed at its embedder.
/// The token's material stays in the admitting vault until the keeper calls
/// the handoff. Admission and usage accounting belong to that vault.
pub struct EmbeddedRelease {
    digest: RequestDigest,
    attempt_id: [u8; 16],
}

impl EmbeddedRelease {
    /// Bind one release attempt to the compact JWE and the embedding sink.
    pub fn new(jwe: &str, attempt_id: [u8; 16]) -> Self {
        Self {
            digest: RequestDigest::from_fields([
                b"vaultkeeper-sealed-embedder-v1".as_slice(),
                jwe.as_bytes(),
            ]),
            attempt_id,
        }
    }

    /// Bind an SDK handoff to its operation, exact asset encoding and original
    /// compact token. Admission and the use charge still belong to the SDK.
    pub fn for_sdk(jwe: &str, asset: &str, operation: &str, attempt_id: [u8; 16]) -> Self {
        Self {
            digest: RequestDigest::from_fields([
                b"vaultkeeper-ts-sealed-release-v1".as_slice(),
                operation.as_bytes(),
                asset.as_bytes(),
                jwe.as_bytes(),
            ]),
            attempt_id,
        }
    }

    /// Require acknowledgement of the allow and release records. The vault's
    /// handoff must synchronously enforce eligibility and take the bound value
    /// exactly once, after the last acknowledgement. A failed handoff voids
    /// the release and leaves the existing admission charge in effect.
    pub fn release(
        self,
        acknowledge: impl FnMut(&AuditRecord) -> Result<(), VaultError>,
        handoff: impl FnOnce() -> Result<Zeroizing<String>, VaultError>,
    ) -> Result<Zeroizing<String>, VaultError> {
        self.release_to_host(acknowledge, handoff)
    }

    /// A host can retain its native encoding without copying material through
    /// a Rust string, provided its handoff runs only within this release gate.
    pub fn release_to_host<T>(
        self,
        mut acknowledge: impl FnMut(&AuditRecord) -> Result<(), VaultError>,
        handoff: impl FnOnce() -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        let mut record = AuditRecord::new(
            self.digest,
            Decision::Allow,
            Reason::Allowed,
            Outcome::Decision,
        );
        record.attempt_id = Some(self.attempt_id);
        acknowledge(&record).map_err(|_| audit_refusal())?;
        record.outcome = Outcome::Released;
        let result = acknowledge(&record)
            .map_err(|_| audit_refusal())
            .and_then(|()| handoff());
        if let Err(error) = &result {
            record.outcome = Outcome::Voided;
            record.reason = match error {
                VaultError::TokenExpired { .. }
                | VaultError::TokenRevoked { .. }
                | VaultError::KeyRevoked { .. } => Reason::LeaseEnded,
                _ => Reason::PolicyError,
            };
            let _ = acknowledge(&record);
        }
        result
    }
}
