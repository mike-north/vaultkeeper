//! Operation results and first-hand presence observations from custody backends.

/// The result of one successful custody operation, with context for that call.
/// Construct this through [`CustodyOutcome::new`] so fields can be added later.
/// ```compile_fail
/// use vaultkeeper_custody::CustodyOutcome;
/// let _ = CustodyOutcome { value: (), version: None, evidence: None };
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct CustodyOutcome<T> {
    /// The revealed secret, signature bytes, or `()` for a write or removal.
    pub value: T,
    /// A backend-assigned version of the asset involved, if available.
    /// An encoding or schema version does not identify a revision of an asset.
    pub version: Option<String>,
    /// A fresh human action that the backend established for this operation.
    pub evidence: Option<PresenceEvidence>,
}

impl<T> CustodyOutcome<T> {
    /// Create an outcome without an asset version or presence observation.
    pub fn new(value: T) -> Self {
        Self {
            value,
            version: None,
            evidence: None,
        }
    }
}

/// A human action the backend established was required and completed for one call.
/// Backends supply this only from observations of the operation itself. A
/// capability report, unlocked state, or previously authorized action cannot
/// establish this evidence. This value says whether a person acted and carries
/// no information about the person's identity.
/// Construct this through [`PresenceEvidence::new`] so fields can be added later.
/// ```compile_fail
/// use vaultkeeper_custody::{PresenceEvidence, VouchingParty};
/// let _ = PresenceEvidence { mechanism: "touch".into(), at: 1, vouched_by: VouchingParty::Vaultkeeper };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresenceEvidence {
    /// Open mechanism name, for example `hardware-touch`.
    pub mechanism: String,
    /// Unix time in seconds when the backend observed the action complete.
    /// This is the backend's observation time, not a device-signed timestamp.
    pub at: u64,
    /// The party standing behind the observation (`vouchedBy` in spec 002).
    pub vouched_by: VouchingParty,
}

impl PresenceEvidence {
    /// Record a fresh action observed by a backend and vouched for by Vaultkeeper.
    /// `at` is the observation time in Unix seconds, not a signed device time.
    pub fn new(mechanism: String, at: u64) -> Self {
        Self {
            mechanism,
            at,
            vouched_by: VouchingParty::Vaultkeeper,
        }
    }

    /// Whether this approval required its own fresh action (`perApprovalAction`
    /// in spec 002). Absence of evidence is expressed by the enclosing outcome.
    pub fn per_approval_action(&self) -> bool {
        true
    }
}

/// Closed vocabulary for the party vouching for presence (spec 002).
/// Naming a party other than Vaultkeeper requires evidence callers can
/// independently re-check with that party's verification material.
/// ```compile_fail
/// use vaultkeeper_custody::VouchingParty;
/// let _ = VouchingParty::Yubico;
/// ```
/// ```compile_fail
/// use vaultkeeper_custody::VouchingParty;
/// let _ = VouchingParty::OnePassword;
/// ```
/// ```compile_fail
/// use vaultkeeper_custody::VouchingParty;
/// let _ = VouchingParty::Apple;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VouchingParty {
    /// Vaultkeeper stands behind what its backend observed.
    Vaultkeeper,
}
