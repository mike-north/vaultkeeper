//! Resolve a vault's lease lifetime without consulting a clock or performing I/O.
//!
//! The returned expiry uses seconds in the caller's clock and is exclusive.
//! The caller records the decision reason and passes the expiry to the ledger.

use crate::Reason;
use vaultkeeper_custody::VaultError;
use vaultkeeper_custody::config::{PolicyConfig, validate_policy_config};

/// The lifetime used when the vault has not specified one.
pub const DEFAULT_LEASE_SECONDS: u64 = 3600;

/// Validated, immutable lease terms for subsequent issue decisions.
#[derive(Debug, Clone, Copy)]
pub struct LeasePolicy {
    seconds: u64,
}

/// An expiry cannot be represented in the caller's clock domain.
#[derive(Debug, thiserror::Error)]
#[error(
    "The lease could not be issued because its expiry exceeds the clock range; check the clock and retry."
)]
pub struct ExpiryError;

/// Invalid lease settings cannot be used to create a policy.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct PolicyConfigError(#[from] VaultError);

impl PolicyConfigError {
    /// Stable refusal reason for audit records.
    pub fn reason_code(&self) -> &'static str {
        Reason::PolicyError.as_str()
    }
}

impl ExpiryError {
    /// Stable refusal reason for audit records.
    pub fn reason_code(&self) -> &'static str {
        Reason::PolicyError.as_str()
    }
}

impl LeasePolicy {
    /// Validate configuration before it is used to issue a lease.
    pub fn new(config: Option<&PolicyConfig>) -> Result<Self, PolicyConfigError> {
        if let Some(config) = config {
            validate_policy_config(config)?;
        }
        Ok(Self {
            seconds: config
                .and_then(|p| p.lease_seconds)
                .unwrap_or(DEFAULT_LEASE_SECONDS),
        })
    }

    /// Return the lifetime that will be granted to each new lease.
    pub fn lease_seconds(&self) -> u64 {
        self.seconds
    }

    /// Compute the exclusive expiry from an issue time expressed in seconds.
    pub fn expiry(&self, issued_at: u64) -> Result<u64, ExpiryError> {
        issued_at.checked_add(self.seconds).ok_or(ExpiryError)
    }

    /// Stable reason for a lease issued under this policy.
    pub fn reason_code(&self) -> &'static str {
        self.reason().as_str()
    }

    /// Reason accepted by the audit record for an issuance decision.
    pub fn reason(&self) -> Reason {
        Reason::PolicyV1LeaseSeconds
    }
}
