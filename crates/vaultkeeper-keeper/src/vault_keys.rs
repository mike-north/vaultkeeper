//! Admission for the sealed-token adapter's vault-key and revocation writes.
//!
//! The adapter owns the legacy key format and lock protocol. This boundary
//! owns the operation and target, and dispatches the authorized request once.

use crate::{AuditSink, Decision, Reason, RequestDigest, audit::acknowledge_administration};
use std::future::Future;
use vaultkeeper_custody::{VaultError, backend::HostPlatform};

/// A change to the legacy sealed-token key store for one host.
pub enum VaultKeyOperation<'a> {
    /// Create key state if the vault has no persisted state.
    Initialize,
    /// Replace the current key, retaining its predecessor for the grace period.
    Rotate {
        /// How long the previous key remains eligible.
        grace_period_ms: u64,
    },
    /// End authority under all previous vault keys and install a fresh key.
    Revoke,
    /// End all signing leases for the named subject.
    RevokeSigningLeases {
        /// Subject under which the signing leases were issued.
        key: &'a str,
    },
    /// End one signing lease while it could otherwise still be redeemed.
    RevokeLease {
        /// Token identifier from the sealed lease.
        jti: &'a str,
        /// Latest Unix time in seconds through which the revocation must be kept.
        expires_at: u64,
    },
}

impl VaultKeyOperation<'_> {
    /// Bind a request to its host's configuration directory. The operation's
    /// selector and parameters enter the digest, while key bytes never do.
    fn digest(&self, host: &dyn HostPlatform) -> RequestDigest {
        let parameter;
        let (operation, subject, value): (&[u8], &[u8], &[u8]) = match self {
            Self::Initialize => (b"initialize", b"", b""),
            Self::Rotate { grace_period_ms } => {
                parameter = grace_period_ms.to_be_bytes();
                (b"rotate", b"", &parameter)
            }
            Self::Revoke => (b"revoke", b"", b""),
            Self::RevokeSigningLeases { key } => (b"revoke-signing-leases", key.as_bytes(), b""),
            Self::RevokeLease { jti, expires_at } => {
                parameter = expires_at.to_be_bytes();
                (b"revoke-lease", jti.as_bytes(), &parameter)
            }
        };
        RequestDigest::from_fields([
            b"vaultkeeper-sealed-key-administration-v1".as_slice(),
            host.config_dir().as_os_str().as_encoded_bytes(),
            operation,
            subject,
            value,
        ])
    }

    /// These operations end existing authority even if recording is unavailable.
    fn ends_authority(&self) -> bool {
        matches!(
            self,
            Self::Revoke | Self::RevokeSigningLeases { .. } | Self::RevokeLease { .. }
        )
    }
}

/// Move-only admission. The legacy adapter receives the exact operation and
/// host the keeper committed to, with no separately supplied dispatch target.
struct Authorized<'a> {
    host: &'a dyn HostPlatform,
    operation: VaultKeyOperation<'a>,
}

impl<'a> Authorized<'a> {
    async fn apply<T, F>(
        self,
        adapter: impl FnOnce(&'a dyn HostPlatform, VaultKeyOperation<'a>) -> F,
    ) -> Result<T, VaultError>
    where
        F: Future<Output = Result<T, VaultError>>,
    {
        adapter(self.host, self.operation).await
    }
}

/// Admit one operation for the trusted sealed-token adapter. Initialization and
/// rotation require acknowledgement. Revocation attempts the same record, then
/// proceeds if the sink rejects it so a broken log cannot keep a live token valid.
pub async fn apply_vault_key_operation<'a, T, F>(
    audit: &dyn AuditSink,
    host: &'a dyn HostPlatform,
    operation: VaultKeyOperation<'a>,
    adapter: impl FnOnce(&'a dyn HostPlatform, VaultKeyOperation<'a>) -> F,
) -> Result<T, VaultError>
where
    F: Future<Output = Result<T, VaultError>>,
{
    let record = acknowledge_administration(
        audit,
        operation.digest(host),
        Decision::Allow,
        Reason::Allowed,
    )
    .await;
    if !operation.ends_authority() {
        record?;
    }
    Authorized { host, operation }.apply(adapter).await
}
