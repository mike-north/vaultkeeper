//! Governs writes, deletes and metadata inspection over the owned secret backend.
//!
//! These calls do not release material. Their allow is acknowledged before
//! dispatch so a caller never receives an audit failure after a committed write.

use super::Keeper;
use crate::{AuditSink, Decision, Reason, RequestDigest};
use vaultkeeper_custody::{
    SecretValue, VaultError,
    backend::{BackendCapabilities, FileBackend, PresenceOperation, file::MigrationReport},
};

/// One-use authority over the operation and exact input that were recorded.
/// Custody consumes this value, so dispatch cannot substitute an asset.
pub(super) struct Authorized<T>(T);

impl<T> Authorized<T> {
    /// Consume the permit and recover the very input used for its decision.
    pub(super) fn into_request(self) -> T {
        self.0
    }
}

/// Bind an administrative operation without including any secret bytes.
trait AdministrativeRequest {
    fn fields(&self) -> [&[u8]; 3];
}

/// One replacement or initial value for a named secret.
pub(super) struct Store<'a> {
    pub(super) id: &'a str,
    pub(super) value: &'a SecretValue,
    require_presence: bool,
}

impl AdministrativeRequest for Store<'_> {
    fn fields(&self) -> [&[u8]; 3] {
        [
            b"store",
            self.id.as_bytes(),
            presence_field(self.require_presence),
        ]
    }
}

/// Removal of the named secret, subject to its existing presence requirement.
pub(super) struct Delete<'a> {
    pub(super) id: &'a str,
    require_presence: bool,
}

impl AdministrativeRequest for Delete<'_> {
    fn fields(&self) -> [&[u8]; 3] {
        [
            b"delete",
            self.id.as_bytes(),
            presence_field(self.require_presence),
        ]
    }
}

/// One metadata lookup for a named secret, without access to its value.
pub(super) struct Exists<'a>(pub(super) &'a str);

impl AdministrativeRequest for Exists<'_> {
    fn fields(&self) -> [&[u8]; 3] {
        [b"exists", self.0.as_bytes(), b""]
    }
}

/// An instance-wide probe or a probe in support of one named operation.
pub(super) struct CapabilityProbe<'a>(Option<(&'a str, PresenceOperation)>);

impl AdministrativeRequest for CapabilityProbe<'_> {
    fn fields(&self) -> [&[u8]; 3] {
        match self.0 {
            Some((id, operation)) => [
                b"probe-capabilities",
                id.as_bytes(),
                operation.as_str().as_bytes(),
            ],
            None => [b"probe-capabilities", b"", b""],
        }
    }
}

/// Commit to the obligation while leaving the value outside the digest.
fn presence_field(required: bool) -> &'static [u8] {
    if required { b"presence-required" } else { b"" }
}

impl<A: AuditSink> Keeper<A> {
    /// Store one secret after an acknowledged decision for the name and
    /// presence requirement. Custody retains its own validation and publication rules.
    pub async fn store_secret(
        &self,
        id: &str,
        value: &SecretValue,
        require_presence: bool,
    ) -> Result<(), VaultError> {
        let refusal = self
            .write_presence(id, PresenceOperation::Store, require_presence)
            .await?;
        let authorization = self
            .authorize_admin(
                Store {
                    id,
                    value,
                    require_presence,
                },
                refusal,
            )
            .await?;
        self.backend.store(authorization).await
    }

    /// Delete one secret after an acknowledged decision. Existing sealed
    /// tokens carry their own material and are revoked through key management.
    pub async fn delete_secret(&self, id: &str, require_presence: bool) -> Result<(), VaultError> {
        let refusal = self
            .write_presence(id, PresenceOperation::Delete, require_presence)
            .await?;
        let authorization = self
            .authorize_admin(
                Delete {
                    id,
                    require_presence,
                },
                refusal,
            )
            .await?;
        self.backend.delete(authorization).await
    }

    /// Check existence after the named probe is acknowledged, without retrieving material.
    pub async fn secret_exists(&self, id: &str) -> Result<bool, VaultError> {
        let authorization = self.authorize_admin(Exists(id), None).await?;
        self.backend.exists(authorization).await
    }

    /// Return the configured instance's capabilities after an audited probe.
    /// This is metadata, with no claim that a fresh presence action occurred.
    pub async fn inspect_capabilities(
        &self,
    ) -> Result<(&str, &str, BackendCapabilities), VaultError> {
        let capabilities = self.capability_probe(None).await?;
        Ok((
            self.backend_type(),
            self.backend.display_name(),
            capabilities,
        ))
    }

    /// Inspect live capabilities for a named operation, binding its audit record
    /// to the target and operation without asserting that presence occurred.
    pub async fn inspect_capabilities_for(
        &self,
        id: &str,
        operation: PresenceOperation,
    ) -> Result<BackendCapabilities, VaultError> {
        self.capability_probe(Some((id, operation))).await
    }

    /// An obligation check inspects live backend metadata under its own allow.
    pub(super) async fn capability_probe(
        &self,
        target: Option<(&str, PresenceOperation)>,
    ) -> Result<BackendCapabilities, VaultError> {
        let authorization = self.authorize_admin(CapabilityProbe(target), None).await?;
        self.backend.capabilities(authorization).await
    }

    /// Keep an audit failure distinct from a backend's capability refusal.
    async fn write_presence(
        &self,
        id: &str,
        operation: PresenceOperation,
        required: bool,
    ) -> Result<Option<VaultError>, VaultError> {
        if !required {
            return Ok(None);
        }
        let capabilities = self.capability_probe(Some((id, operation))).await?;
        Ok(crate::require_presence_capability(self.backend_type(), &capabilities, operation).err())
    }

    /// The acknowledged decision is the only way to construct dispatch authority.
    async fn authorize_admin<T: AdministrativeRequest>(
        &self,
        request: T,
        refusal: Option<VaultError>,
    ) -> Result<Authorized<T>, VaultError> {
        let digest = RequestDigest::from_fields(
            [
                b"vaultkeeper-secret-administration-v1".as_slice(),
                self.backend_type().as_bytes(),
            ]
            .into_iter()
            .chain(request.fields()),
        );
        let (decision, reason) = if refusal.is_some() {
            (Decision::Deny, Reason::PresenceUnavailable)
        } else {
            (Decision::Allow, Reason::Allowed)
        };
        crate::audit::acknowledge_administration(&self.audit, digest, decision, reason).await?;
        match refusal {
            Some(error) => Err(error),
            None => Ok(Authorized(request)),
        }
    }
}

/// Upgrade a file store after an acknowledged decision. Migration is a
/// file-store operation, so it takes that backend by value and leaves the
/// caller no handle to it. A dry run reads every entry and is recorded too.
pub async fn migrate_file_store<A: AuditSink>(
    backend: FileBackend,
    audit: &A,
    dry_run: bool,
    offline: bool,
) -> Result<MigrationReport, VaultError> {
    let mode: &[u8] = if dry_run { b"dry-run" } else { b"write" };
    let digest = RequestDigest::from_fields([
        b"vaultkeeper-secret-administration-v1".as_slice(),
        b"file",
        b"migrate",
        mode,
    ]);
    crate::audit::acknowledge_administration(audit, digest, Decision::Allow, Reason::Allowed)
        .await?;
    backend.migrate(dry_run, offline).await
}
