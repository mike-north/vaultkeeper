//! The sole custody call site consumes authority bound to the requested asset.
use super::Authorization;
use vaultkeeper_custody::{
    CustodyOutcome, SecretValue, VaultError,
    backend::{PresenceOperation, SecretBackend, get_backend_capabilities},
};

/// Owns custody without giving the embedding caller a route back to it.
pub(super) struct GovernedBackend(Box<dyn SecretBackend>);

impl GovernedBackend {
    pub(super) fn new(backend: Box<dyn SecretBackend>) -> Self {
        Self(backend)
    }
    pub(super) fn backend_type(&self) -> &str {
        self.0.backend_type()
    }
    /// Query the instance for this operation. The result cannot stand in for
    /// evidence from the subsequent custody call.
    pub(super) async fn check_read_presence(&self) -> Result<(), VaultError> {
        let backend = self.backend_type();
        if get_backend_capabilities(self.0.as_ref())
            .await
            .is_ok_and(|capabilities| capabilities.enforces(PresenceOperation::Read))
        {
            Ok(())
        } else {
            Err(VaultError::NotCapable {
                message: format!(
                    "Profile read refused because the active backend ('{backend}') cannot guarantee \
                     presence-per-use for reads. Use a backend configured to require a fresh human \
                     action for each read, then retry."
                ),
                backend_type: backend.to_owned(),
                capability: "presencePerUse".into(),
            })
        }
    }
    pub(super) async fn retrieve(
        &self,
        authorization: Authorization,
    ) -> Result<CustodyOutcome<SecretValue>, VaultError> {
        self.0.retrieve_with_outcome(&authorization.asset).await
    }
}
