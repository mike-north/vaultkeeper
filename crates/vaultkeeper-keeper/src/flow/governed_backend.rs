//! The sole custody call site consumes authority bound to the requested asset.
use super::Authorization;
use vaultkeeper_custody::{CustodyOutcome, SecretValue, VaultError, backend::SecretBackend};

/// Owns custody without giving the embedding caller a route back to it.
pub(super) struct GovernedBackend(Box<dyn SecretBackend>);

impl GovernedBackend {
    pub(super) fn new(backend: Box<dyn SecretBackend>) -> Self {
        Self(backend)
    }
    pub(super) fn backend_type(&self) -> &str {
        self.0.backend_type()
    }
    pub(super) async fn retrieve(
        &self,
        authorization: Authorization,
    ) -> Result<CustodyOutcome<SecretValue>, VaultError> {
        self.0.retrieve_with_outcome(&authorization.asset).await
    }
}
