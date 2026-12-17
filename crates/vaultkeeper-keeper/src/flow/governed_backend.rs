//! The sole custody call site consumes authority bound to the requested asset.
use super::Authorization;
use vaultkeeper_custody::{CustodyOutcome, SecretValue, VaultError, backend::SecretBackend};

/// Owns custody without giving the embedding caller a route back to it.
pub(super) struct GovernedBackend<B>(B);

impl<B: SecretBackend> GovernedBackend<B> {
    pub(super) fn new(backend: B) -> Self {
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
