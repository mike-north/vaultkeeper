//! The sole custody call site consumes authority bound to the requested asset.
use super::Authorization;
use super::administration::{Authorized, CapabilityProbe, Delete, Exists, Store};
use vaultkeeper_custody::{
    CustodyOutcome, SecretValue, VaultError,
    backend::{BackendCapabilities, SecretBackend, get_backend_capabilities},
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
    /// Display identity is static configuration, used to present an audited probe.
    pub(super) fn display_name(&self) -> &str {
        self.0.display_name()
    }

    /// Inspect live capabilities under the recorded probe scope.
    pub(super) async fn capabilities(
        &self,
        _authorization: Authorized<CapabilityProbe<'_>>,
    ) -> Result<BackendCapabilities, VaultError> {
        get_backend_capabilities(self.0.as_ref()).await
    }

    /// Publish the value to the authorized secret name.
    pub(super) async fn store(
        &self,
        authorization: Authorized<Store<'_>>,
    ) -> Result<(), VaultError> {
        let request = authorization.into_request();
        self.0.store(request.id, request.value).await
    }

    /// Delete exactly the authorized secret name.
    pub(super) async fn delete(
        &self,
        authorization: Authorized<Delete<'_>>,
    ) -> Result<(), VaultError> {
        self.0.delete(authorization.into_request().id).await
    }

    /// Inspect only the name bound to the acknowledged existence decision.
    pub(super) async fn exists(
        &self,
        authorization: Authorized<Exists<'_>>,
    ) -> Result<bool, VaultError> {
        self.0.exists(authorization.into_request().0).await
    }
    pub(super) async fn retrieve(
        &self,
        authorization: Authorization,
    ) -> Result<CustodyOutcome<SecretValue>, VaultError> {
        self.0.retrieve_with_outcome(&authorization.asset).await
    }
}
