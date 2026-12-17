//! Connects the SDK's bounded handle store to the keeper's synchronous gate.
//! The pending authorization names its handle and authenticating key. It
//! carries no copy of the plaintext and cannot change the admission charge.

use vaultkeeper_keeper::{AuditRecord, EmbeddedRelease};
use zeroize::Zeroizing;

use super::VaultKeeper;
use crate::backend::HostPlatform;
use crate::jwe::extract_kid;
use crate::{HandleId, VaultClaims, VaultError, VaultResponse};

/// A one-use request to release a token already admitted by the embedding vault.
pub struct EmbeddedToken {
    handle: HandleId,
    kid: String,
    gate: EmbeddedRelease,
}

impl EmbeddedToken {
    /// Identifies the vault-local handle for metadata lookup or cancellation.
    pub fn handle_id(&self) -> &HandleId {
        &self.handle
    }

    /// Consume the request after acknowledged audit records and a final
    /// check of handle expiry and key eligibility in the vault's current view.
    /// The synchronous boundary uses the key state already observed by the vault.
    pub fn release(
        self,
        vault: &mut VaultKeeper,
        audit: impl FnMut(&AuditRecord) -> Result<(), VaultError>,
    ) -> Result<Zeroizing<String>, VaultError> {
        let result = self.gate.release(audit, || {
            if vault.key_manager.find_key_by_id(&self.kid).is_none() {
                return Err(VaultError::KeyRevoked {
                    message:
                        "Secret release was refused because the token key is no longer eligible. \
                              Mint a new token and retry."
                            .into(),
                });
            }
            vault.read_secret(&self.handle)
        });
        if result.is_err() {
            vault.release_handle(&self.handle);
        }
        result
    }
}

impl VaultKeeper {
    /// Authenticate and admit a secret token using the SDK's existing per-vault
    /// budget. Return redacted metadata and a pending, keeper-governed release.
    pub async fn authorize_embedded_token(
        &mut self,
        host: &dyn HostPlatform,
        jwe: &str,
    ) -> Result<(EmbeddedToken, VaultClaims, VaultResponse), VaultError> {
        let (handle, claims, response) = self.authorize(host, jwe).await?;
        // The same authenticated header supplied the key ID at admission.
        // Legacy tokens without one use the current key at admission time.
        let kid = match extract_kid(jwe)? {
            Some(kid) => kid,
            None => self.key_manager.get_current_key()?.id.clone(),
        };
        let gate = EmbeddedRelease::new(jwe, *uuid::Uuid::new_v4().as_bytes());
        Ok((EmbeddedToken { handle, kid, gate }, claims, response))
    }
}
