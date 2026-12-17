//! Connects authenticated secret claims to the keeper's native release gate.
//! A launcher can drop an attempt during preflight, or use its one release
//! operation. The SDK's readable handle API serves a separate embedding path.

use vaultkeeper_keeper::{AuditSink, SealedToken, SealedTokenAdmission};

use super::VaultKeeper;
use crate::backend::HostPlatform;
use crate::keys::KeyManager;
use crate::{SecretValue, VaultClaims, VaultError};

/// The native host's durable accounting and published-key eligibility checks.
/// The vault supplies only authenticated, secret-redacted claims and the key
/// manager that authenticated the compact JWE.
#[async_trait::async_trait]
pub trait NativeTokenAdmission: Sync {
    /// Perform the native durable admission, including its pre- and post-commit key checks.
    async fn reserve(
        &self,
        host: &dyn HostPlatform,
        jwe: &str,
        claims: &VaultClaims,
        keys: &mut KeyManager,
    ) -> Result<(), VaultError>;

    /// Check that the same authenticating key is still eligible in the published store.
    async fn recheck_key(
        &self,
        host: &dyn HostPlatform,
        jwe: &str,
        keys: &mut KeyManager,
    ) -> Result<(), VaultError>;
}

/// An authenticated native launch attempt. It binds pending material to the
/// same host, JWE and vault through admission and handoff, with no readable
/// handle or way for delivery to substitute the admission metadata.
pub struct NativeToken<'a> {
    value: SealedToken,
    context: TokenContext<'a>,
}

impl NativeToken<'_> {
    /// Consume the attempt and obtain the value through the keeper's release gate.
    pub async fn release(
        self,
        audit: &impl AuditSink,
        admission: &impl NativeTokenAdmission,
    ) -> Result<SecretValue, VaultError> {
        self.value
            .release(
                &mut BoundAdmission {
                    context: self.context,
                    admission,
                },
                audit,
            )
            .await
    }
}

/// The non-secret inputs to native admission, retained together with the vault
/// so the ledger and the final key check refer to the same authorization.
struct TokenContext<'a> {
    host: &'a dyn HostPlatform,
    jwe: &'a str,
    claims: VaultClaims,
    vault: &'a mut VaultKeeper,
}

/// Binds the trusted host port to the original authorization. The vault's
/// monotonic expiry clock remains authoritative at the final handoff.
struct BoundAdmission<'a, 'port, A> {
    context: TokenContext<'a>,
    admission: &'port A,
}

#[async_trait::async_trait]
impl<A: NativeTokenAdmission> SealedTokenAdmission for BoundAdmission<'_, '_, A> {
    async fn admit(&mut self) -> Result<(), VaultError> {
        let c = &mut self.context;
        self.admission
            .reserve(c.host, c.jwe, &c.claims, &mut c.vault.key_manager)
            .await
    }

    async fn recheck(&mut self) -> Result<(), VaultError> {
        let c = &mut self.context;
        self.admission
            .recheck_key(c.host, c.jwe, &mut c.vault.key_manager)
            .await?;
        if c.vault.handle_table.expiry_time() >= c.claims.exp {
            return Err(VaultError::TokenExpired {
                message: "Token expired before release. Mint a new token and retry.".into(),
                can_refresh: false,
            });
        }
        Ok(())
    }
}

impl VaultKeeper {
    /// Authenticate a secret-bearing JWE for a child environment variable.
    /// This preserves core authorization accounting while allowing preflight
    /// to finish before the keeper calls the durable admission port.
    pub async fn authorize_native_token<'a>(
        &'a mut self,
        host: &'a dyn HostPlatform,
        jwe: &'a str,
        variable: &str,
    ) -> Result<NativeToken<'a>, VaultError> {
        let (mut claims, _) = self.authorize_secret_claims(host, jwe).await?;
        let value = take_native_value(&mut claims)?;
        Ok(NativeToken {
            value: SealedToken::new(jwe, variable, *uuid::Uuid::new_v4().as_bytes(), value),
            context: TokenContext {
                host,
                jwe,
                claims,
                vault: self,
            },
        })
    }
}

/// Move the authenticated value into the native release gate.
fn take_native_value(claims: &mut VaultClaims) -> Result<SecretValue, VaultError> {
    let value = claims
        .val
        .take()
        .ok_or_else(|| VaultError::AccessorConsumed {
            message: "Secret value is absent; the one-time accessor is consumed".into(),
        })?;
    Ok(SecretValue::from(value.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Even if upstream validation changes, missing material is a typed refusal.
    #[test]
    fn missing_value_is_a_typed_error() {
        let mut claims: VaultClaims = serde_json::from_value(serde_json::json!({
            "jti": "test", "exp": 9999999999_u64, "iat": 1,
            "sub": "test", "ref": "test", "exe": "dev", "tid": 3
        }))
        .unwrap();
        assert!(matches!(
            take_native_value(&mut claims),
            Err(VaultError::AccessorConsumed { .. })
        ));
    }
}
