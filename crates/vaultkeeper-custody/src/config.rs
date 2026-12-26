//! Shared validation of backend entries and the vault's lease configuration.

use crate::{BackendConfig, VaultError};
use serde::{Deserialize, Serialize};

/// Bounds a configured lease lifetime to a portable, practical number of seconds.
pub const MAX_LEASE_SECONDS: u64 = 31_536_000;

/// Vault-wide lease settings; omitted fields use the keeper's built-in policy.
///
/// Readers validate these settings. They do not change the lifetime of issued tokens,
/// which comes from the configured or requested `ttlMinutes`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyConfig {
    /// Lifetime in seconds, fixed when a lease is issued.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_seconds"
    )]
    pub lease_seconds: Option<u64>,
}

fn present_seconds<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    use serde::de::Error;
    let number = serde_json::Number::deserialize(deserializer)?;
    if let Some(value) = number.as_u64() {
        return Ok(Some(value));
    }
    if let Some(value) = number.as_f64()
        && value.is_finite()
        && (0.0..=MAX_LEASE_SECONDS as f64).contains(&value)
        && value.fract() == 0.0
    {
        return format!("{value:.0}")
            .parse::<u64>()
            .map(Some)
            .map_err(D::Error::custom);
    }
    Err(D::Error::custom(
        "leaseSeconds must be a non-negative integer",
    ))
}

/// Refuse settings that cannot be used as a lease lifetime.
pub fn validate_policy_config(policy: &PolicyConfig) -> Result<(), VaultError> {
    if policy
        .lease_seconds
        .is_some_and(|n| n == 0 || n > MAX_LEASE_SECONDS)
    {
        return Err(VaultError::Other(format!(
            "Invalid policy.leaseSeconds: the lease lifetime must be a positive integer no greater than {MAX_LEASE_SECONDS} seconds; fix policy.leaseSeconds in the config."
        )));
    }
    Ok(())
}

/// An ordered backend list whose type identifiers and file paths were checked.
/// The borrow keeps the entries from changing between validation and use.
#[derive(Clone, Copy)]
pub struct ValidatedBackendConfigs<'a> {
    pub(crate) entries: &'a [BackendConfig],
}

/// Check that backend entries have usable type identifiers and file directories.
/// Disabled entries are checked too so enabling one cannot activate an invalid path.
pub fn validate_backend_configs(
    backends: &[BackendConfig],
) -> Result<ValidatedBackendConfigs<'_>, VaultError> {
    if backends.is_empty() {
        return Err(VaultError::Other(
            "Config must have at least one backend".to_string(),
        ));
    }

    for (i, backend) in backends.iter().enumerate() {
        if backend.backend_type.trim().is_empty() {
            return Err(VaultError::Other(format!(
                "backends[{i}].type must be a non-empty string"
            )));
        }
        // A blank directory must not silently select the working directory.
        if backend.backend_type == "file"
            && backend
                .path
                .as_ref()
                .is_some_and(|path| path.trim().is_empty())
        {
            return Err(VaultError::Other(format!(
                "backends[{i}].path must be a non-empty string"
            )));
        }
    }

    Ok(ValidatedBackendConfigs { entries: backends })
}
