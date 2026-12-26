//! Configuration loading, validation, and defaults.

use vaultkeeper_custody::config::{ValidatedBackendConfigs, validate_backend_configs};

use crate::backend::{HostPlatform, Platform, file::FileBackendConfig};
use crate::errors::VaultError;
use crate::types::{BackendConfig, KeyRotationPolicy, TrustTier, VaultConfig, VaultDefaults};

/// The zero-config default backend type — the `file` backend, on every
/// platform.
///
/// This is deliberately **not** platform-native (`keychain` on macOS, `dpapi`
/// on Windows): a missing config must never silently target the real OS
/// keychain/credential store (see #98). Explicit configuration may still
/// select `keychain`/`dpapi`/`secret-tool` — this only governs the fallback
/// used when no config file exists. Mirrors `defaultBackendType()` in
/// `packages/vaultkeeper/src/config.ts`.
pub const DEFAULT_BACKEND_TYPE: &str = "file";

/// Return the zero-config default backend type for a given platform.
///
/// Always [`DEFAULT_BACKEND_TYPE`], regardless of `platform` — see
/// [`DEFAULT_BACKEND_TYPE`] for why. The `platform` parameter exists so
/// regression tests can iterate every [`Platform`] arm explicitly rather than
/// relying on `cfg!(target_os = ...)`, which only exercises one arm per host
/// (#98 / #235).
#[must_use]
pub fn default_backend_type_for_platform(_platform: Platform) -> &'static str {
    DEFAULT_BACKEND_TYPE
}

/// The largest accepted `keyRotation.gracePeriodDays` (spec 001 L8).
///
/// Mirrors `MAX_GRACE_PERIOD_DAYS` in `packages/vaultkeeper/src/keys/manager.ts`.
/// The bound keeps a rotation's persisted grace expiry (now plus the grace
/// period, in epoch milliseconds) at or below `Number.MAX_SAFE_INTEGER`,
/// which is the largest `gracePeriodExpiresAt` either runtime loads: a larger
/// grace period would make `rotate_key` write a store the next load rejects.
pub(crate) const MAX_GRACE_PERIOD_DAYS: u32 = 100_000_000;

/// Return the default configuration when no config file exists.
///
/// The zero-config default backend is always [`DEFAULT_BACKEND_TYPE`]
/// (`file`) — see its docs for why the platform is never consulted here.
pub fn default_config() -> VaultConfig {
    let backend = BackendConfig {
        backend_type: DEFAULT_BACKEND_TYPE.to_string(),
        enabled: true,
        plugin: None,
        path: None,
        options: None,
    };

    VaultConfig {
        version: 1,
        backends: vec![backend],
        key_rotation: KeyRotationPolicy {
            grace_period_days: 7,
        },
        defaults: VaultDefaults {
            ttl_minutes: 60,
            trust_tier: TrustTier::Dev,
        },
        policy: None,
        development_mode: None,
    }
}

/// Validate a parsed config value.
///
/// # Errors
/// Returns `VaultError` if the config structure is invalid.
pub fn validate_config(config: &VaultConfig) -> Result<(), VaultError> {
    config.file_backend_entries().map(|_| ())
}

impl FileBackendConfig for VaultConfig {
    /// Validate the full vault schema in load order, including for direct backend calls.
    fn file_backend_entries(&self) -> Result<ValidatedBackendConfigs<'_>, VaultError> {
        validate_vault_config(self)
    }
}

/// Check the full schema and return the checked backend entries after all fields pass.
fn validate_vault_config(config: &VaultConfig) -> Result<ValidatedBackendConfigs<'_>, VaultError> {
    if config.version != 1 {
        return Err(VaultError::Other("Config version must be 1".to_string()));
    }

    let backends = validate_backend_configs(&config.backends)?;

    if let Some(policy) = &config.policy {
        vaultkeeper_custody::config::validate_policy_config(policy)?;
    }

    if config.key_rotation.grace_period_days == 0
        || config.key_rotation.grace_period_days > MAX_GRACE_PERIOD_DAYS
    {
        return Err(VaultError::Other(format!(
            "Config keyRotation.gracePeriodDays must be a positive, finite number no greater than {MAX_GRACE_PERIOD_DAYS}"
        )));
    }

    if config.defaults.ttl_minutes == 0 {
        return Err(VaultError::Other(
            "Config defaults.ttlMinutes must be a positive number".to_string(),
        ));
    }

    if let Some(ref dev_mode) = config.development_mode {
        for (i, exe) in dev_mode.executables.iter().enumerate() {
            if exe.trim().is_empty() {
                return Err(VaultError::Other(format!(
                    "Config developmentMode.executables[{i}] must be a non-empty string"
                )));
            }
        }
    }

    Ok(backends)
}

/// Load config from a JSON string, falling back to defaults if empty.
///
/// # Errors
/// Returns `VaultError` if parsing or validation fails.
pub fn load_config_from_str(json: &str) -> Result<VaultConfig, VaultError> {
    if json.trim().is_empty() {
        return Ok(default_config());
    }

    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
        VaultError::Other(format!(
            "Failed to parse config because its JSON is invalid: {e}; fix the config and retry."
        ))
    })?;
    if let Some(policy) = value.get("policy") {
        // A derived struct also deserializes from a sequence, so the object shape is checked first.
        if !policy.is_object() {
            return Err(VaultError::Other(
                "Invalid policy because it must be an object; fix policy in the config and retry."
                    .to_string(),
            ));
        }
        let policy: vaultkeeper_custody::config::PolicyConfig = serde_json::from_value(
            policy.clone(),
        )
        .map_err(|e| {
            VaultError::Other(format!(
                "Invalid policy configuration because {e}; fix the policy in the config and retry."
            ))
        })?;
        vaultkeeper_custody::config::validate_policy_config(&policy)?;
    }
    let config: VaultConfig = serde_json::from_str(json).map_err(|e| {
        VaultError::Other(format!(
            "Failed to parse config because its fields are invalid: {e}; fix the config and retry."
        ))
    })?;

    validate_config(&config)?;
    Ok(config)
}

/// Load config using a [`HostPlatform`] to read from disk.
///
/// Falls back to [`default_config()`] if the file does not exist.
pub async fn load_config(host: &dyn HostPlatform) -> Result<VaultConfig, VaultError> {
    let config_path = host.config_dir().join("config.json");

    match host.file_exists(&config_path).await? {
        true => {}
        false => return Ok(default_config()),
    }

    let content = host.read_file(&config_path).await?;
    let json = String::from_utf8(content)
        .map_err(|e| VaultError::Other(format!("Invalid UTF-8 in config: {e}")))?;

    load_config_from_str(&json)
}
