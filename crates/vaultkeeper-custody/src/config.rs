//! Structural validation of the ordered backend entries shared by vault configs and standalone hosts.

use crate::{BackendConfig, VaultError};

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
