//! The shared Rust error type and core's stable mapping to WASM error payloads.

pub use vaultkeeper_custody::errors::{ExecutableTrustRequiredReason, VaultError};

// --- WASM boundary taxonomy ---
//
// The three items below (`ALL_ERROR_CODES`, `vault_error_code`,
// `vault_error_fields`) are the single source of truth for the error
// taxonomy that crosses the WASM boundary. Keeping the mapping in core
// lets the Rust and TypeScript parity tests share the bridge's taxonomy. `crates/vaultkeeper-wasm/src/wasm_impl.rs` calls these
// directly; its own `vault_error_to_js` is a thin JSON-serialization wrapper
// around `vault_error_fields`.

/// Canonical list of every machine-readable error code that can cross the
/// WASM boundary.
///
/// [`vault_error_code`]'s exhaustive match (no wildcard arm) guarantees every
/// [`VaultError`] variant maps to one of these codes at compile time. Drift
/// between this list and the TypeScript reconstruction map in
/// `packages/vaultkeeper-wasm/src/errors.ts` is caught in both directions by:
/// - `crates/vaultkeeper-core/tests/error_taxonomy.rs` (Rust side — asserts
///   every code here is produced by some variant, and every variant's code is
///   in this list)
/// - `packages/vaultkeeper-wasm/src/test/error-parity.test.ts` (TS side —
///   fetches this exact list from the compiled WASM binary via the exported
///   `allVaultErrorCodes()` and asserts it equals the TS reconstruction map's
///   known codes exactly)
pub const ALL_ERROR_CODES: &[&str] = &[
    "secret-not-found",
    "decryption",
    "token-expired",
    "key-rotated",
    "key-revoked",
    "token-revoked",
    "usage-limit-exceeded",
    "rotation-in-progress",
    "backend-locked",
    "device-not-present",
    "authorization-denied",
    "backend-unavailable",
    "plugin-not-found",
    "identity-mismatch",
    "executable-trust-required",
    "invalid-algorithm",
    "setup",
    "filesystem",
    "not-capable",
    "presence-declined",
    "presence-timeout",
    "invalid-key-material",
    "signing-key-not-found",
    "signing-key-already-exists",
    "signing-not-supported",
    "exec",
    "fetch",
    "invalid-token",
    "accessor-consumed",
    "config-validation",
    "unknown-backend-type",
    "config-parse",
    "materialize-mode-unsupported",
    "locking-not-supported",
    "inventory-incomplete",
    "vault-error",
];

/// Stable machine-readable code for a [`VaultError`], used by the TypeScript
/// bridge to reconstruct a typed error instance from the thrown value.
///
/// Typed variants map one-to-one to a code from [`ALL_ERROR_CODES`].
/// `VaultError::Other(..)` — used for the remaining malformed/validation
/// failures that don't yet have a dedicated variant — maps to the generic
/// `vault-error`.
#[must_use]
pub fn vault_error_code(e: &VaultError) -> &'static str {
    match e {
        VaultError::SecretNotFound { .. } => "secret-not-found",
        VaultError::Decryption { .. } => "decryption",
        VaultError::TokenExpired { .. } => "token-expired",
        VaultError::KeyRotated { .. } => "key-rotated",
        VaultError::KeyRevoked { .. } => "key-revoked",
        VaultError::TokenRevoked { .. } => "token-revoked",
        VaultError::UsageLimitExceeded { .. } => "usage-limit-exceeded",
        VaultError::RotationInProgress { .. } => "rotation-in-progress",
        VaultError::BackendLocked { .. } => "backend-locked",
        VaultError::DeviceNotPresent { .. } => "device-not-present",
        VaultError::AuthorizationDenied { .. } => "authorization-denied",
        VaultError::BackendUnavailable { .. } => "backend-unavailable",
        VaultError::PluginNotFound { .. } => "plugin-not-found",
        VaultError::IdentityMismatch { .. } => "identity-mismatch",
        VaultError::ExecutableTrustRequired { .. } => "executable-trust-required",
        VaultError::InvalidAlgorithm { .. } => "invalid-algorithm",
        VaultError::Setup { .. } => "setup",
        VaultError::Filesystem { .. } => "filesystem",
        VaultError::NotCapable { .. } => "not-capable",
        VaultError::PresenceDeclined { .. } => "presence-declined",
        VaultError::PresenceTimeout { .. } => "presence-timeout",
        VaultError::InvalidKeyMaterial { .. } => "invalid-key-material",
        VaultError::SigningKeyNotFound { .. } => "signing-key-not-found",
        VaultError::SigningKeyAlreadyExists { .. } => "signing-key-already-exists",
        VaultError::SigningNotSupported { .. } => "signing-not-supported",
        VaultError::Exec { .. } => "exec",
        VaultError::Fetch { .. } => "fetch",
        VaultError::InvalidToken { .. } => "invalid-token",
        VaultError::AccessorConsumed { .. } => "accessor-consumed",
        VaultError::ConfigValidation { .. } => "config-validation",
        VaultError::UnknownBackendType { .. } => "unknown-backend-type",
        VaultError::ConfigParse { .. } => "config-parse",
        VaultError::MaterializeModeUnsupported { .. } => "materialize-mode-unsupported",
        VaultError::LockingNotSupported { .. } => "locking-not-supported",
        VaultError::InventoryIncomplete { .. } => "inventory-incomplete",
        VaultError::Other(_) => "vault-error",
    }
}

/// JS `number` represents integers exactly only up to 2^53 - 1. A
/// `timeout_ms` beyond that is inherently lossy across the bridge, and the TS
/// reconstruction helper (`optionalNumber` in
/// `packages/vaultkeeper-wasm/src/errors.ts`) rejects unsafe integers and
/// falls back to the class default. Emitting the field only when it survives
/// the crossing exactly makes that an explicit boundary contract rather than
/// a silent rejection on the far side.
const JS_MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The structured, JS-camelCase context fields carried by a [`VaultError`]
/// across the WASM boundary — everything `vault_error_to_js`
/// (`crates/vaultkeeper-wasm/src/wasm_impl.rs`) sets on the thrown object
/// besides `vaultErrorCode` and `message`.
///
/// Field keys are the exact camelCase names the TypeScript reconstruction map
/// (`packages/vaultkeeper-wasm/src/errors.ts`) expects. This is the real
/// "business logic" of the bridge; keeping it here (rather than inline in the
/// wasm32-only `wasm_impl.rs`) makes it unit-testable with a plain `cargo
/// test`.
#[must_use]
pub fn vault_error_fields(e: &VaultError) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    match e {
        VaultError::TokenExpired { can_refresh, .. } => {
            fields.insert("canRefresh".into(), (*can_refresh).into());
        }
        VaultError::Decryption { path, .. } => {
            fields.insert("path".into(), path.clone().into());
        }
        VaultError::BackendLocked { interactive, .. } => {
            fields.insert("interactive".into(), (*interactive).into());
        }
        // The guard means an out-of-range timeout falls through to the
        // field-less catch-all — exactly the intended omission.
        VaultError::DeviceNotPresent { timeout_ms, .. } if *timeout_ms <= JS_MAX_SAFE_INTEGER => {
            fields.insert("timeoutMs".into(), (*timeout_ms).into());
        }
        VaultError::BackendUnavailable {
            reason, attempted, ..
        } => {
            fields.insert("reason".into(), reason.clone().into());
            fields.insert("attempted".into(), attempted.clone().into());
        }
        VaultError::PluginNotFound {
            plugin,
            install_url,
            ..
        } => {
            fields.insert("plugin".into(), plugin.clone().into());
            fields.insert("installUrl".into(), install_url.clone().into());
        }
        VaultError::IdentityMismatch {
            previous_hash,
            current_hash,
            ..
        } => {
            fields.insert("previousHash".into(), previous_hash.clone().into());
            fields.insert("currentHash".into(), current_hash.clone().into());
        }
        VaultError::ExecutableTrustRequired { reason, .. } => {
            fields.insert("reason".into(), reason.as_str().into());
        }
        VaultError::InvalidAlgorithm {
            algorithm, allowed, ..
        } => {
            fields.insert("algorithm".into(), algorithm.clone().into());
            fields.insert("allowed".into(), allowed.clone().into());
        }
        VaultError::Setup { dependency, .. } => {
            fields.insert("dependency".into(), dependency.clone().into());
        }
        VaultError::Filesystem {
            path,
            permission,
            code,
            ..
        } => {
            fields.insert("path".into(), path.clone().into());
            fields.insert("permission".into(), permission.clone().into());
            if let Some(code) = code {
                fields.insert("code".into(), code.clone().into());
            }
        }
        VaultError::NotCapable {
            backend_type,
            capability,
            ..
        } => {
            fields.insert("backendType".into(), backend_type.clone().into());
            fields.insert("capability".into(), capability.clone().into());
        }
        VaultError::PresenceDeclined { backend_type, .. } => {
            fields.insert("backendType".into(), backend_type.clone().into());
        }
        VaultError::PresenceTimeout {
            backend_type,
            timeout_ms,
            ..
        } => {
            fields.insert("backendType".into(), backend_type.clone().into());
            if *timeout_ms <= JS_MAX_SAFE_INTEGER {
                fields.insert("timeoutMs".into(), (*timeout_ms).into());
            }
        }
        VaultError::SigningKeyNotFound { id, .. }
        | VaultError::SigningKeyAlreadyExists { id, .. } => {
            fields.insert("keyName".into(), id.clone().into());
        }
        VaultError::SigningNotSupported {
            backend_type,
            built_in_signing_backends,
            ..
        } => {
            fields.insert("backendType".into(), backend_type.clone().into());
            fields.insert(
                "builtInSigningBackends".into(),
                built_in_signing_backends.clone().into(),
            );
        }
        VaultError::Exec { command, .. } => {
            fields.insert("command".into(), command.clone().into());
        }
        VaultError::InventoryIncomplete { ids, paths, .. } => {
            fields.insert("ids".into(), ids.clone().into());
            fields.insert("paths".into(), paths.clone().into());
        }
        VaultError::Fetch { url, .. } => {
            fields.insert("url".into(), url.clone().into());
        }
        VaultError::ConfigValidation {
            field,
            config_file_path,
            ..
        } => {
            fields.insert("field".into(), field.clone().into());
            if let Some(p) = config_file_path {
                fields.insert("configFilePath".into(), p.clone().into());
            }
        }
        VaultError::UnknownBackendType {
            field,
            backend_type,
            known_backend_types,
            config_file_path,
            ..
        } => {
            fields.insert("field".into(), field.clone().into());
            fields.insert("backendType".into(), backend_type.clone().into());
            fields.insert("knownTypes".into(), known_backend_types.clone().into());
            if let Some(p) = config_file_path {
                fields.insert("configFilePath".into(), p.clone().into());
            }
        }
        VaultError::ConfigParse {
            path, line, column, ..
        } => {
            fields.insert("path".into(), path.clone().into());
            if let Some(line) = line {
                fields.insert("line".into(), (*line).into());
            }
            if let Some(column) = column {
                fields.insert("column".into(), (*column).into());
            }
        }
        VaultError::MaterializeModeUnsupported { mode, .. } => {
            fields.insert("mode".into(), mode.clone().into());
        }
        _ => {}
    }
    fields
}

/// One instance of every [`VaultError`] variant, populated with fixed,
/// distinguishable dummy field values — not real error conditions.
///
/// Exists purely to drive the cross-language error-taxonomy parity test:
/// `crates/vaultkeeper-core/tests/error_taxonomy.rs` uses it directly, and
/// the WASM diagnostic export `__testAllVaultErrors`
/// (`crates/vaultkeeper-wasm/src/wasm_impl.rs`) calls it to give
/// `packages/vaultkeeper-wasm/src/test/error-parity.test.ts` real
/// `vault_error_to_js`-produced values to reconstruct. Never called from a
/// real code path.
#[doc(hidden)]
#[must_use]
pub fn all_variants_for_parity_test() -> Vec<VaultError> {
    vec![
        VaultError::SecretNotFound {
            message: "secret not found".into(),
        },
        VaultError::Decryption {
            message: "decryption failed".into(),
            path: "/secrets/a.enc".into(),
        },
        VaultError::TokenExpired {
            message: "token expired".into(),
            can_refresh: true,
        },
        VaultError::KeyRotated {
            message: "key rotated".into(),
        },
        VaultError::KeyRevoked {
            message: "key revoked".into(),
        },
        VaultError::TokenRevoked {
            message: "token revoked".into(),
        },
        VaultError::UsageLimitExceeded {
            message: "usage limit exceeded".into(),
        },
        VaultError::RotationInProgress {
            message: "rotation in progress".into(),
        },
        VaultError::BackendLocked {
            message: "backend locked".into(),
            interactive: true,
        },
        VaultError::DeviceNotPresent {
            message: "device not present".into(),
            timeout_ms: 5000,
        },
        VaultError::AuthorizationDenied {
            message: "authorization denied".into(),
        },
        VaultError::BackendUnavailable {
            message: "backend unavailable".into(),
            reason: "all-failed".into(),
            attempted: vec!["keychain".into(), "file".into()],
        },
        VaultError::PluginNotFound {
            message: "plugin not found".into(),
            plugin: "vaultkeeper-1password".into(),
            install_url: "https://example.test/install".into(),
        },
        VaultError::IdentityMismatch {
            message: "identity mismatch".into(),
            previous_hash: "aaaa".into(),
            current_hash: "bbbb".into(),
        },
        VaultError::ExecutableTrustRequired {
            message: "executable trust required".into(),
            reason: ExecutableTrustRequiredReason::MissingChoice,
        },
        VaultError::InvalidAlgorithm {
            message: "invalid algorithm".into(),
            algorithm: "RS256".into(),
            allowed: vec!["ML-DSA-87".into()],
        },
        VaultError::Setup {
            message: "setup failed".into(),
            dependency: "openssl".into(),
        },
        VaultError::Filesystem {
            message: "filesystem error".into(),
            path: "/config/config.json".into(),
            permission: "read".into(),
            code: Some("EACCES".into()),
        },
        VaultError::NotCapable {
            message: "not capable".into(),
            backend_type: "keychain".into(),
            capability: "presencePerUse".into(),
        },
        VaultError::PresenceDeclined {
            message: "presence declined".into(),
            backend_type: "yubikey".into(),
        },
        VaultError::PresenceTimeout {
            message: "presence timeout".into(),
            backend_type: "yubikey".into(),
            timeout_ms: 15000,
        },
        VaultError::InvalidKeyMaterial {
            message: "invalid key material".into(),
        },
        VaultError::SigningKeyNotFound {
            message: "signing key not found".into(),
            id: "release-key".into(),
        },
        VaultError::SigningKeyAlreadyExists {
            message: "signing key already exists".into(),
            id: "release-key".into(),
        },
        VaultError::SigningNotSupported {
            message: "signing not supported".into(),
            backend_type: "keychain".into(),
            built_in_signing_backends: vec!["file".into()],
        },
        VaultError::Exec {
            message: "exec failed".into(),
            command: "curl".into(),
        },
        VaultError::Fetch {
            message: "fetch failed".into(),
            url: "https://example.test/{{secret}}".into(),
        },
        VaultError::InvalidToken {
            message: "invalid token".into(),
        },
        VaultError::AccessorConsumed {
            message: "accessor consumed".into(),
        },
        VaultError::ConfigValidation {
            message: "config validation failed".into(),
            field: "backends[0].path".into(),
            config_file_path: Some("/config/config.json".into()),
        },
        VaultError::UnknownBackendType {
            message: "unknown backend type".into(),
            field: "backends[0].type".into(),
            backend_type: "made-up".into(),
            known_backend_types: vec!["file".into(), "keychain".into()],
            config_file_path: Some("/config/config.json".into()),
        },
        VaultError::ConfigParse {
            message: "config parse failed".into(),
            path: "/config/config.json".into(),
            line: Some(3),
            column: Some(12),
        },
        VaultError::MaterializeModeUnsupported {
            message: "materialize mode unsupported".into(),
            mode: "reference".into(),
        },
        VaultError::LockingNotSupported {
            message: "locking not supported".into(),
        },
        VaultError::InventoryIncomplete {
            message: "inventory incomplete".into(),
            ids: vec!["alpha".into()],
            paths: vec!["/config/yubikey/62657461.enc".into()],
        },
        VaultError::Other("generic vault error".into()),
    ]
}
