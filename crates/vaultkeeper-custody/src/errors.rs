//! Structured error values shared by custody and its embedding applications.
//!
//! All errors derive from [`VaultError`]. Each variant carries structured context
//! for machine-readable error handling.

/// Error returned by custody backends, their host, and vault operations.
/// A single enum preserves typed error handling across these boundaries.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    // --- Backend Access Failures ---
    /// The backend keychain or credential store is locked.
    #[error("{message}")]
    BackendLocked {
        message: String,
        /// Whether the lock can be resolved through an interactive prompt.
        interactive: bool,
    },

    /// A hardware device required for authentication is not connected.
    #[error("{message}")]
    DeviceNotPresent {
        message: String,
        /// How long (ms) the operation waited before giving up.
        timeout_ms: u64,
    },

    /// The user explicitly denied an authorization request.
    #[error("{message}")]
    AuthorizationDenied { message: String },

    /// No configured backend is available or reachable.
    #[error("{message}")]
    BackendUnavailable {
        message: String,
        /// Machine-readable reason code (e.g. `"none-enabled"`, `"all-failed"`).
        reason: String,
        /// Backend type identifiers that were attempted.
        attempted: Vec<String>,
    },

    /// A required backend plugin is not installed.
    #[error("{message}")]
    PluginNotFound {
        message: String,
        /// The plugin package or binary name.
        plugin: String,
        /// URL pointing to installation instructions.
        install_url: String,
    },

    /// A requested secret does not exist in the backend store.
    #[error("{message}")]
    SecretNotFound { message: String },

    /// A text-only operation cannot represent the supplied secret bytes as UTF-8.
    #[error("{message}")]
    InvalidSecretEncoding {
        /// The text boundary that refused the value and how to proceed, without the value itself.
        message: String,
    },

    /// A stored secret entry could not be decrypted — the ciphertext is
    /// corrupted/truncated or the AES-GCM authentication tag failed to verify.
    #[error("{message}")]
    Decryption {
        message: String,
        /// The path of the encrypted entry that failed to decrypt.
        path: String,
    },

    // --- JWE Lifecycle Failures ---
    /// A JWE token has passed its expiration time.
    #[error("{message}")]
    TokenExpired {
        message: String,
        /// Whether the token can be refreshed by calling `setup()` again.
        can_refresh: bool,
    },

    /// The encryption key used for a JWE has been rotated out of the grace period.
    #[error("{message}")]
    KeyRotated { message: String },

    /// The encryption key has been explicitly revoked.
    #[error("{message}")]
    KeyRevoked { message: String },

    /// A JWE token has been explicitly blocked.
    #[error("{message}")]
    TokenRevoked { message: String },

    /// A token with a finite use limit has exceeded that limit.
    #[error("{message}")]
    UsageLimitExceeded { message: String },

    // --- Identity and Trust Failures ---
    /// Executable hash no longer matches the previously approved hash (TOFU conflict).
    #[error("{message}")]
    IdentityMismatch {
        message: String,
        /// Hash recorded at approval time.
        previous_hash: String,
        /// Hash computed from the current executable.
        current_hash: String,
    },

    /// `setup()` was called without an unambiguous executable-trust decision.
    ///
    /// Mirrors the TypeScript `vaultkeeper` library's `ExecutableTrustRequiredError`:
    /// the caller must supply exactly one of an executable path (to bind) or an
    /// explicit skip; supplying neither, both, or the retired `"dev"` sentinel
    /// fails here instead of silently minting an unbound token.
    #[error("{message}")]
    ExecutableTrustRequired {
        message: String,
        /// Machine-readable discriminator for why the trust choice was rejected.
        /// See [`ExecutableTrustRequiredReason`].
        reason: ExecutableTrustRequiredReason,
    },

    // --- Infrastructure Failures ---
    /// A disallowed signing/verification algorithm was requested.
    #[error("{message}")]
    InvalidAlgorithm {
        message: String,
        /// The algorithm that was requested.
        algorithm: String,
        /// The set of algorithms that are allowed.
        allowed: Vec<String>,
    },

    /// A required system dependency is missing or incompatible.
    #[error("{message}")]
    Setup {
        message: String,
        /// The dependency that caused the failure.
        dependency: String,
    },

    /// A filesystem operation failed. Permission or access problems (e.g. the
    /// config directory is not writable) are a common cause, but the
    /// underlying failure may be any OS errno condition (e.g. the disk is
    /// full). Inspect `code` for the specific errno when one is available.
    #[error("{message}")]
    Filesystem {
        message: String,
        /// The absolute path that caused the error.
        path: String,
        /// The file operation that was being attempted, e.g. `"read"` or
        /// `"write"`. Despite the field name, this does not imply the
        /// failure was itself a permission problem — it names the attempted
        /// operation regardless of the underlying errno, which may be a
        /// non-permission code.
        permission: String,
        /// The underlying OS errno code (e.g. `"ENOENT"`, `"EACCES"`), when
        /// the host platform was able to supply one. `None` when the host
        /// does not expose a machine-readable code.
        code: Option<String>,
    },

    /// A key rotation was requested while a previous rotation is still in its grace period.
    #[error("{message}")]
    RotationInProgress { message: String },

    // --- Access Pattern Failures ---
    /// An operation requires a backend capability (e.g. presence-per-use) that
    /// the active backend cannot provide.
    #[error("{message}")]
    NotCapable {
        message: String,
        /// The `type` identifier of the active backend that lacked the capability.
        backend_type: String,
        /// The machine-readable capability key that was required but not advertised.
        capability: String,
    },

    /// A required fresh, per-use human presence action was explicitly declined.
    #[error("{message}")]
    PresenceDeclined {
        message: String,
        /// The `type` identifier of the backend that requested the presence action.
        backend_type: String,
    },

    /// A required fresh, per-use human presence action did not happen within
    /// the allotted time.
    #[error("{message}")]
    PresenceTimeout {
        message: String,
        /// The `type` identifier of the backend that requested the presence action.
        backend_type: String,
        /// How long (in milliseconds) the operation waited for the presence action.
        timeout_ms: u64,
    },

    /// Signing-key material could not be parsed — corrupt or tampered key
    /// material, or a structurally invalid public key supplied for verification.
    #[error("{message}")]
    InvalidKeyMaterial { message: String },

    /// A named signing key does not exist in the active backend.
    #[error("{message}")]
    SigningKeyNotFound {
        message: String,
        /// The signing-key name that was requested.
        id: String,
    },

    /// A signing key enrollment was attempted under a name that already exists.
    #[error("{message}")]
    SigningKeyAlreadyExists {
        message: String,
        /// The signing-key name that already exists.
        id: String,
    },

    /// A signing operation was requested against a backend that does not
    /// implement the signing contract.
    #[error("{message}")]
    SigningNotSupported {
        message: String,
        /// The type identifier of the active backend that cannot sign.
        backend_type: String,
        /// The built-in backend type identifiers known to implement the signing contract.
        built_in_signing_backends: Vec<String>,
    },

    /// Spawning or running a subprocess failed.
    #[error("{message}")]
    Exec {
        message: String,
        /// The command that failed to execute.
        command: String,
    },

    /// A delegated `fetch()` call failed before a `Response` could be produced.
    #[error("{message}")]
    Fetch {
        message: String,
        /// The unresolved URL template that fetch failed to request.
        url: String,
    },

    /// A JWE string is invalid or cannot be processed — structurally
    /// malformed, decryption failure, or a decrypted payload that does not
    /// match the expected claims schema.
    #[error("{message}")]
    InvalidToken { message: String },

    /// A one-time secret accessor was read after it had already been consumed.
    #[error("{message}")]
    AccessorConsumed { message: String },

    // --- Config Validation Failures ---
    /// A config value failed structural or semantic validation.
    #[error("{message}")]
    ConfigValidation {
        message: String,
        /// The dotted/bracketed path to the offending config field.
        field: String,
        /// The path of the config file that failed validation, when the error
        /// originated from loading a file on disk rather than validating an
        /// in-memory value directly.
        config_file_path: Option<String>,
    },

    /// A config's `backends[].type` names a backend that is not registered.
    ///
    /// A specialization of [`VaultError::ConfigValidation`]: an unknown
    /// backend type is a semantic schema failure, so it fails config
    /// validation the same way a malformed config field does.
    #[error("{message}")]
    UnknownBackendType {
        message: String,
        /// The dotted/bracketed path to the offending config field.
        field: String,
        /// The unregistered backend type named in the config.
        backend_type: String,
        /// The backend type identifiers that were registered when validation ran.
        known_backend_types: Vec<String>,
        /// The path of the config file that failed validation, when known.
        config_file_path: Option<String>,
    },

    /// A config file's contents could not be parsed as JSON.
    #[error("{message}")]
    ConfigParse {
        message: String,
        /// The path of the config file that failed to parse.
        path: String,
        /// The 1-based line number of the parse failure, when the underlying
        /// parser exposed one.
        line: Option<u32>,
        /// The 1-based column number of the parse failure, when the
        /// underlying parser exposed one.
        column: Option<u32>,
    },

    // --- Environment Profile Failures (issue #277) ---
    /// A profile requested a materialization the current implementation
    /// does not support. Two request shapes produce this error:
    ///
    /// 1. The `materialize` field used the reserved object form
    ///    (`{ "mode": "...", ... }`). The object form is polymorphic by
    ///    design but v1 only implements the plain string values (`"secret"`
    ///    | `"lease"`) — every object-form `mode` is refused with this typed
    ///    error rather than a generic parse failure, so the reservation is
    ///    discoverable and a real v2 implementation can be non-breaking
    ///    later. `mode` carries the reserved mode name (e.g. `"reference"`).
    /// 2. A materialization *combination* the resolver cannot yet satisfy,
    ///    refused at resolve time. `mode` then carries a stable kebab-case
    ///    slug naming the unsupported request — currently
    ///    `"signing-key-lease"` (session signing leases, pending the epic's
    ///    session-mint work), `"secret-lease-presence-at-mint"`
    ///    (`requirePresenceAtMint` on a secret-backed lease; no
    ///    `HostPlatform` exists at resolve time to prompt with), and
    ///    `"run-require-presence-at-issuance"` (the CLI `run` command's
    ///    `--require-presence-at-issuance` flag; presence-at-issuance
    ///    verification of every minted lease entry's `pres` claim is not yet
    ///    wired into `resolve_profile`, so `run` refuses outright rather than
    ///    proceeding without the guarantee the flag promises). These slugs
    ///    are a documented, stable contract for programmatic callers.
    #[error("{message}")]
    MaterializeModeUnsupported {
        message: String,
        /// The reserved `mode` name or unsupported-request slug — see the
        /// variant docs for the enumerated values.
        mode: String,
    },

    /// The active host cannot provide the requested exclusive lock or
    /// atomic publication without replacement.
    ///
    /// Trust-manifest updates require a lock and return this error when one
    /// is unavailable. Updates to existing key state (token-key rotation and
    /// revocation, lease revocations) also require lock-file creation and
    /// return this error without it.
    /// Ordinary wrapping-key storage can use its sequential fallback when
    /// atomic publication is unavailable.
    #[error("{message}")]
    LockingNotSupported { message: String },

    /// A record inventory scanned every candidate but could not identify all
    /// of them. `ids` holds every record that was identified; `paths` holds
    /// each candidate that could not be read or whose ID could not be
    /// recovered. Cleanup driven by `ids` alone would miss the records at
    /// `paths`, so the scan reports them instead of omitting them.
    #[error("{message}")]
    InventoryIncomplete {
        message: String,
        /// IDs of the records the scan identified, sorted.
        ids: Vec<String>,
        /// Paths of the candidates the scan could not read or identify, sorted.
        paths: Vec<String>,
    },

    /// Generic vault error for cases that don't fit a specific variant.
    #[error("{0}")]
    Other(String),
}

impl VaultError {
    /// Fill in the on-disk path a load failure originated from, when the
    /// error was built without knowing it (e.g. a loader that parses/
    /// validates from an in-memory string and only learns the real path at
    /// its caller). A no-op for every other variant.
    ///
    /// Only ever *sets* the path — never overwrites one a variant already
    /// carries — so a caller can apply this unconditionally after any
    /// fallible load without clobbering a more specific path an inner layer
    /// already attached.
    #[must_use]
    pub fn with_config_file_path(self, path: impl Into<String>) -> Self {
        match self {
            VaultError::ConfigParse {
                message,
                path: existing_path,
                line,
                column,
            } if existing_path.is_empty() => VaultError::ConfigParse {
                message,
                path: path.into(),
                line,
                column,
            },
            VaultError::ConfigValidation {
                message,
                field,
                config_file_path: None,
            } => VaultError::ConfigValidation {
                message,
                field,
                config_file_path: Some(path.into()),
            },
            other => other,
        }
    }
}

/// Why an executable-trust choice was rejected by `setup()`.
///
/// A dedicated enum keeps the discriminator invariant compile-time enforced in
/// the Rust core; it is converted to its kebab-case string form (via
/// [`ExecutableTrustRequiredReason::as_str`]) only at the WASM boundary, where
/// the TypeScript SDK reconstructs the matching `ExecutableTrustRequiredError.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutableTrustRequiredReason {
    /// Neither an executable path nor an explicit skip was provided. An
    /// empty or whitespace-only executable path also counts as missing.
    MissingChoice,
    /// Both an executable path and an explicit skip were provided — mutually
    /// exclusive intents.
    ConflictingChoice,
    /// The retired literal `"dev"` opt-out sentinel was passed as the executable
    /// path; it is no longer supported and must be replaced with an explicit skip.
    LegacyDevSentinel,
}

impl ExecutableTrustRequiredReason {
    /// The stable kebab-case discriminator carried across the WASM/TS boundary.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingChoice => "missing-choice",
            Self::ConflictingChoice => "conflicting-choice",
            Self::LegacyDevSentinel => "legacy-dev-sentinel",
        }
    }
}

#[cfg(test)]
mod with_config_file_path_tests {
    use super::VaultError;

    #[test]
    fn fills_in_config_parse_path_when_empty() {
        let err = VaultError::ConfigParse {
            message: "bad json".into(),
            path: String::new(),
            line: Some(1),
            column: Some(2),
        };
        let filled = err.with_config_file_path("/config/profiles/p.json");
        assert!(matches!(
            filled,
            VaultError::ConfigParse { path, .. } if path == "/config/profiles/p.json"
        ));
    }

    #[test]
    fn does_not_overwrite_an_existing_config_parse_path() {
        let err = VaultError::ConfigParse {
            message: "bad json".into(),
            path: "/already/set.json".into(),
            line: None,
            column: None,
        };
        let filled = err.with_config_file_path("/should/not/apply.json");
        assert!(matches!(
            filled,
            VaultError::ConfigParse { path, .. } if path == "/already/set.json"
        ));
    }

    #[test]
    fn fills_in_config_validation_file_path_when_absent() {
        let err = VaultError::ConfigValidation {
            message: "invalid".into(),
            field: "name".into(),
            config_file_path: None,
        };
        let filled = err.with_config_file_path("/config/profiles/p.json");
        assert!(matches!(
            filled,
            VaultError::ConfigValidation { config_file_path: Some(p), .. }
                if p == "/config/profiles/p.json"
        ));
    }

    #[test]
    fn does_not_overwrite_an_existing_config_validation_file_path() {
        let err = VaultError::ConfigValidation {
            message: "invalid".into(),
            field: "name".into(),
            config_file_path: Some("/already/set.json".into()),
        };
        let filled = err.with_config_file_path("/should/not/apply.json");
        assert!(matches!(
            filled,
            VaultError::ConfigValidation { config_file_path: Some(p), .. }
                if p == "/already/set.json"
        ));
    }

    #[test]
    fn is_a_no_op_for_other_variants() {
        let err = VaultError::Other("generic".into());
        let filled = err.with_config_file_path("/irrelevant.json");
        assert!(matches!(filled, VaultError::Other(m) if m == "generic"));
    }
}
