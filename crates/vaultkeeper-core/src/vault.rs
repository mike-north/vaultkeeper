//! VaultKeeper main struct — wires together all vaultkeeper subsystems.

mod embedded_token;
pub use embedded_token::EmbeddedToken;
#[cfg(not(target_arch = "wasm32"))]
mod native_token;
#[cfg(not(target_arch = "wasm32"))]
pub use native_token::{NativeToken, NativeTokenAdmission};

use std::{future::Future, sync::Arc};
use vaultkeeper_keeper::{
    AuditSink, SignRequest, SigningKeeper, Sink, VaultKeyOperation, apply_vault_key_operation,
};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    ApprovalContext, FileFingerprint, HostPlatform, PresenceOperation, SecretBackend,
    get_backend_capabilities,
};
use crate::config;
use crate::errors::{ExecutableTrustRequiredReason, VaultError};
use crate::identity::handles::{HandleId, HandleTable, SigningLease};
use crate::jwe::{
    CreateTokenOptions, block_token, create_token, decrypt_token, extract_kid, validate_claims_at,
};
use crate::keys::{KeyManager, RevocationState, storage};
use crate::types::{
    ClaimsKind, KeyStatus, LeasePresence, PreflightResult, SigningAlgorithm, TrustTier,
    VaultClaims, VaultConfig, VaultResponse,
};

/// Shared capability check for custody operations outside the keeper read path.
///
/// Mirrors the TypeScript library's `VaultKeeper.#enforcePresenceRequirement`
/// (`packages/vaultkeeper/src/vault.ts`). Governed profile reads use the
/// keeper, which owns custody and also requires evidence before release.
///
/// When `require` is not `Some(true)` this is a no-op. Otherwise it queries
/// the backend's capabilities **fresh on every call** (never cached across
/// operations, so a prior satisfied call can never satisfy a later one — see
/// [`get_backend_capabilities`]) and returns [`VaultError::NotCapable`] —
/// before the caller performs any credential/session/device operation — when
/// the configured instance does not advertise
/// [`crate::backend::BackendCapabilities::presence_per_use`], **or**
/// advertises it but does not force a fresh action for **this** `operation`
/// (see [`crate::backend::BackendCapabilities::presence_enforced_operations`]).
/// This makes enforcement operation-aware and fail-closed: e.g. 1Password
/// `per-access` forces presence for reads but not `store`/`delete`, so a
/// flagged write is refused here rather than silently passing through the
/// cached session client.
///
/// A capability report that itself errors (e.g. a live device probe that
/// fails) also fails closed: the error propagates from here rather than being
/// treated as either capable or non-capable.
///
/// When the backend *is* capable for this operation, this returns `Ok(())`
/// and the caller proceeds to the backend's ordinary operation, which by the
/// meaning of the capability forces a distinct fresh human action for this
/// specific call. The presence action itself (and any
/// [`VaultError::PresenceDeclined`]/[`VaultError::PresenceTimeout`]) therefore
/// surfaces from that backend operation, not from here — so two consecutive
/// required-presence operations each drive their own backend call and each
/// demand their own fresh action.
pub async fn enforce_presence_requirement(
    backend: &dyn SecretBackend,
    operation: PresenceOperation,
    require: Option<bool>,
) -> Result<(), VaultError> {
    if require != Some(true) {
        return Ok(());
    }
    let capabilities = get_backend_capabilities(backend).await?;
    vaultkeeper_keeper::require_presence_capability(
        backend.backend_type(),
        &capabilities,
        operation,
    )
}

/// Secret and policy ready for issuance. Profile callers resolve trust and
/// receive the value from the keeper before entering the fresh-key mint path.
pub(crate) struct SecretTokenOptions<'a> {
    /// The secret's subject and backend reference.
    pub(crate) name: &'a str,
    /// Plaintext to seal inside the claims. The caller owns this allocation.
    pub(crate) value: &'a str,
    /// Lifetime in seconds after issuance, with the caller's policy applied.
    pub(crate) ttl_seconds: u64,
    /// Verified executable hash, or `dev` for an unbound token.
    pub(crate) executable_hash: String,
    /// Maximum number of redemptions, or `None` for unlimited use.
    pub(crate) use_limit: Option<u64>,
    /// Trust tier the consumer must satisfy.
    pub(crate) trust_tier: TrustTier,
    /// Backend identifier carried in the token claims.
    pub(crate) backend_type: String,
}

/// Options for initializing VaultKeeper.
#[derive(Debug, Default)]
pub struct VaultKeeperOptions {
    /// Supply config directly, skipping file load.
    pub config: Option<VaultConfig>,
    /// Skip the doctor preflight check.
    pub skip_doctor: bool,
}

/// Options for the setup operation.
///
/// `setup()` requires an explicit executable-trust decision: supply exactly one
/// of [`SetupOptions::executable_path`] (bind the token to the calling
/// executable) or [`SetupOptions::skip_trust`] (a development-only opt-out).
/// Supplying neither, both, or the retired `"dev"` sentinel as
/// `executable_path` fails with [`VaultError::ExecutableTrustRequired`].
#[derive(Debug, Default)]
pub struct SetupOptions {
    /// TTL in minutes for the JWE.
    pub ttl_minutes: Option<u32>,
    /// Usage limit (`None` for unlimited).
    pub use_limit: Option<u64>,
    /// Executable path to bind the token to (the calling executable's real
    /// path). Mutually exclusive with [`SetupOptions::skip_trust`]. The retired
    /// `"dev"` sentinel is rejected — use `skip_trust: Some(true)` instead.
    pub executable_path: Option<String>,
    /// Development-only opt-out that deliberately skips executable-trust binding,
    /// producing a `"dev"`-bound (unverified) token. Mutually exclusive with
    /// [`SetupOptions::executable_path`].
    pub skip_trust: Option<bool>,
    /// Trust tier override.
    pub trust_tier: Option<crate::types::TrustTier>,
    /// Backend type to use.
    pub backend_type: Option<String>,
}

/// Options for [`VaultKeeper::mint_signing_lease`] (issue #299).
///
/// The caller (the native CLI's `session mint` command, resolving a
/// `signingKey` + `materialize: "lease"` profile entry — see
/// `crate::profile`) has already resolved every field from the profile entry
/// and its defaults; this function performs no profile lookup itself.
#[derive(Debug, Clone, Copy)]
pub struct MintLeaseOptions<'a> {
    /// The profile this mint request came from — surfaced only in the
    /// non-interactive fail-closed error message (issue #299's documented
    /// wording), never used to look anything up.
    pub profile_name: &'a str,
    /// The profile entry (env var) name — same surfacing-only role as
    /// [`MintLeaseOptions::profile_name`].
    pub entry_name: &'a str,
    /// The profile entry's resolved source. `mint_signing_lease` only ever
    /// mints a signing-key lease — this is checked (not trusted) against the
    /// caller's own pre-filtering: a [`crate::profile::EntrySource::Secret`]
    /// is refused with a typed error before any backend or key-manager call,
    /// so a future caller that skips the CLI's friendlier early check (e.g.
    /// a WASM/embedder entry point) still fails closed rather than minting a
    /// lease against the wrong kind of source. The signing key's name (used
    /// for [`VaultClaims::sub`] and the revocation store's `key_generations`
    /// axis — see [`crate::keys::RevocationState`]) is extracted from here.
    pub source: &'a crate::profile::EntrySource,
    /// The profile entry's resolved `materialize` mode. Same guardrail
    /// rationale as [`MintLeaseOptions::source`]: only
    /// [`crate::profile::MaterializeMode::Lease`] is mintable.
    pub materialize: crate::profile::MaterializeMode,
    /// Requested TTL in seconds. Capped to
    /// [`crate::profile::SIGNING_LEASE_MAX_TTL_SECONDS`] defensively — the
    /// profile loader already rejects an over-cap `ttlSeconds` before this
    /// function ever runs, but this is not the only caller this function is
    /// designed to have, so the cap is re-enforced here rather than trusted
    /// from the caller.
    pub ttl_seconds: u64,
    /// Trust tier to bind into the lease's `tid` claim.
    pub trust_tier: TrustTier,
    /// Usage limit (`None` for unlimited).
    pub use_limit: Option<u64>,
    /// Whether the entry's `requirePresenceAtMint` policy applies to this
    /// mint.
    pub require_presence_at_mint: bool,
    /// Whether the invocation environment can support an interactive
    /// host-approval fallback when the backend itself cannot force a fresh
    /// touch for `sign` (native CLI: `stderr` is a terminal). `false` means
    /// [`HostPlatform::prompt_approval`] is never called at all — see
    /// [`VaultKeeper::mint_signing_lease`]'s non-interactive fail-closed rule.
    pub interactive: bool,
}

/// Namespace a signing key's caller-facing name into the backend id used to
/// identify the key in custody — mirrors the TypeScript library's
/// private `VaultKeeper.#signingKeyId` (`packages/vaultkeeper/src/vault.ts`)
/// so a signing key and an ordinary secret can share the same caller-facing
/// name with no collision risk.
fn signing_key_id(name: &str) -> String {
    format!("signing-key:{name}")
}

/// A decrypted claims payload was presented to the wrong redemption entry
/// point: [`VaultKeeper::authorize`] given a signing-key lease, or
/// [`VaultKeeper::redeem_signing_lease`] given an ordinary secret token
/// (issue #300, AC5's "wrong kind, or vice versa"). Mirrors
/// `crate::identity::handles::wrong_kind_error`'s wording — that helper
/// covers a *resolved handle*'s kind mismatch, this one covers a *claims
/// payload*'s kind mismatch before any handle exists to check.
fn wrong_claims_kind_error(expected: &str, found: &str) -> VaultError {
    VaultError::AuthorizationDenied {
        message: format!(
            "This token authorizes a {found}, not a {expected} — present it to the {found} \
             redemption path instead."
        ),
    }
}

/// The non-interactive fail-closed error message (issue #299's documented
/// wording — reproduced verbatim, not paraphrased, since it is part of the
/// design). `profile_name` is also the profile name embedded in the
/// suggested `vaultkeeper profile lint <NAME>` recovery command.
fn non_interactive_presence_error_message(profile_name: &str, entry_name: &str) -> String {
    format!(
        "profile '{profile_name}' entry '{entry_name}' requires human presence at mint,\n\
         but this invocation is non-interactive — stderr is not a terminal and this host\n\
         offers no approval mechanism. A presence-requiring entry cannot be resolved during\n\
         an unattended restart.\n\
         \n\
         Resolve by one of:\n\
         \u{20}\u{20}- Remove requirePresenceAtMint from the entry; it will then resolve unattended.\n\
         \u{20}\u{20}- Do not use this profile as an MCP server `command` — run\n\
         \u{20}\u{20}\u{20}\u{20}'vaultkeeper profile lint {profile_name}' for the full report."
    )
}

/// Main entry point for vaultkeeper. Orchestrates backends, keys, JWE tokens,
/// identity verification, and access patterns.
pub struct VaultKeeper {
    config: VaultConfig,
    key_manager: KeyManager,
    _backend: Option<Box<dyn SecretBackend>>,
    /// Opaque capability-handle table (issue #241): the single accounting
    /// authority for per-JTI usage counts and per-handle expiry/eviction. See
    /// `crate::identity::handles` for the full design.
    handle_table: HandleTable,
    /// Whether key state is persisted to the host's config directory.
    ///
    /// `false` when `VaultKeeperOptions::config` was supplied directly: the
    /// caller is assembling the vault in-process (tests, embedders), so keys
    /// stay in memory only and never touch the config dir — mirroring the TS
    /// `VaultKeeper.init`'s `persistKeys` flag.
    persist_keys: bool,
    /// Required admission for key-state writes in governed embeddings. Legacy
    /// Rust embedders may open the vault without a keeper-managed key store.
    key_audit: Option<Arc<dyn AuditSink>>,
    /// Metadata sampled before the last load and the lease data authenticated
    /// alongside the manager's token keys. Unset after a local publication.
    token_store: Option<(FileFingerprint, RevocationState)>,
    /// The highest lease-revocation-store `revStateGen` this instance has
    /// itself observed (issue #298). The anti-rollback anchor for
    /// [`VaultKeeper::validate_lease_revocation`]: `0` on a fresh instance
    /// (any persisted generation satisfies it), and only ever increases —
    /// see [`crate::keys::storage::load_revocation_for_validation`].
    revocation_high_water_mark: u64,
}

/// All key writes in a governed vault cross the keeper once. The original
/// Rust embedding API is the compatibility path for callers supplying no sink.
async fn with_key_admission<'a, T, F>(
    audit: Option<&dyn AuditSink>,
    host: &'a dyn HostPlatform,
    operation: VaultKeyOperation<'a>,
    adapter: impl FnOnce(&'a dyn HostPlatform, VaultKeyOperation<'a>) -> F,
) -> Result<T, VaultError>
where
    F: Future<Output = Result<T, VaultError>>,
{
    match audit {
        Some(audit) => apply_vault_key_operation(audit, host, operation, adapter).await,
        None => adapter(host, operation).await,
    }
}

impl VaultKeeper {
    /// Initialize a legacy Rust embedding without keeper-managed key writes.
    ///
    /// Governed deployments use [Self::init_governed].
    pub async fn init(
        host: &dyn HostPlatform,
        options: Option<VaultKeeperOptions>,
    ) -> Result<Self, VaultError> {
        Self::open(host, options, None).await
    }

    /// Open a governed vault with an audit sink for sealed-token key changes.
    /// A fresh store needs acknowledgement before its initial key is created.
    /// An existing store can still open when recording is unavailable, so its
    /// live authority can be revoked.
    pub async fn init_governed(
        host: &dyn HostPlatform,
        options: Option<VaultKeeperOptions>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, VaultError> {
        Self::open(host, options, Some(audit)).await
    }

    /// Load the sealed-token state while keeping the existing open and
    /// publication checks around first-time initialization.
    async fn open(
        host: &dyn HostPlatform,
        options: Option<VaultKeeperOptions>,
        key_audit: Option<Arc<dyn AuditSink>>,
    ) -> Result<Self, VaultError> {
        let opts = options.unwrap_or_default();
        // Persist key material to disk only when operating against a real
        // on-disk config directory. When `config` is injected, the caller is
        // assembling the vault in-process (tests, embedders), so keys stay in
        // memory and never touch the config dir.
        let persist_keys = opts.config.is_none();

        let cfg = match opts.config {
            Some(c) => c,
            None => config::load_config(host).await?,
        };

        if !opts.skip_doctor {
            let doctor_result = crate::doctor::run_doctor(host, Some(&cfg.backends)).await;
            if !doctor_result.ready {
                return Err(VaultError::Other(format!(
                    "System not ready: {}",
                    doctor_result.next_steps.join("; ")
                )));
            }
        }

        let mut key_manager = KeyManager::new();
        let mut token_store = None;
        if persist_keys {
            // Opening remains available to hosts used solely for non-token
            // work. Token operations always require a successful stat.
            let fingerprint = storage::stat_key_state(host).await.ok().flatten();
            match storage::load_token_store(host).await? {
                Some((snapshot, revocations)) => {
                    key_manager.hydrate(snapshot);
                    token_store = fingerprint.map(|file| (file, revocations));
                }
                None => {
                    let winner = with_key_admission(
                        key_audit.as_deref(),
                        host,
                        VaultKeyOperation::Initialize,
                        |host, operation| async move {
                            let VaultKeyOperation::Initialize = operation else {
                                unreachable!(
                                    "initial key publication requires initialization authority"
                                );
                            };
                            let mut manager = KeyManager::new();
                            manager.init()?;
                            storage::initialize_key_state(host, manager.snapshot()?).await
                        },
                    )
                    .await?;
                    key_manager.hydrate(winner);
                    // Capture metadata before reading the published winner.
                    if let Ok(file) = storage::check_key_state(host).await {
                        let (snapshot, revocations) = storage::reload_key_state(host).await?;
                        key_manager.hydrate(snapshot);
                        token_store = Some((file, revocations));
                    }
                }
            }
        } else {
            key_manager = with_key_admission(
                key_audit.as_deref(),
                host,
                VaultKeyOperation::Initialize,
                |_, operation| async move {
                    let VaultKeyOperation::Initialize = operation else {
                        unreachable!("initial key creation requires initialization authority");
                    };
                    let mut manager = KeyManager::new();
                    manager.init()?;
                    Ok(manager)
                },
            )
            .await?;
        }

        Ok(Self {
            config: cfg,
            key_manager,
            _backend: None,
            handle_table: HandleTable::new(),
            persist_keys,
            key_audit,
            token_store,
            revocation_high_water_mark: 0,
        })
    }

    /// Run doctor checks without full initialization.
    ///
    /// Uses conservative platform defaults — all platform-native dependency
    /// checks are treated as required regardless of any backend configuration.
    /// For config-aware scoping, call `run_doctor` with `Some(backends)`.
    pub async fn doctor(host: &dyn HostPlatform) -> PreflightResult {
        crate::doctor::run_doctor(host, None).await
    }

    /// Get a reference to the current config.
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Get a reference to the key manager.
    pub fn key_manager(&self) -> &KeyManager {
        &self.key_manager
    }

    /// Get a mutable reference to the key manager.
    ///
    /// On a persisted vault, the next token operation reloads the published
    /// store and discards any unpublished changes made through this reference.
    pub fn key_manager_mut(&mut self) -> &mut KeyManager {
        // An externally modified manager can no longer represent the last
        // authenticated snapshot. Disk-backed operations reload it before use.
        self.token_store = None;
        &mut self.key_manager
    }

    /// Rotate the current encryption key and persist the result so a later
    /// process picks up the rotation (see `keys::storage`).
    ///
    /// With persisted keys, the rotation is applied to the key state on disk
    /// under the shared key-state lock, not to this instance's in-memory
    /// copy, and this instance then adopts the result (issue #382). A vault
    /// opened before another process revoked or rotated a key therefore
    /// cannot write the revoked key back, and a rotation another process
    /// already made is seen: this call then fails with
    /// [`VaultError::RotationInProgress`] while that rotation's grace period
    /// is active. Requires a host that implements
    /// [`HostPlatform::try_create_lock_file`]; otherwise it fails with
    /// [`VaultError::LockingNotSupported`].
    pub async fn rotate_key(&mut self, host: &dyn HostPlatform) -> Result<(), VaultError> {
        // A config supplied through `VaultKeeperOptions` skips
        // `validate_config`, so the grace bound is checked again here: a
        // larger grace period would persist an expiry the next load rejects.
        let grace_period_days = self.config.key_rotation.grace_period_days;
        if grace_period_days > config::MAX_GRACE_PERIOD_DAYS {
            return Err(VaultError::Other(format!(
                "Config keyRotation.gracePeriodDays must be a positive, finite number no greater than {}",
                config::MAX_GRACE_PERIOD_DAYS
            )));
        }
        let grace_period_ms = u64::from(grace_period_days) * 24 * 60 * 60 * 1000;
        self.update_key_manager(host, VaultKeyOperation::Rotate { grace_period_ms })
            .await
    }

    /// Emergency key revocation, persisted so a later process picks up the
    /// revocation (see `keys::storage`). Like [`VaultKeeper::rotate_key`], it
    /// revokes the key currently on disk, under the shared key-state lock,
    /// and this instance adopts the result.
    pub async fn revoke_key(&mut self, host: &dyn HostPlatform) -> Result<(), VaultError> {
        self.update_key_manager(host, VaultKeyOperation::Revoke)
            .await
    }

    /// Apply the admitted operation to the authoritative key state and adopt
    /// any snapshot that was published before a lock release failure.
    async fn update_key_manager(
        &mut self,
        host: &dyn HostPlatform,
        operation: VaultKeyOperation<'_>,
    ) -> Result<(), VaultError> {
        let Self {
            key_audit,
            key_manager,
            token_store,
            persist_keys,
            ..
        } = self;
        with_key_admission(
            key_audit.as_deref(),
            host,
            operation,
            |host, operation| async move {
                let mutate = |manager: &mut KeyManager| match operation {
                    VaultKeyOperation::Rotate { grace_period_ms } => {
                        manager.rotate_key(grace_period_ms)
                    }
                    VaultKeyOperation::Revoke => manager.revoke_key(),
                    _ => unreachable!("vault key update requires rotation or revocation authority"),
                };
                if !*persist_keys {
                    return mutate(key_manager);
                }
                let (manager, released) = storage::mutate_key_state(host, mutate).await?;
                *key_manager = manager;
                *token_store = None;
                released
            },
        )
        .await
    }

    /// Check the backing file before using any token keys. Only authenticated
    /// state replaces the cache, and a failed check or load aborts the call.
    async fn refresh_token_keys(&mut self, host: &dyn HostPlatform) -> Result<(), VaultError> {
        if !self.persist_keys {
            return Ok(());
        }
        let fingerprint = storage::check_key_state(host).await?;
        if self
            .token_store
            .as_ref()
            .is_some_and(|(cached, _)| *cached == fingerprint)
        {
            return Ok(());
        }
        let (snapshot, revocations) = storage::reload_key_state(host).await?;
        self.key_manager.hydrate(snapshot);
        // A rename racing the read may cause an extra reload next time. The
        // pre-read sample cannot label older content as a newer publication.
        self.token_store = Some((fingerprint, revocations));
        Ok(())
    }

    // --- Lease revocation store (issue #298) -------------------------------

    /// `session revoke --jti <JTI>` — revoke a single outstanding lease.
    /// Read-modify-write, wrapped in the cross-process key-state lock
    /// [`crate::keys::mutate_revocation_state`] acquires (issue #322): a
    /// `rotateKey`/`revokeKey` call whose read-modify-write window genuinely
    /// overlaps this one loses neither writer's own portion of `keys.enc`. A
    /// host without [`HostPlatform::try_create_lock_file`] fails with
    /// [`VaultError::LockingNotSupported`] rather than writing unlocked. Also
    /// sweeps every `jti` entry already past its own `exp`
    /// before persisting (AC4) — bounded growth by construction. `exp` is
    /// the revoked token's own expiry, so the entry can never outlive the
    /// token it revokes.
    pub async fn revoke_lease_jti(
        &mut self,
        host: &dyn HostPlatform,
        jti: &str,
        exp: u64,
    ) -> Result<(), VaultError> {
        self.update_lease_revocations(
            host,
            VaultKeyOperation::RevokeLease {
                jti,
                expires_at: exp,
            },
        )
        .await
    }

    /// `session revoke --key <NAME>` — revoke every outstanding lease for a
    /// named signing key (matches [`VaultClaims::sub`]) in one operation, by
    /// incrementing its generation. See [`VaultKeeper::revoke_lease_jti`] for
    /// the read-modify-write/concurrency contract.
    pub async fn revoke_lease_key(
        &mut self,
        host: &dyn HostPlatform,
        key_name: &str,
    ) -> Result<(), VaultError> {
        self.update_lease_revocations(
            host,
            VaultKeyOperation::RevokeSigningLeases { key: key_name },
        )
        .await
    }

    /// Apply the admitted selector under the existing revocation-store lock.
    async fn update_lease_revocations(
        &self,
        host: &dyn HostPlatform,
        operation: VaultKeyOperation<'_>,
    ) -> Result<(), VaultError> {
        with_key_admission(
            self.key_audit.as_deref(),
            host,
            operation,
            |host, operation| async move {
                let now = crate::util::time::now_secs();
                crate::keys::mutate_revocation_state(host, |state| match operation {
                    VaultKeyOperation::RevokeLease { jti, expires_at } => {
                        state.revoke_jti(jti.to_string(), expires_at);
                        state.sweep_expired(now);
                    }
                    VaultKeyOperation::RevokeSigningLeases { key } => {
                        state.revoke_key(key.to_string())
                    }
                    _ => unreachable!("a lease-store update requires a lease revocation selector"),
                })
                .await?;
                Ok(())
            },
        )
        .await
    }

    /// Validate a signing-key lease's revocation status against the
    /// persisted revocation store (issue #298).
    ///
    /// Distinct from [`VaultKeeper::authorize`] by design: only the
    /// signing-key-lease (`kty: SigningKey`) path applies lease-specific
    /// revocations. Persisted secret tokens still need authentic token keys
    /// from the same envelope.
    ///
    /// `claims` is expected to have already passed
    /// [`crate::jwe::validate_claims`] (so `jti`/`sub` are non-empty and
    /// `kty`/`kgen` obey the signing-lease shape) — this function re-checks
    /// `kty`/`kgen` defensively rather than trusting the caller, but does not
    /// repeat expiry/usage-limit/shape validation.
    ///
    /// Tracks the highest `revStateGen` this instance has itself observed
    /// (`self.revocation_high_water_mark`) as the anti-rollback anchor: see
    /// [`crate::keys::storage::load_revocation_for_validation`].
    ///
    /// # Errors
    /// Returns [`VaultError::TokenRevoked`] if `claims` carries no `kgen`
    /// (fail closed — never defaulted to generation 0), the revocation store
    /// cannot be trusted (missing, tampered, or rolled back), the `jti` is on
    /// the revoked list, or `kgen` is below the current minimum for `sub`.
    /// Environmental failures reading the store (e.g. a permissions error on
    /// an existing `keys.enc`) propagate as their own typed variants (such as
    /// [`VaultError::Filesystem`]) rather than being disguised as revocation —
    /// every error path refuses validation, so callers must treat *any* `Err`
    /// as fail-closed, not only `TokenRevoked`.
    /// Returns [`VaultError::Other`] if `claims.kty` is not `SigningKey`.
    pub async fn validate_lease_revocation(
        &mut self,
        host: &dyn HostPlatform,
        claims: &VaultClaims,
    ) -> Result<(), VaultError> {
        let kgen = Self::require_lease_generation(claims)?;
        let state = self.read_lease_revocations(host).await?;
        Self::check_lease_revocation(&state, claims, kgen)
    }

    /// Reject claims outside the scope of the lease-specific revocation policy.
    fn require_lease_generation(claims: &VaultClaims) -> Result<u64, VaultError> {
        if claims.kty != Some(ClaimsKind::SigningKey) {
            return Err(VaultError::Other(
                "validate_lease_revocation() called on claims that are not a signing-key lease"
                    .to_string(),
            ));
        }
        // Fail closed: an unversioned lease is rejected outright, never
        // treated as generation 0 — see `crate::jwe::validate_claims`, which
        // already enforces this on the mint/authorize path. Re-checked here
        // defensively since this function does not assume its caller ran
        // that validation first.
        let Some(kgen) = claims.kgen else {
            return Err(VaultError::TokenRevoked {
                message: format!(
                    "Lease {} refused: claims carry no kgen (unversioned lease)",
                    claims.jti
                ),
            });
        };

        Ok(kgen)
    }

    /// Read lease revocations for a caller that has not checked token keys,
    /// or for an in-memory token vault that uses the separate lease policy.
    async fn read_lease_revocations(
        &mut self,
        host: &dyn HostPlatform,
    ) -> Result<RevocationState, VaultError> {
        let state =
            storage::load_revocation_for_validation(host, self.revocation_high_water_mark).await?;
        self.revocation_high_water_mark = self.revocation_high_water_mark.max(state.rev_state_gen);
        Ok(state)
    }

    /// Only called after refreshing token keys within the same operation. The
    /// cached lease data and encryption keys came from the same authenticated read.
    fn token_lease_state(
        &mut self,
        host: &dyn HostPlatform,
    ) -> Result<&RevocationState, VaultError> {
        let Some((_, state)) = &self.token_store else {
            // In-memory token keys intentionally have no file fingerprint.
            return Err(VaultError::TokenRevoked {
                message: format!(
                    "Lease refused: this vault has no verified token store at {}. Open the vault with its persisted configuration and retry.",
                    host.config_dir().display()
                ),
            });
        };
        storage::require_revocation_generation(state, self.revocation_high_water_mark)?;
        self.revocation_high_water_mark = state.rev_state_gen;
        Ok(state)
    }

    /// Enforce both independent axes of signing-lease revocation.
    fn check_lease_revocation(
        state: &RevocationState,
        claims: &VaultClaims,
        kgen: u64,
    ) -> Result<(), VaultError> {
        if state.is_jti_revoked(&claims.jti) {
            return Err(VaultError::TokenRevoked {
                message: format!("Lease {} has been revoked (jti)", claims.jti),
            });
        }

        let min_gen = state.min_generation_for(&claims.sub);
        if kgen < min_gen {
            return Err(VaultError::TokenRevoked {
                message: format!(
                    "Lease {} for key '{}' has been revoked: kgen {kgen} is below the current \
                     minimum generation {min_gen}",
                    claims.jti, claims.sub
                ),
            });
        }

        Ok(())
    }

    /// Store a secret value and produce a JWE token encapsulating it.
    ///
    /// The returned compact JWE string can be passed to `authorize()` or
    /// the CLI `exec` command to retrieve the secret.
    /// Persisted vaults check for token-key changes before minting. Use the
    /// same host configuration directory as when opening the vault.
    ///
    /// The caller must make an explicit executable-trust decision via
    /// [`SetupOptions`]: supply exactly one of
    /// [`SetupOptions::executable_path`] (verify and bind the calling
    /// executable) or [`SetupOptions::skip_trust`] (a development-only opt-out).
    /// Supplying neither, both, or the retired `"dev"` sentinel as
    /// `executable_path` returns [`VaultError::ExecutableTrustRequired`] rather
    /// than silently minting an unverified `"dev"`-bound token.
    ///
    /// When an `executable_path` is supplied, the executable is hashed and run
    /// through trust verification ([`crate::identity::trust`]): Sigstore →
    /// trust-manifest match → TOFU first-encounter. A hash that conflicts with a
    /// previously approved value returns [`VaultError::IdentityMismatch`]. The
    /// verified hash is bound into the token's `exe` claim.
    ///
    /// **Ordering (issue #148):** shape validation fails fast before any side
    /// effect, and a first-encounter TOFU manifest write is committed only after
    /// the token has successfully minted — so a failed `setup()` never leaves a
    /// premature trust record behind.
    pub async fn setup(
        &mut self,
        host: &dyn HostPlatform,
        secret_name: &str,
        secret_value: &str,
        options: Option<&SetupOptions>,
    ) -> Result<String, VaultError> {
        let ttl_minutes = options
            .and_then(|o| o.ttl_minutes)
            .unwrap_or(self.config.defaults.ttl_minutes);
        let use_limit = options.and_then(|o| o.use_limit);
        // Verify phase: validates the trust choice and computes the identity to
        // bind, but defers any manifest write to `pending_trust.commit()` below.
        let (exe, pending_trust) = Self::resolve_executable_identity(host, options).await?;
        let trust_tier = options
            .and_then(|o| o.trust_tier)
            .unwrap_or(self.config.defaults.trust_tier);
        let backend_type = options
            .and_then(|o| o.backend_type.as_deref())
            .unwrap_or("file")
            .to_string();

        let token = self
            .mint_secret_token(
                host,
                SecretTokenOptions {
                    name: secret_name,
                    value: secret_value,
                    ttl_seconds: u64::from(ttl_minutes) * 60,
                    executable_hash: exe,
                    use_limit,
                    trust_tier,
                    backend_type,
                },
            )
            .await?;

        // Commit the deferred TOFU manifest write only now that the token has
        // minted successfully. A failure anywhere above leaves the manifest
        // untouched (issue #148). A no-op when there is nothing to record
        // (skip_trust, a manifest/Sigstore match, or a conflict).
        if let Some(pending) = pending_trust {
            pending.commit(host).await?;
        }

        Ok(token)
    }

    /// Issue a secret token for setup or profile resolution. Keeping the key
    /// check and encryption together prevents issuance from a cached manager
    /// and avoids an await between selecting the current key and using it.
    pub(crate) async fn mint_secret_token(
        &mut self,
        host: &dyn HostPlatform,
        options: SecretTokenOptions<'_>,
    ) -> Result<String, VaultError> {
        self.refresh_token_keys(host).await?;
        let current_key = self.key_manager.get_current_key()?;
        let now = self.handle_table.expiry_time();
        let mut claims = VaultClaims {
            jti: uuid::Uuid::new_v4().to_string(),
            exp: now.saturating_add(options.ttl_seconds),
            iat: now,
            sub: options.name.to_string(),
            exe: options.executable_hash,
            use_limit: options.use_limit,
            tid: options.trust_tier,
            bkd: Some(options.backend_type),
            val: Some(options.value.to_string()),
            reference: options.name.to_string(),
            kty: None,
            kid: None,
            kgen: None,
            pres: None,
        };

        let token = create_token(
            &current_key.key,
            &claims,
            &CreateTokenOptions {
                kid: Some(current_key.id.clone()),
            },
        );
        // Scrub the claims copy on success and failure. The caller owns the
        // plaintext supplied in `options.value`.
        claims.val.zeroize();
        token
    }

    /// Resolve the executable identity to bind into a token, requiring an
    /// explicit trust decision from the caller.
    ///
    /// Returns the sentinel `"dev"` (no executable binding, nothing to commit)
    /// when trust is deliberately skipped; otherwise hashes the supplied
    /// executable and runs it through trust verification
    /// ([`crate::identity::trust::verify_trust_pending`]) — Sigstore →
    /// trust-manifest match → TOFU first-encounter — returning the verified hash
    /// to bind into the token's `exe` claim, together with any deferred manifest
    /// write for the caller to commit after the token mints (issue #148).
    ///
    /// Returns [`VaultError::ExecutableTrustRequired`] when the caller makes no
    /// unambiguous choice — mirroring the TypeScript library's
    /// `ExecutableTrustRequiredError` (message + `reason` discriminator) — or
    /// [`VaultError::IdentityMismatch`] when the executable's current hash
    /// conflicts with a previously approved value (TOFU conflict).
    async fn resolve_executable_identity(
        host: &dyn HostPlatform,
        options: Option<&SetupOptions>,
    ) -> Result<(String, Option<crate::identity::trust::PendingTrust>), VaultError> {
        let executable_path = options.and_then(|o| o.executable_path.as_deref());
        let skip_trust = options.and_then(|o| o.skip_trust).unwrap_or(false);

        if skip_trust && executable_path.is_some() {
            return Err(VaultError::ExecutableTrustRequired {
                message: "VaultKeeper::setup() received both SetupOptions.executable_path and \
                          SetupOptions.skip_trust: Some(true), which are mutually exclusive. Set \
                          SetupOptions.executable_path to bind the calling executable's identity, \
                          or SetupOptions.skip_trust: Some(true) to skip the binding (development \
                          only) — not both."
                    .to_string(),
                reason: ExecutableTrustRequiredReason::ConflictingChoice,
            });
        }

        if skip_trust {
            // Explicit, greppable development-only opt-out: no executable identity
            // is bound and nothing is recorded.
            return Ok(("dev".to_string(), None));
        }

        let path = match executable_path {
            None => {
                return Err(VaultError::ExecutableTrustRequired {
                    message:
                        "VaultKeeper::setup() requires an explicit executable-trust choice and \
                              no longer defaults to skipping it. Either set \
                              SetupOptions.executable_path to the calling executable's real path \
                              (verifies and binds that identity into the token), or set \
                              SetupOptions.skip_trust: Some(true) to deliberately skip the binding \
                              (development only)."
                            .to_string(),
                    reason: ExecutableTrustRequiredReason::MissingChoice,
                });
            }
            // Reject the retired legacy opt-out sentinel. Before explicit-trust,
            // executable_path: "dev" was the documented way to skip the identity
            // binding; point migrating callers at the dedicated opt-out.
            Some("dev") => {
                return Err(VaultError::ExecutableTrustRequired {
                    message: "VaultKeeper::setup() no longer supports the legacy SetupOptions.executable_path: \
                              \"dev\" sentinel for skipping the identity binding. Set SetupOptions.skip_trust: \
                              Some(true) to deliberately skip the binding (development only), or set \
                              SetupOptions.executable_path to the calling executable's real path to bind it."
                        .to_string(),
                    reason: ExecutableTrustRequiredReason::LegacyDevSentinel,
                });
            }
            // An empty or whitespace-only executable path is not a real trust
            // choice: it would mint a token whose `exe` claim fails the
            // not-empty invariant in validate_claims(), so authorize() would
            // later reject it as an unusable token. Reject it up front as a
            // missing choice rather than hashing and minting the bad token.
            Some(path) if path.trim().is_empty() => {
                return Err(VaultError::ExecutableTrustRequired {
                    message: "VaultKeeper::setup() received an empty SetupOptions.executable_path, which \
                              is not a valid executable-trust choice. Set SetupOptions.executable_path to \
                              the calling executable's real path (verifies and binds that identity into the \
                              token), or set SetupOptions.skip_trust: Some(true) to deliberately skip the \
                              binding (development only)."
                        .to_string(),
                    reason: ExecutableTrustRequiredReason::MissingChoice,
                });
            }
            Some(path) => path,
        };

        // Verify phase (no side effect yet): hash + manifest consultation.
        let pending = crate::identity::trust::verify_trust_pending(host, path, None).await?;

        if pending.tofu_conflict {
            // Mirror the TypeScript library's `#resolveExecutableIdentity`: on a
            // conflict report the most-recently approved hash as the previous one.
            let previous_hash = pending
                .approved_hashes
                .last()
                .cloned()
                .unwrap_or_else(|| pending.identity.hash.clone());
            return Err(VaultError::IdentityMismatch {
                message: "Executable hash changed — re-approval required".to_string(),
                previous_hash,
                current_hash: pending.identity.hash.clone(),
            });
        }

        Ok((pending.identity.hash.clone(), Some(pending)))
    }

    /// Mint a session signing-key lease (issue #299): a serializable,
    /// expiring, revocable, presence-minted authorization to use a signing
    /// key. Same JWE envelope as [`VaultKeeper::setup`] — encrypted under the
    /// vault key via [`KeyManager`], so rotation and `revokeKey()` already
    /// apply — but a distinct claims payload with no `val` (see
    /// [`VaultClaims`]'s kty-discriminated shape).
    ///
    /// With presence-at-mint required, the host must actually approve the
    /// issuance. A backend that advertises signing presence still has to
    /// prove a fresh action, and issuance performs no signature. Capability
    /// probe errors propagate and an advertised backend action without proof
    /// refuses issuance. A backend with no signing presence can use host
    /// approval in interactive sessions. Unattended sessions never prompt.
    ///
    /// `kgen` is stamped from the signing key's *current* generation, read
    /// fresh from the persisted revocation store (issue #298) via
    /// [`crate::keys::load_revocation_for_validation`] — never cached, never
    /// defaulted — so a lease minted after a `session revoke --key` bump
    /// carries the post-revocation generation, and a corrupt/missing
    /// revocation store fails the mint closed rather than stamping a
    /// fabricated `kgen`.
    ///
    /// # Errors
    /// Returns a [`VaultError::ConfigValidation`] mintable-policy guardrail
    /// error if `options.source` is not a
    /// [`crate::profile::EntrySource::SigningKey`], or `options.materialize`
    /// is not [`crate::profile::MaterializeMode::Lease`] — this core-level
    /// check is not merely a mirror of the CLI's own friendlier early
    /// rejection; it is what makes fail-closed behavior guaranteed for every
    /// caller, not only ones that happen to pre-filter identically. Returns
    /// [`VaultError::SigningKeyNotFound`] if the resolved key name has no
    /// enrolled signing key. Returns [`VaultError::NotCapable`] if presence is
    /// required but unprovable (see above). An unavailable or invalid token
    /// store prevents minting, as does a rolled-back lease revocation generation.
    pub async fn mint_signing_lease(
        &mut self,
        host: &dyn HostPlatform,
        signer: &SigningKeeper<impl AuditSink>,
        options: &MintLeaseOptions<'_>,
    ) -> Result<String, VaultError> {
        if options.materialize != crate::profile::MaterializeMode::Lease {
            return Err(VaultError::ConfigValidation {
                message: format!(
                    "profile '{}' entry '{}' does not use materialize: \"lease\" — nothing to mint",
                    options.profile_name, options.entry_name
                ),
                field: format!("entries[{}].materialize", options.entry_name),
                config_file_path: None,
            });
        }
        let key_name = match options.source {
            crate::profile::EntrySource::SigningKey(name) => name.as_str(),
            crate::profile::EntrySource::Secret(_) => {
                return Err(VaultError::ConfigValidation {
                    message: format!(
                        "profile '{}' entry '{}' is secret-backed; mint_signing_lease only \
                         mints signing-key leases",
                        options.profile_name, options.entry_name
                    ),
                    field: format!("entries[{}].source", options.entry_name),
                    config_file_path: None,
                });
            }
        };

        let backend_ref = signing_key_id(key_name);
        let public_key = signer.public_key_for_lease(&backend_ref).await?;
        // The existing lease format has only one signing suite. Treat any
        // other algorithm as incompatible until that format can name it.
        if public_key.algorithm != SigningAlgorithm::MlDsa87 {
            return Err(VaultError::InvalidAlgorithm {
                message: "The lease could not be issued because this key uses a different signing \
                          suite. Select an enrolled ML-DSA-87 key and retry."
                    .into(),
                algorithm: public_key.algorithm.to_string(),
                allowed: vec![SigningAlgorithm::MlDsa87.to_string()],
            });
        }

        let pres = if options.require_presence_at_mint {
            Some(Self::prove_presence_at_mint(host, signer, &backend_ref, options).await?)
        } else {
            None
        };

        self.refresh_token_keys(host).await?;
        let kgen = if self.persist_keys {
            self.token_lease_state(host)?.min_generation_for(key_name)
        } else {
            self.read_lease_revocations(host)
                .await?
                .min_generation_for(key_name)
        };

        let now = self.handle_table.expiry_time();
        let ttl_seconds = options
            .ttl_seconds
            .min(crate::profile::SIGNING_LEASE_MAX_TTL_SECONDS);

        let claims = VaultClaims {
            jti: uuid::Uuid::new_v4().to_string(),
            exp: now + ttl_seconds,
            iat: now,
            sub: key_name.to_string(),
            exe: "dev".to_string(),
            use_limit: options.use_limit,
            tid: options.trust_tier,
            bkd: Some(signer.backend_type().into()),
            val: None,
            reference: backend_ref,
            kty: Some(ClaimsKind::SigningKey),
            kid: Some(public_key.kid),
            kgen: Some(kgen),
            pres,
        };

        let current_key = self.key_manager.get_current_key()?;
        create_token(
            &current_key.key,
            &claims,
            &CreateTokenOptions {
                kid: Some(current_key.id.clone()),
            },
        )
    }

    /// Record host approval only after the host completes the requested
    /// action. A capability report provides no observation of a human action.
    async fn prove_presence_at_mint(
        host: &dyn HostPlatform,
        signer: &SigningKeeper<impl AuditSink>,
        key_ref: &str,
        options: &MintLeaseOptions<'_>,
    ) -> Result<LeasePresence, VaultError> {
        let backend_type = signer.backend_type();
        if signer.probe_sign_presence(key_ref).await? {
            return Err(VaultError::NotCapable {
                message: "The signing lease was refused because this backend supplied no fresh \
                          presence evidence for issuance. Use an interactive host-approved \
                          signing profile with a backend that supports that approval path."
                    .into(),
                backend_type: backend_type.into(),
                capability: "presenceAtMint".into(),
            });
        }
        if !options.interactive {
            return Err(VaultError::NotCapable {
                message: non_interactive_presence_error_message(
                    options.profile_name,
                    options.entry_name,
                ),
                backend_type: backend_type.into(),
                capability: "presenceAtMint".into(),
            });
        }

        if !host
            .prompt_approval(ApprovalContext {
                action: "session-mint",
                detail: options.entry_name,
            })
            .await?
        {
            return Err(VaultError::PresenceDeclined {
                message: format!(
                    "Signing lease issuance was declined at the host approval prompt \
                                  for entry '{}'. Retry and approve if you intended to issue the lease.",
                    options.entry_name
                ),
                backend_type: backend_type.into(),
            });
        }
        Ok(LeasePresence {
            op: "sign".into(),
            at: crate::util::time::now_secs(),
            method: "host-approval".into(),
            backend: backend_type.into(),
        })
    }

    /// Shared decrypt + key-lookup logic for [`VaultKeeper::authorize`] and
    /// [`VaultKeeper::redeem_signing_lease`]: resolves the JWE's `kid` header
    /// against the current or a still-in-grace previous key and decrypts it.
    /// Retains the actual authenticating key ID for live eligibility checks,
    /// including when the JWE header names no key. Callers pass the current-key
    /// flag to [`VaultKeeper::prepare_response`]
    /// *after* their own validation (kind check, `validate_claims`,
    /// revocation, etc.) succeeds, so an invalid token decrypted during a
    /// previous key's grace period never triggers the re-encryption that
    /// `prepare_response` performs. Neither claims validation nor
    /// handle-table accounting happens here — both call sites need distinct
    /// validation (secret vs. signing-lease shape) before touching the
    /// single accounting authority ([`HandleTable`]), so this only covers
    /// the decrypt step every redemption path shares.
    fn decrypt_claims(&mut self, jwe: &str) -> Result<(VaultClaims, bool, String), VaultError> {
        let kid = extract_kid(jwe)?;

        let (key, is_current) = match &kid {
            Some(k) => {
                self.key_manager
                    .find_key_by_id(k)
                    .ok_or_else(|| VaultError::KeyRevoked {
                        message: format!("Token key {k} is unavailable because it was revoked, expired, or belongs to another vault. Mint a new token with this vault."),
                    })?
            }
            None => {
                let k = self.key_manager.get_current_key()?;
                (k, true)
            }
        };

        let claims = decrypt_token(&key.key, jwe)?;

        Ok((claims, is_current, key.id.clone()))
    }

    /// Build the [`VaultResponse`] for a redemption whose validation already
    /// succeeded — call only after the caller's own claims validation (kind
    /// check, `validate_claims`, revocation, etc.) has passed for `claims`.
    /// Carries a re-encrypted `rotated_jwt` when `is_current` is `false`
    /// (the token was decrypted with a still-in-grace previous key, per
    /// [`VaultKeeper::decrypt_claims`]); `None` otherwise. Deferring this
    /// until after validation means an expired/exhausted/revoked/wrong-kind
    /// token decrypted during a previous key's grace period never pays for
    /// a re-encryption whose result would just be discarded on the `Err`
    /// return.
    fn prepare_response(
        &mut self,
        claims: &VaultClaims,
        is_current: bool,
    ) -> Result<VaultResponse, VaultError> {
        let key_status = if is_current {
            KeyStatus::Current
        } else {
            KeyStatus::Previous
        };

        let mut response = VaultResponse {
            key_status,
            rotated_jwt: None,
        };

        // If decrypted with previous key, re-encrypt with current
        if !is_current {
            let current_key = self.key_manager.get_current_key()?;
            let rotated = create_token(
                &current_key.key,
                claims,
                &CreateTokenOptions {
                    kid: Some(current_key.id.clone()),
                },
            )?;
            response.rotated_jwt = Some(rotated);
        }

        Ok(response)
    }

    /// Common authenticated admission before claims enter SDK handle storage
    /// or the keeper's native release gate. Scrub the decrypted value on refusal.
    async fn authorize_secret_claims(
        &mut self,
        host: &dyn HostPlatform,
        jwe: &str,
    ) -> Result<(VaultClaims, VaultResponse), VaultError> {
        self.refresh_token_keys(host).await?;
        let (mut claims, is_current, _) = self.decrypt_claims(jwe)?;
        let response = self
            .approve_secret_claims(&claims, is_current)
            .inspect_err(|_| claims.val.zeroize())?;
        Ok((claims, response))
    }

    /// Validate secret claims and charge the core budget before staging their
    /// value for release. The caller still owns the decrypted value in this
    /// fallible phase so it can scrub the value on refusal.
    fn approve_secret_claims(
        &mut self,
        claims: &VaultClaims,
        is_current: bool,
    ) -> Result<VaultResponse, VaultError> {
        if claims.kty == Some(ClaimsKind::SigningKey) {
            return Err(wrong_claims_kind_error("secret token", "signing-key lease"));
        }

        let now = self.handle_table.expiry_time();
        let current_usage = self.handle_table.finite_usage(&claims.jti);
        validate_claims_at(claims, current_usage, now)?;

        // Preparing a replacement token can fail. Charge only authorizations
        // whose response can be returned.
        let response = self.prepare_response(claims, is_current)?;

        if let Some(limit) = claims.use_limit {
            let new_usage = self
                .handle_table
                .charge_finite_usage(&claims.jti, claims.exp, now)?;
            if new_usage >= limit {
                block_token(&claims.jti);
            }
        }

        Ok(response)
    }

    /// Decrypt a JWE token, validate its claims, and return an opaque
    /// capability [`HandleId`] together with the (secret-redacted) claims and
    /// key status. Tracks per-JTI usage counts and blocks tokens that exceed
    /// their use limit.
    /// Persisted vaults check for token-key changes through `host` before
    /// resolving the token's key. Use the same configuration directory as
    /// when opening the vault.
    ///
    /// **The returned [`VaultClaims::val`] is always empty (issue #241 AC1)**
    /// — the raw secret never leaves core memory through this return value.
    /// It stays behind the returned handle, in a [`Zeroizing`] buffer, until
    /// [`VaultKeeper::read_secret`] consumes it exactly once. The handle's
    /// expiry comes from the token's `exp` claim. Its `use_limit` governs
    /// future authorizations. See `crate::identity::handles` for the other
    /// ways an issued handle can leave the table.
    ///
    /// Refuses a signing-key lease (`kty: SigningKey`) with
    /// [`VaultError::AuthorizationDenied`] (issue #300, AC5's "wrong kind, or
    /// vice versa") — before this check existed, a signing lease presented
    /// here was silently stored as a `StoredClaims::Secret` handle whose
    /// secret was always absent, so `read_secret` returned a misleading
    /// [`VaultError::AccessorConsumed`] instead of a typed wrong-kind error.
    /// Use [`VaultKeeper::redeem_signing_lease`] for a signing-key lease.
    pub async fn authorize(
        &mut self,
        host: &dyn HostPlatform,
        jwe: &str,
    ) -> Result<(HandleId, VaultClaims, VaultResponse), VaultError> {
        let (claims, response) = self.authorize_secret_claims(host, jwe).await?;

        // The handle's expiry is bound to the token's own `exp` — a
        // long-lived, non-interactively-refreshed token (see the "Why
        // `expires_at` must stay caller-supplied" note in
        // `crate::identity::handles`) produces a correspondingly long-lived
        // handle, with no additional core-imposed shorter lifetime.
        let expires_at = Some(claims.exp);
        // Build the redacted claims to return *without* ever cloning `val`:
        // `VaultClaims::clone()` would duplicate the secret into a second,
        // non-zeroizing `String` allocation, and dropping that duplicate
        // (even immediately) leaves the plaintext sitting in freed heap
        // memory — ordinary `String`/`Drop` does not scrub its buffer. Every
        // other field is non-secret, so cloning them individually is fine;
        // `val` is simply never read here, so no unprotected copy of the
        // secret is ever created on this path. The one true copy of the
        // secret moves straight from `claims` into the handle table's
        // `Zeroizing` buffer via `insert_secret` below.
        let public_claims = VaultClaims {
            jti: claims.jti.clone(),
            exp: claims.exp,
            iat: claims.iat,
            sub: claims.sub.clone(),
            exe: claims.exe.clone(),
            use_limit: claims.use_limit,
            tid: claims.tid,
            bkd: claims.bkd.clone(),
            val: None,
            reference: claims.reference.clone(),
            kty: claims.kty,
            kid: claims.kid.clone(),
            kgen: claims.kgen,
            pres: claims.pres.clone(),
        };
        let handle_id = self.handle_table.insert_secret(claims, expires_at);

        Ok((handle_id, public_claims, response))
    }

    /// Read the raw secret behind `handle` exactly once (issue #241 AC2). A
    /// second read, or a call after the handle expired/was released, returns
    /// a typed [`VaultError`] rather than the secret. Refuses a signing-key
    /// handle (AC3).
    pub fn read_secret(&mut self, handle: &HandleId) -> Result<Zeroizing<String>, VaultError> {
        self.handle_table.read_secret(handle)
    }

    /// Resolve non-secret claims behind `handle` for a fetch/exec/`getSecret`
    /// consumer (issue #241 AC2 — no secret egress). Refuses a signing-key
    /// handle (AC3).
    pub fn resolve_secret_claims(&mut self, handle: &HandleId) -> Result<VaultClaims, VaultError> {
        self.handle_table.resolve_secret_claims(handle)
    }

    /// Redeem a sealed signing lease into an opaque, single-attempt handle.
    /// The existing per-JTI admission charges finite uses at redemption. The
    /// returned handle contains no backend reference and expires with its lease.
    ///
    /// Wrong-kind, expired, revoked and exhausted leases are refused before
    /// handle issuance. Earlier leases that claimed presence from a capability
    /// probe must be reissued with actual approval.
    pub async fn redeem_signing_lease(
        &mut self,
        host: &dyn HostPlatform,
        jwe: &str,
    ) -> Result<(HandleId, VaultResponse), VaultError> {
        self.refresh_token_keys(host).await?;
        let (claims, is_current, vault_key_id) = self.decrypt_claims(jwe)?;

        if claims.kty != Some(ClaimsKind::SigningKey) {
            return Err(wrong_claims_kind_error("signing-key lease", "secret token"));
        }
        if claims
            .pres
            .as_ref()
            .is_some_and(|presence| presence.method == "backend-touch")
        {
            return Err(VaultError::AuthorizationDenied {
                message: "The signing lease was refused because its backend presence claim could \
                          have been recorded from a capability probe. Issue a new signing lease \
                          with the required approval and retry."
                    .into(),
            });
        }

        let now = self.handle_table.expiry_time();
        let current_usage = self.handle_table.finite_usage(&claims.jti);
        validate_claims_at(&claims, current_usage, now)?;

        self.check_refreshed_lease_revocation(host, &claims).await?;

        let response = self.prepare_response(&claims, is_current)?;

        // Secret tokens and signing leases share the expiry-aware budget table.
        let new_usage = if claims.use_limit.is_some() {
            self.handle_table
                .charge_finite_usage(&claims.jti, claims.exp, now)?
        } else {
            0
        };
        if let Some(limit) = claims.use_limit
            && new_usage >= limit
        {
            block_token(&claims.jti);
        }

        let handle = self.handle_table.insert_signing(SigningLease {
            claims,
            vault_key_id,
        });
        Ok((handle, response))
    }

    /// Consume an admitted signing handle for one detached JWS to the trusted
    /// embedder. The adapter may narrow authorization by requiring presence at
    /// use in addition to any approval that was needed at lease issuance.
    /// The keeper checks the bound key and suite and acknowledges both records.
    ///
    /// ```compile_fail
    /// use vaultkeeper_core::{HandleId, VaultKeeper};
    /// fn extract_backend_reference(vault: &mut VaultKeeper, handle: &HandleId) {
    ///     let _ = vault.resolve_signing_claims(handle);
    /// }
    /// ```
    pub async fn sign_with_handle(
        &mut self,
        host: &dyn HostPlatform,
        signer: &SigningKeeper<impl AuditSink>,
        handle: &HandleId,
        payload: &[u8],
        require_presence: bool,
    ) -> Result<String, VaultError> {
        let lease = self.handle_table.take_signing(handle)?;
        let request = SignRequest {
            // Older native leases did not name their backend. Native issuance
            // used FileBackend exclusively, so legacy leases bind there.
            backend: lease.claims.bkd.as_deref().unwrap_or("file"),
            key_ref: &lease.claims.reference,
            kid: lease
                .claims
                .kid
                .as_deref()
                .expect("lease validation requires a kid"),
            suite: SigningAlgorithm::MlDsa87.jose_alg(),
            payload,
            sink: Sink::TrustedEmbedder,
            require_presence,
        };
        signer
            .sign(request, *uuid::Uuid::new_v4().as_bytes(), async || {
                self.recheck_signing_lease(host, &lease).await
            })
            .await
    }

    /// Revalidate the key that authenticated this handle and both persisted
    /// lease revocation axes. The admission blocklist also records exhausted
    /// leases, so it cannot decide the eligibility of an already charged use.
    async fn recheck_signing_lease(
        &mut self,
        host: &dyn HostPlatform,
        lease: &SigningLease,
    ) -> Result<(), VaultError> {
        self.refresh_token_keys(host).await?;
        if self
            .key_manager
            .find_key_by_id(&lease.vault_key_id)
            .is_none()
        {
            return Err(VaultError::KeyRevoked {
                message:
                    "Signing was refused because the lease's vault key is no longer eligible. \
                          Issue a new signing lease with the current vault key."
                        .into(),
            });
        }
        self.check_refreshed_lease_revocation(host, &lease.claims)
            .await?;
        if self.handle_table.expiry_time() >= lease.claims.exp {
            return Err(VaultError::TokenExpired {
                message: "Signing was refused because the signing lease expired. Issue a new \
                          signing lease and retry."
                    .into(),
                can_refresh: false,
            });
        }
        Ok(())
    }

    /// Admission and live signing check the same authenticated revocation
    /// state after refreshing the vault keys. In-memory vaults use the
    /// legacy persisted lease policy without caching token keys.
    async fn check_refreshed_lease_revocation(
        &mut self,
        host: &dyn HostPlatform,
        claims: &VaultClaims,
    ) -> Result<(), VaultError> {
        if self.persist_keys {
            let kgen = Self::require_lease_generation(claims)?;
            Self::check_lease_revocation(self.token_lease_state(host)?, claims, kgen)
        } else {
            self.validate_lease_revocation(host, claims).await
        }
    }

    /// Explicitly release `handle`, evicting it immediately. Returns `true`
    /// if a handle was actually present and removed. See
    /// `crate::identity::handles` for why this is the preferred eviction
    /// path over waiting on expiry.
    pub fn release_handle(&mut self, handle: &HandleId) -> bool {
        self.handle_table.release(handle)
    }

    /// Proactively evict every handle past its expiry. Returns the number of
    /// handles evicted. Not required for correctness (every resolve/read
    /// path already checks expiry lazily) — exposed for a host that wants to
    /// sweep eagerly (e.g. a CLI daemon loop's periodic tick).
    pub fn sweep_expired_handles(&mut self) -> usize {
        self.handle_table.sweep_expired()
    }
}

#[cfg(test)]
pub(crate) use mint_signing_lease_tests::TestHost as TokenTestHost;

#[cfg(test)]
mod mint_signing_lease_tests {
    use super::*;
    use crate::backend::{
        BackendCapabilities, ExecOptions, ExecOutput, FileFingerprintStatus, Platform,
        PresenceCapableBackend, SigningBackend,
    };
    use crate::jwe::decrypt_token;
    use crate::types::SigningAlgorithm;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Coordinates a second vault's actions while custody owns a signing attempt.
    #[derive(Default)]
    struct BlockedSign {
        entered: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    #[derive(Default)]
    struct SigningAudit(Mutex<Vec<vaultkeeper_keeper::AuditRecord>>);

    #[async_trait::async_trait]
    impl vaultkeeper_keeper::AuditSink for SigningAudit {
        async fn record(&self, record: &vaultkeeper_keeper::AuditRecord) -> Result<(), VaultError> {
            self.0.lock().unwrap().push(record.clone());
            Ok(())
        }
    }

    // -------------------------------------------------------------------
    // Test doubles
    // -------------------------------------------------------------------

    /// A `HostPlatform` backed by an in-memory file map — real enough to
    /// exercise `VaultKeeper::init`'s key-state persistence (so
    /// `load_revocation_for_validation` has a genuine store to read) without
    /// touching the filesystem. `approve` controls the canned
    /// `prompt_approval` answer; `prompt_calls` counts how many times it was
    /// actually invoked, so the non-interactive fail-closed path can assert
    /// it is *never* called (not merely that it answers `false`).
    pub(crate) struct TestHost {
        files: Mutex<HashMap<PathBuf, Vec<u8>>>,
        config_dir: PathBuf,
        approve: bool,
        prompt_calls: AtomicUsize,
        /// Fail `delete_file` (and renaming away) for the key-state lock,
        /// like a release that cannot remove the lock after the update was
        /// published.
        fail_lock_delete: std::sync::atomic::AtomicBool,
        /// Counts actual reads of the encrypted store, independently of metadata probes.
        key_state_reads: AtomicUsize,
        /// Counts metadata-only checks of the simulated store.
        key_state_stats: AtomicUsize,
    }

    impl TestHost {
        pub(crate) fn new(approve: bool) -> Self {
            Self {
                files: Mutex::new(HashMap::new()),
                config_dir: PathBuf::from("/test/config"),
                approve,
                prompt_calls: AtomicUsize::new(0),
                fail_lock_delete: std::sync::atomic::AtomicBool::new(false),
                key_state_reads: AtomicUsize::new(0),
                key_state_stats: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl HostPlatform for TestHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        /// Envelopes in this map have no filesystem identity. Hash the bytes
        /// to give the fake metadata a distinct identity when they change.
        async fn file_fingerprint(&self, path: &Path) -> Result<FileFingerprintStatus, VaultError> {
            self.key_state_stats.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .files
                .lock()
                .unwrap()
                .get(path)
                .map(|bytes| FileFingerprint {
                    device: 1,
                    inode: u128::from(std::hash::BuildHasher::hash_one(
                        &std::hash::BuildHasherDefault::<std::hash::DefaultHasher>::default(),
                        bytes,
                    )),
                    size: bytes.len() as u64,
                    modified_ns: 0,
                })
                .map_or(
                    FileFingerprintStatus::Absent,
                    FileFingerprintStatus::Present,
                ))
        }

        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            Ok(ExecOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 0,
            })
        }
        async fn prompt_approval(&self, _context: ApprovalContext<'_>) -> Result<bool, VaultError> {
            self.prompt_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.approve)
        }
        /// This double has no links or special files to refuse.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            if path.ends_with("keys.enc") {
                self.key_state_reads.fetch_add(1, Ordering::SeqCst);
            }
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| VaultError::Other(format!("not found: {}", path.display())))
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), content.to_vec());
            Ok(())
        }
        async fn publish_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<bool, VaultError> {
            use std::collections::hash_map::Entry;
            let mut files = self.files.lock().unwrap();
            if let Entry::Vacant(entry) = files.entry(path.to_path_buf()) {
                entry.insert(content.to_vec());
                Ok(true)
            } else {
                Ok(false)
            }
        }
        /// Exclusive creation, like the native host's `O_EXCL` lock.
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            match self.files.lock().unwrap().entry(path.to_path_buf()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(content.to_vec());
                    Ok(())
                }
                std::collections::hash_map::Entry::Occupied(_) => Err(VaultError::Filesystem {
                    message: format!("Lock already held: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "lock".to_string(),
                    code: Some("EEXIST".to_string()),
                }),
            }
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            Ok(self.files.lock().unwrap().contains_key(path))
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            if self.fail_lock_delete.load(Ordering::SeqCst)
                && path.file_name() == Some(std::ffi::OsStr::new("keys.enc.lock"))
            {
                return Err(VaultError::Filesystem {
                    message: "simulated unlink failure".to_string(),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: Some("EIO".to_string()),
                });
            }
            self.files.lock().unwrap().remove(path);
            Ok(())
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            // Release renames the lock aside before deleting it; a directory
            // that refuses to unlink the lock refuses that rename too.
            if self.fail_lock_delete.load(Ordering::SeqCst)
                && from.file_name() == Some(std::ffi::OsStr::new("keys.enc.lock"))
            {
                return Err(VaultError::Filesystem {
                    message: "simulated rename failure".to_string(),
                    path: to.display().to_string(),
                    permission: "write".to_string(),
                    code: Some("EIO".to_string()),
                });
            }
            let data = self
                .files
                .lock()
                .unwrap()
                .remove(from)
                .ok_or_else(|| VaultError::Other(format!("not found: {}", from.display())))?;
            self.files.lock().unwrap().insert(to.to_path_buf(), data);
            Ok(())
        }
        async fn list_dir(&self, _path: &Path) -> Result<Vec<String>, VaultError> {
            Ok(Vec::new())
        }
        fn supports_atomic_rename(&self) -> bool {
            true
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    /// The canned answer [`MockSigningBackend::get_capabilities`] gives —
    /// either a capability report, or a probe failure (a hardware/filesystem
    /// fault while *checking* capabilities, distinct from "checked
    /// successfully and this backend just isn't capable").
    enum MockCapabilitiesResponse {
        Report(BackendCapabilities),
        /// Simulates a capability probe that itself fails (e.g. a YubiKey
        /// mid-probe I/O fault) — never "incapable", so callers must not
        /// treat it as [`VaultError::NotCapable`].
        ProbeError,
        BlockSign(std::sync::Arc<BlockedSign>),
    }

    /// A signer with scripted capabilities and test-only keys derived by name.
    struct MockSigningBackend {
        capabilities: MockCapabilitiesResponse,
    }

    /// Derive a stable test key without depending on persistent custody.
    fn mock_signing_key(id: &str) -> vaultkeeper_custody::signing::ml_dsa::SigningKey {
        use sha2::{Digest, Sha256};
        let seed: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        vaultkeeper_custody::signing::ml_dsa::SigningKey::from_seed(&seed.into())
    }

    fn mock_signing_kid(id: &str) -> String {
        use vaultkeeper_custody::signing::ml_dsa;
        ml_dsa::kid_for_verifying_key(&ml_dsa::verifying_key(&mock_signing_key(id)))
    }

    #[async_trait::async_trait]
    impl SecretBackend for MockSigningBackend {
        fn backend_type(&self) -> &str {
            "mock-signing"
        }
        fn display_name(&self) -> &str {
            "Mock Signing Backend"
        }
        async fn is_available(&self) -> bool {
            true
        }
        async fn store(&self, _id: &str, _secret: &crate::SecretValue) -> Result<(), VaultError> {
            Ok(())
        }
        async fn retrieve(&self, _id: &str) -> Result<crate::SecretValue, VaultError> {
            Err(VaultError::Other("not supported".to_string()))
        }
        async fn delete(&self, _id: &str) -> Result<(), VaultError> {
            Ok(())
        }
        async fn exists(&self, _id: &str) -> Result<bool, VaultError> {
            Ok(false)
        }
        fn as_presence_capable(&self) -> Option<&dyn PresenceCapableBackend> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl PresenceCapableBackend for MockSigningBackend {
        async fn get_capabilities(&self) -> Result<BackendCapabilities, VaultError> {
            match &self.capabilities {
                MockCapabilitiesResponse::BlockSign(_) => Ok(BackendCapabilities {
                    presence_per_use: true,
                    presence_enforced_operations: Some(vec![PresenceOperation::Sign]),
                }),
                MockCapabilitiesResponse::Report(caps) => Ok(caps.clone()),
                MockCapabilitiesResponse::ProbeError => Err(VaultError::Filesystem {
                    message: "simulated capability probe failure".to_string(),
                    path: "/dev/mock-hardware".to_string(),
                    permission: "read".to_string(),
                    code: None,
                }),
            }
        }
    }

    #[async_trait::async_trait]
    impl SigningBackend for MockSigningBackend {
        async fn generate_signing_key(
            &self,
            _id: &str,
            _algorithm: SigningAlgorithm,
        ) -> Result<(), VaultError> {
            Ok(())
        }
        async fn get_public_key(
            &self,
            id: &str,
        ) -> Result<crate::types::SigningPublicKey, VaultError> {
            use vaultkeeper_custody::signing::ml_dsa;
            let key = ml_dsa::verifying_key(&mock_signing_key(id));
            Ok(crate::types::SigningPublicKey {
                public_key_pem: ml_dsa::public_key_to_pem(&key)?,
                algorithm: SigningAlgorithm::MlDsa87,
                kid: ml_dsa::kid_for_verifying_key(&key),
            })
        }

        async fn sign_for_key(
            &self,
            id: &str,
            kid: &str,
            algorithm: SigningAlgorithm,
            input: &[u8],
        ) -> Result<crate::backend::CustodyOutcome<Vec<u8>>, VaultError> {
            use vaultkeeper_custody::signing::ml_dsa;
            let key = mock_signing_key(id);
            assert_eq!(
                kid,
                ml_dsa::kid_for_verifying_key(&ml_dsa::verifying_key(&key))
            );
            assert_eq!(algorithm, SigningAlgorithm::MlDsa87);
            let MockCapabilitiesResponse::BlockSign(blocked) = &self.capabilities else {
                panic!("this instance only tests lease issuance and redemption");
            };
            blocked.entered.notify_one();
            blocked.resume.notified().await;
            Ok(crate::backend::CustodyOutcome::new(ml_dsa::sign(
                &key, input,
            )))
        }
    }

    async fn init_vault(host: &TestHost) -> VaultKeeper {
        VaultKeeper::init(
            host,
            Some(VaultKeeperOptions {
                config: None,
                skip_doctor: true,
            }),
        )
        .await
        .expect("vault init")
    }

    /// A peer can revoke named-key, JTI or vault-key authority while custody is
    /// waiting. Expiry is inclusive even when admission spent the last use.
    #[tokio::test]
    async fn signing_withholds_results_when_authority_ends_during_custody() {
        for end in ["key-generation", "jti", "vault-key", "expiry"] {
            let host = TestHost::new(false);
            let mut vault = init_vault(&host).await;
            let mut peer = init_vault(&host).await;
            let blocked = std::sync::Arc::new(BlockedSign::default());
            let signer = SigningKeeper::new(
                Box::new(MockSigningBackend {
                    capabilities: MockCapabilitiesResponse::BlockSign(blocked.clone()),
                }),
                SigningAudit::default(),
            );
            let mut options = base_options(false, false);
            options.use_limit = Some(1);
            if end == "expiry" {
                options.ttl_seconds = 2;
            }
            let lease = vault
                .mint_signing_lease(&host, &signer, &options)
                .await
                .unwrap();
            let claims =
                decrypt_token(&vault.key_manager().get_current_key().unwrap().key, &lease).unwrap();
            let (handle, _) = vault.redeem_signing_lease(&host, &lease).await.unwrap();
            let attempt = async {
                tokio::join!(
                    vault.sign_with_handle(&host, &signer, &handle, b"release", false),
                    async {
                        blocked.entered.notified().await;
                        match end {
                            "key-generation" => {
                                peer.revoke_lease_key(&host, &claims.sub).await.unwrap()
                            }
                            "jti" => peer
                                .revoke_lease_jti(&host, &claims.jti, claims.exp)
                                .await
                                .unwrap(),
                            "vault-key" => peer.revoke_key(&host).await.unwrap(),
                            "expiry" => {
                                while peer.handle_table.expiry_time() < claims.exp {
                                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                                }
                            }
                            _ => unreachable!(),
                        }
                        blocked.resume.notify_one();
                    }
                )
                .0
            };
            let error = tokio::time::timeout(std::time::Duration::from_secs(8), attempt)
                .await
                .expect("custody and the competing operation must both complete")
                .unwrap_err();
            assert!(
                match end {
                    "expiry" => matches!(error, VaultError::TokenExpired { .. }),
                    "vault-key" => matches!(error, VaultError::KeyRevoked { .. }),
                    _ => matches!(error, VaultError::TokenRevoked { .. }),
                },
                "{end}: {error:?}"
            );
        }
    }

    /// Presence capability does not allow the keeper to release a signature
    /// if the specific backend call returned no observation of a fresh action.
    #[tokio::test]
    async fn signing_withholds_a_signature_without_required_presence_evidence() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let blocked = std::sync::Arc::new(BlockedSign::default());
        blocked.resume.notify_one();
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::BlockSign(blocked.clone()),
            }),
            SigningAudit::default(),
        );
        let lease = vault
            .mint_signing_lease(&host, &signer, &base_options(false, false))
            .await
            .unwrap();
        let (handle, _) = vault.redeem_signing_lease(&host, &lease).await.unwrap();
        let error = vault
            .sign_with_handle(&host, &signer, &handle, b"release", true)
            .await
            .unwrap_err();
        assert!(matches!(error, VaultError::NotCapable { ref message, .. }
            if message.contains("no fresh presence evidence")));
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            blocked.entered.notified(),
        )
        .await
        .unwrap();
    }

    /// Authorization and issuance share the authenticated key cache while the
    /// store is unchanged, including the lease-revocation data in that file.
    #[tokio::test]
    async fn persisted_token_operations_do_not_reread_unchanged_key_state() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let reads = host.key_state_reads.load(Ordering::SeqCst);
        let stats = host.key_state_stats.load(Ordering::SeqCst);
        let lease = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .unwrap();
        vault.redeem_signing_lease(&host, &lease).await.unwrap();
        assert_eq!(host.key_state_reads.load(Ordering::SeqCst), reads);
        assert_eq!(host.key_state_stats.load(Ordering::SeqCst), stats + 2);
    }

    /// A key change that was published but whose lock could not be released
    /// reports the release failure, and the instance has already adopted the
    /// published keys: it must not keep minting with the key it revoked.
    #[tokio::test]
    async fn key_change_is_adopted_even_when_releasing_the_lock_fails() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let revoked = vault.key_manager().get_current_key().unwrap().id.clone();

        host.fail_lock_delete.store(true, Ordering::SeqCst);
        let err = vault.revoke_key(&host).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { permission, message, .. }
                if permission == "lock" && message.contains("was saved")),
            "{err:?}"
        );

        let persisted = crate::keys::load_key_state(&host).await.unwrap().unwrap();
        assert_ne!(persisted.current.id, revoked);
        assert_eq!(
            vault.key_manager().get_current_key().unwrap().id,
            persisted.current.id
        );
    }

    fn grace_days_config(grace_period_days: u32) -> VaultConfig {
        let mut cfg = crate::config::default_config();
        cfg.key_rotation.grace_period_days = grace_period_days;
        cfg
    }

    /// The largest accepted grace period (spec 001 L8) rotates a persisted
    /// store, and the store it writes loads again with the previous key
    /// still in grace.
    #[tokio::test]
    async fn rotate_key_with_max_grace_period_writes_a_loadable_store() {
        let host = TestHost::new(false);
        let cfg =
            serde_json::to_vec(&grace_days_config(crate::config::MAX_GRACE_PERIOD_DAYS)).unwrap();
        host.files
            .lock()
            .unwrap()
            .insert(host.config_dir.join("config.json"), cfg);
        let mut vault = init_vault(&host).await;
        let before = vault.key_manager().get_current_key().unwrap().id.clone();

        vault.rotate_key(&host).await.unwrap();

        let persisted = crate::keys::load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(
            persisted.previous.as_ref().map(|k| k.id.as_str()),
            Some(before.as_str())
        );
    }

    /// A supplied config skips `validate_config`; a grace period past the
    /// bound must still be refused before the keys change.
    #[tokio::test]
    async fn rotate_key_refuses_grace_period_above_the_bound() {
        let host = TestHost::new(false);
        let mut vault = VaultKeeper::init(
            &host,
            Some(VaultKeeperOptions {
                config: Some(grace_days_config(crate::config::MAX_GRACE_PERIOD_DAYS + 1)),
                skip_doctor: true,
            }),
        )
        .await
        .unwrap();
        let before = vault.key_manager().get_current_key().unwrap().id.clone();

        let err = vault.rotate_key(&host).await.unwrap_err();
        assert!(
            err.to_string().contains(
                "gracePeriodDays must be a positive, finite number no greater than 100000000"
            ),
            "{err}"
        );
        assert_eq!(vault.key_manager().get_current_key().unwrap().id, before);
        assert!(vault.key_manager.get_previous_key().is_none());
    }

    /// A persisted store is never opened with a grace period past the bound:
    /// the on-disk config is rejected at load.
    #[tokio::test]
    async fn init_rejects_on_disk_grace_period_above_the_bound() {
        let host = TestHost::new(false);
        let cfg = serde_json::to_vec(&grace_days_config(crate::config::MAX_GRACE_PERIOD_DAYS + 1))
            .unwrap();
        host.files
            .lock()
            .unwrap()
            .insert(host.config_dir.join("config.json"), cfg);
        let Err(err) = VaultKeeper::init(
            &host,
            Some(VaultKeeperOptions {
                config: None,
                skip_doctor: true,
            }),
        )
        .await
        else {
            panic!("init must reject the config");
        };
        assert!(
            err.to_string().contains("no greater than 100000000"),
            "{err}"
        );
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&host.config_dir.join("keys.enc"))
        );
    }

    /// The signing-key name every [`base_options`] call resolves to.
    const RELEASE_SIGNER_KEY_NAME: &str = "release-signer";

    fn base_options(
        interactive: bool,
        require_presence_at_mint: bool,
    ) -> MintLeaseOptions<'static> {
        // Leaked deliberately: a single, tiny, process-lifetime allocation
        // per call is an acceptable cost in test code to get a genuine
        // `&'static EntrySource` (the real caller, `session mint`, borrows
        // one from its own already-loaded `ProfileEntry`, which these mock
        // options have no equivalent long-lived owner for).
        let source: &'static crate::profile::EntrySource = Box::leak(Box::new(
            crate::profile::EntrySource::SigningKey(RELEASE_SIGNER_KEY_NAME.to_string()),
        ));
        MintLeaseOptions {
            profile_name: "github-mcp",
            entry_name: "VK_SIGNING_LEASE",
            source,
            materialize: crate::profile::MaterializeMode::Lease,
            ttl_seconds: crate::profile::SIGNING_LEASE_DEFAULT_TTL_SECONDS,
            trust_tier: TrustTier::Dev,
            use_limit: None,
            require_presence_at_mint,
            interactive,
        }
    }

    // --- AC1: no Sign presence -> NotCapable, never a fabricated pres ---
    //
    // Both AC1 tests use `interactive: false` deliberately: a capability-
    // absent backend still has an interactive host-approval fallback (see
    // the presence-mechanism tests below and the decline test), so isolating
    // "the backend itself cannot prove Sign presence" from "and the host
    // declined/approved when asked" requires ruling out that fallback here.

    #[tokio::test]
    async fn backend_with_no_sign_presence_fails_with_not_capable() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("must refuse without a proven presence mechanism");

        assert!(
            matches!(err, VaultError::NotCapable { .. }),
            "expected NotCapable, got {err:?}"
        );
    }

    #[tokio::test]
    async fn backend_that_enforces_only_other_operations_fails_with_not_capable() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities {
                    presence_per_use: true,
                    presence_enforced_operations: Some(vec![PresenceOperation::Read]),
                }),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("Read-only presence coverage must not satisfy Sign");

        assert!(matches!(err, VaultError::NotCapable { .. }));
    }

    // --- AC2: pres.method reflects the mechanism actually used ---

    #[tokio::test]
    async fn a_signing_capability_probe_cannot_prove_presence_at_mint() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities {
                    presence_per_use: true,
                    presence_enforced_operations: None,
                }),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, true);

        let error = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("a capability report cannot prove a fresh action at mint");
        assert!(matches!(error, VaultError::NotCapable { ref message, .. }
            if message.contains("fresh presence evidence")));
        assert_eq!(host.prompt_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pres_method_is_host_approval_when_the_backend_is_incapable_but_host_approves() {
        let host = TestHost::new(true);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, true);

        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("host approval must satisfy presence");
        let key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&key.key, &jwe).unwrap();

        let pres = claims
            .pres
            .expect("presence-required lease must carry pres");
        assert_eq!(pres.method, "host-approval");
        assert_eq!(host.prompt_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn no_presence_required_mints_with_no_pres_and_no_prompt() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, false);

        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("presence-not-required entry must mint unattended");
        let key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&key.key, &jwe).unwrap();

        assert!(claims.pres.is_none());
        assert_eq!(host.prompt_calls.load(Ordering::SeqCst), 0);
    }

    // --- Non-interactive fail-closed rule ---

    #[tokio::test]
    async fn non_interactive_invocation_fails_closed_without_ever_calling_prompt_approval() {
        let host = TestHost::new(true); // would approve if ever asked
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("non-interactive + presence-required must fail closed");

        match err {
            VaultError::NotCapable { message, .. } => {
                assert!(message.contains("github-mcp"), "{message}");
                assert!(message.contains("VK_SIGNING_LEASE"), "{message}");
                assert!(message.contains("non-interactive"), "{message}");
                assert!(message.contains("unattended restart"), "{message}");
            }
            other => panic!("expected NotCapable, got {other:?}"),
        }
        assert_eq!(
            host.prompt_calls.load(Ordering::SeqCst),
            0,
            "prompt_approval must never be called when non-interactive"
        );
    }

    // Probe faults propagate without triggering the host-approval path.

    #[tokio::test]
    async fn a_capability_probe_failure_propagates_without_ever_prompting() {
        let host = TestHost::new(true); // would approve if ever asked
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::ProbeError,
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("a probe failure must propagate, not silently downgrade to a prompt");

        assert!(
            matches!(err, VaultError::Filesystem { .. }),
            "expected the probe's own Filesystem error to propagate, got {err:?}"
        );
        assert_eq!(
            host.prompt_calls.load(Ordering::SeqCst),
            0,
            "a probe failure must never fall through to the host-approval prompt"
        );
    }

    #[tokio::test]
    async fn a_capability_probe_failure_propagates_even_when_non_interactive() {
        let host = TestHost::new(true);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::ProbeError,
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err(
                "a probe failure must propagate rather than being swallowed into the fixed \
                 non-interactive message",
            );

        assert!(
            matches!(err, VaultError::Filesystem { .. }),
            "expected the probe's own Filesystem error, not the fixed non-interactive \
             NotCapable message, got {err:?}"
        );
        assert_eq!(host.prompt_calls.load(Ordering::SeqCst), 0);
    }

    // --- An explicit host decline surfaces PresenceDeclined, distinct from
    // --- the NotCapable that got us to the prompt in the first place ---

    #[tokio::test]
    async fn host_decline_surfaces_presence_declined_not_not_capable() {
        let host = TestHost::new(false); // canned prompt_approval answer: decline
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, true);

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("an explicit decline must refuse the mint");

        assert!(
            matches!(err, VaultError::PresenceDeclined { .. }),
            "expected PresenceDeclined, got {err:?}"
        );
        assert_eq!(
            host.prompt_calls.load(Ordering::SeqCst),
            1,
            "prompt_approval must have been asked exactly once"
        );
    }

    // --- AC3: exp derived from ttlSeconds (default + hard cap), kgen matches
    // --- the current key generation ---

    #[tokio::test]
    async fn exp_defaults_to_the_eight_hour_ttl() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, false);

        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .unwrap();
        let key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&key.key, &jwe).unwrap();

        assert_eq!(
            claims.exp - claims.iat,
            crate::profile::SIGNING_LEASE_DEFAULT_TTL_SECONDS
        );
    }

    #[tokio::test]
    async fn a_requested_ttl_above_the_hard_cap_is_capped_not_rejected() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let mut options = base_options(true, false);
        options.ttl_seconds = crate::profile::SIGNING_LEASE_MAX_TTL_SECONDS + 1_000_000;

        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must cap rather than reject an over-cap ttl");
        let key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&key.key, &jwe).unwrap();

        assert_eq!(
            claims.exp - claims.iat,
            crate::profile::SIGNING_LEASE_MAX_TTL_SECONDS
        );
    }

    #[tokio::test]
    async fn kgen_equals_the_current_key_generation_at_mint() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, false);

        let first_jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .unwrap();
        let key = vault.key_manager().get_current_key().unwrap();
        let first_claims = decrypt_token(&key.key, &first_jwe).unwrap();
        assert_eq!(first_claims.kgen, Some(0));

        vault
            .revoke_lease_key(&host, RELEASE_SIGNER_KEY_NAME)
            .await
            .expect("revoke_lease_key must persist");

        let second_jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .unwrap();
        let key = vault.key_manager().get_current_key().unwrap();
        let second_claims = decrypt_token(&key.key, &second_jwe).unwrap();
        assert_eq!(
            second_claims.kgen,
            Some(1),
            "kgen must reflect the post-revoke generation"
        );
    }

    // --- Claims shape sanity: no val, kty is SigningKey, ref is the
    // --- namespaced backend id (review anchor, not a formal AC) ---

    #[tokio::test]
    async fn minted_lease_carries_no_val_and_is_kty_signing_key() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(true, false);

        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .unwrap();
        let key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&key.key, &jwe).unwrap();

        assert!(claims.val.is_none());
        assert_eq!(claims.kty, Some(ClaimsKind::SigningKey));
        assert_eq!(claims.sub, "release-signer");
        assert_eq!(claims.reference, "signing-key:release-signer");
        assert_eq!(
            claims.kid,
            Some(mock_signing_kid("signing-key:release-signer"))
        );
    }

    // --- Mintable-policy guardrail: core refuses a non-SigningKey source or
    // --- non-lease materialization itself, rather than trusting a caller's
    // --- own pre-filtering (issue #299) ---

    #[tokio::test]
    async fn refuses_a_secret_backed_source_even_if_the_caller_failed_to_pre_filter() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let source = crate::profile::EntrySource::Secret("github-pat".to_string());
        let mut options = base_options(true, false);
        options.source = &source;

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("a secret-backed source must never mint a signing-key lease");

        assert!(
            matches!(err, VaultError::ConfigValidation { .. }),
            "expected a typed ConfigValidation refusal, got {err:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_non_lease_materialization_even_if_the_caller_failed_to_pre_filter() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let mut options = base_options(true, false);
        options.materialize = crate::profile::MaterializeMode::Secret;

        let err = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect_err("a non-lease materialize mode must never mint a signing-key lease");

        assert!(
            matches!(err, VaultError::ConfigValidation { .. }),
            "expected a typed ConfigValidation refusal, got {err:?}"
        );
    }

    // --- issue #300: redeem_signing_lease — the read side of the lease ---

    /// Decrypt `jwe` with `vault`'s current key, purely to pull `jti`/`exp`
    /// out for revocation-store setup in the tests below — mirrors what
    /// `redeem_signing_lease` itself does internally, but these tests need
    /// the claims *before* redeeming to set up jti/key revocation.
    fn peek_claims(vault: &VaultKeeper, jwe: &str) -> VaultClaims {
        decrypt_token(&vault.key_manager().get_current_key().unwrap().key, jwe).unwrap()
    }

    /// A previously issued lease cannot carry unverified probe evidence into
    /// the governed signing path, even when its JWE is otherwise authentic.
    #[tokio::test]
    async fn redeem_refuses_legacy_backend_touch_claim() {
        let host = TestHost::new(true);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let lease = vault
            .mint_signing_lease(&host, &signer, &base_options(true, true))
            .await
            .unwrap();
        let mut claims = peek_claims(&vault, &lease);
        claims.pres.as_mut().unwrap().method = "backend-touch".into();
        let key = vault.key_manager().get_current_key().unwrap();
        let legacy = create_token(
            &key.key,
            &claims,
            &CreateTokenOptions {
                kid: Some(key.id.clone()),
            },
        )
        .unwrap();
        let error = vault
            .redeem_signing_lease(&host, &legacy)
            .await
            .unwrap_err();
        assert!(
            matches!(error, VaultError::AuthorizationDenied { ref message }
            if message.contains("capability probe") && message.contains("Issue a new signing lease"))
        );
    }

    /// An authenticated secret token without a value is rejected by validation.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn native_token_without_value_is_rejected() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let token = vault
            .setup(
                &host,
                "test",
                "value",
                Some(&SetupOptions {
                    skip_trust: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        let mut claims = peek_claims(&vault, &token);
        claims.val = None;
        let key = vault.key_manager().get_current_key().unwrap();
        let malformed = create_token(
            &key.key,
            &claims,
            &CreateTokenOptions {
                kid: Some(key.id.clone()),
            },
        )
        .unwrap();
        let result = vault
            .authorize_native_token(&host, &malformed, "SECRET")
            .await;
        assert!(
            matches!(result, Err(VaultError::Other(ref message)) if message == "Invalid token: val must not be empty")
        );
    }

    /// Happy path: a validly issued lease redeems into a signing handle whose
    /// claims match what was issued, and the handle is independently
    /// usable by the keeper for exactly one attempt.
    #[tokio::test]
    async fn redeem_signing_lease_returns_a_working_handle_for_a_valid_lease() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");

        let (handle, _response) = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect("a fresh, unrevoked, unexpired lease must redeem");

        let admitted = vault.handle_table.take_signing(&handle).unwrap();
        assert_eq!(
            admitted.claims.kid.as_deref(),
            Some(mock_signing_kid("signing-key:release-signer").as_str())
        );
        assert_eq!(admitted.claims.reference, "signing-key:release-signer");
        assert!(vault.handle_table.take_signing(&handle).is_err());
    }

    /// AC1: an expired lease is refused with a typed expired error, no
    /// panic. `ttl_seconds: 0` issues a lease whose `exp` equals its own
    /// `iat` (`now`) — `validate_claims`'s expiry check is `now >= exp`
    /// (inclusive), so this is already-expired the instant it is issued,
    /// with no need to sleep in the test.
    #[tokio::test]
    async fn redeem_signing_lease_rejects_an_expired_lease() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let mut options = base_options(false, false);
        options.ttl_seconds = 0;
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed even for a zero-ttl lease");

        let err = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect_err("an already-expired lease must not redeem");

        assert!(
            matches!(err, VaultError::TokenExpired { .. }),
            "expected TokenExpired, got {err:?}"
        );
    }

    /// AC2: a lease whose `use` budget is spent is refused with a typed
    /// exhausted error, no panic — the second redemption of a
    /// `use_limit: Some(1)` lease is refused even though the lease itself
    /// has not expired and was never explicitly revoked.
    ///
    /// Accepts either [`VaultError::UsageLimitExceeded`] or
    /// [`VaultError::TokenRevoked`], matching the existing secret-token
    /// convention (`authorize_enforces_use_limit` in
    /// `crates/vaultkeeper-core/tests/unit_tests.rs`): `validate_claims`
    /// (shared by both `authorize()` and `redeem_signing_lease()`) checks
    /// the process-global JWE blocklist before the usage-limit count, and
    /// the *first* redemption's own `record_usage`/`block_token` call
    /// already blocks this exact `jti` the moment its budget is reached — so
    /// the second call observes the blocklist hit first. Either error is the
    /// same "exhausted" axis from the caller's perspective; neither is a
    /// panic.
    #[tokio::test]
    async fn redeem_signing_lease_rejects_an_exhausted_lease() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let mut options = base_options(false, false);
        options.use_limit = Some(1);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");

        vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect("the first redemption within the use budget must succeed");

        let err = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect_err("a second redemption past the use_limit must be refused");

        assert!(
            matches!(err, VaultError::UsageLimitExceeded { .. })
                || matches!(err, VaultError::TokenRevoked { .. }),
            "expected UsageLimitExceeded or TokenRevoked, got {err:?}"
        );
    }

    /// AC3: a lease whose `jti` is on the revocation store's jti axis is
    /// refused with a typed revoked error, no panic.
    #[tokio::test]
    async fn redeem_signing_lease_rejects_a_jti_revoked_lease() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");
        let claims = peek_claims(&vault, &jwe);

        vault
            .revoke_lease_jti(&host, &claims.jti, claims.exp)
            .await
            .expect("revoke_lease_jti must persist");

        let err = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect_err("a jti-revoked lease must not redeem");

        // `TokenRevoked` carries no structured axis field (just a free-text
        // `message`), so a substring match against `validate_lease_revocation`'s
        // jti-axis message is the strongest available proof this failed on
        // the jti axis specifically, not the key-generation axis.
        assert!(
            matches!(err, VaultError::TokenRevoked { ref message, .. } if message.contains("(jti)")),
            "expected TokenRevoked with a jti-axis message, got {err:?}"
        );
    }

    /// AC4: a lease issued under a generation the revocation store's
    /// `key_generations` axis has since superseded (`kgen` below the
    /// current minimum for the key) is refused with a typed revoked error,
    /// no panic.
    #[tokio::test]
    async fn redeem_signing_lease_rejects_a_generation_revoked_lease() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed at generation 0");

        vault
            .revoke_lease_key(&host, RELEASE_SIGNER_KEY_NAME)
            .await
            .expect("revoke_lease_key must persist");

        let err = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect_err("a lease issued below the current key generation must not redeem");

        // `TokenRevoked` carries no structured axis field (just a free-text
        // `message`), so a substring match against `validate_lease_revocation`'s
        // key-generation-axis message is the strongest available proof this
        // failed on the key-generation axis specifically, not the jti axis.
        assert!(
            matches!(err, VaultError::TokenRevoked { ref message, .. } if message.contains("is below the current minimum generation")),
            "expected TokenRevoked with a key-generation-axis message, got {err:?}"
        );
    }

    /// AC5: an ordinary secret token presented to `redeem_signing_lease`
    /// produces a distinct typed wrong-kind error, no panic — it does not
    /// fall through to the expiry/usage/revocation checks (which secret
    /// claims cannot satisfy the shape of, e.g. no `kgen`) and does not get
    /// silently installed as a broken handle.
    #[tokio::test]
    async fn redeem_signing_lease_rejects_a_secret_token_wrong_kind() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;

        let secret_token = vault
            .setup(
                &host,
                "my-secret",
                "s3cret-value",
                Some(&SetupOptions {
                    skip_trust: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .expect("setup must mint a secret token");

        let err = vault
            .redeem_signing_lease(&host, &secret_token)
            .await
            .expect_err("a secret token must not redeem as a signing lease");

        assert!(
            matches!(err, VaultError::AuthorizationDenied { .. }),
            "expected AuthorizationDenied, got {err:?}"
        );
    }

    /// AC5 (vice versa): a signing-key lease presented to `authorize()` —
    /// the ordinary secret-redemption entry point — is refused the same way,
    /// rather than being silently stored as a secret handle with no secret
    /// (the pre-#300 behavior this closes: see `authorize`'s doc comment).
    #[tokio::test]
    async fn authorize_rejects_a_signing_lease_wrong_kind() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");

        let err = vault
            .authorize(&host, &jwe)
            .await
            .expect_err("a signing-key lease must not authorize as a secret token");

        assert!(
            matches!(err, VaultError::AuthorizationDenied { .. }),
            "expected AuthorizationDenied, got {err:?}"
        );
    }

    /// AC6: `exp`/`use` are accounted exactly once, by the handle table's
    /// single `jti`-keyed counter — the same counter `authorize()` shares
    /// for secret tokens. Redeeming a `use_limit: Some(2)` lease twice
    /// succeeds (each redemption installs its own independent handle, both
    /// still resolvable), and a third redemption of the very same lease is
    /// refused — proving there is no second, independently-tracked counter
    /// that a redemption could exhaust without the handle table observing
    /// it (or vice versa).
    #[tokio::test]
    async fn redeeming_a_lease_repeatedly_is_accounted_once_by_the_handle_table() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let mut options = base_options(false, false);
        options.use_limit = Some(2);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");

        let (handle_one, _) = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect("redemption 1 of 2 must succeed");
        let (handle_two, _) = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect("redemption 2 of 2 must succeed");

        // Both previously-issued handles remain independently resolvable —
        // exhausting the lease's redemption budget does not retroactively
        // evict handles already installed from it.
        vault
            .handle_table
            .take_signing(&handle_one)
            .expect("handle from redemption 1 must still resolve");
        vault
            .handle_table
            .take_signing(&handle_two)
            .expect("handle from redemption 2 must still resolve");

        let err = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect_err("a third redemption past the use_limit of 2 must be refused");
        // See `redeem_signing_lease_rejects_an_exhausted_lease` for why
        // either error is accepted here.
        assert!(
            matches!(err, VaultError::UsageLimitExceeded { .. })
                || matches!(err, VaultError::TokenRevoked { .. }),
            "expected UsageLimitExceeded or TokenRevoked, got {err:?}"
        );
    }

    /// A redeemed signing handle carries its authenticated lease deadline.
    #[tokio::test]
    async fn redeem_signing_lease_requires_a_finite_expiry() {
        let host = TestHost::new(false);
        let mut vault = init_vault(&host).await;
        let signer = SigningKeeper::new(
            Box::new(MockSigningBackend {
                capabilities: MockCapabilitiesResponse::Report(BackendCapabilities::none()),
            }),
            SigningAudit::default(),
        );
        let options = base_options(false, false);
        let jwe = vault
            .mint_signing_lease(&host, &signer, &options)
            .await
            .expect("mint must succeed");
        let (handle, _) = vault
            .redeem_signing_lease(&host, &jwe)
            .await
            .expect("a valid lease must redeem to a finite-expiry handle");
        let claims =
            decrypt_token(&vault.key_manager().get_current_key().unwrap().key, &jwe).unwrap();
        let admitted = vault.handle_table.take_signing(&handle).unwrap();
        assert_eq!(admitted.claims.exp, claims.exp);
    }
}
