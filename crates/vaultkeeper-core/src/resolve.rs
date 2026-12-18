//! Profile resolution planner and materialization engine (issue #278).
//!
//! Turns a [`LoadedProfile`] (see [`crate::profile::loader`]) into a resolved
//! environment map, dispatching each entry to the right materialization
//! path:
//!
//! - `materialize: "secret"` obtains the real value from the keeper after
//!   it has recorded an allow and a release.
//! - `materialize: "lease"` hands the retrieved secret and resolved policy
//!   to [`VaultKeeper::mint_secret_token`], the same issuing path used by
//!   [`VaultKeeper::setup`]. The vault checks persisted keys at that point,
//!   after presence enforcement and retrieval. The front end supplies any
//!   executable verification as one-time evidence for profile resolution.
//!   Dev-tier leases use the `"dev"` sentinel.
//!
//! This is core delivery logic over an audited custody boundary:
//!
//! - **Keeper-owned custody.** [`ResolveOptions`] accepts a [`Keeper`], which
//!   exposes only governed reads and the backend identifier needed for claims.
//! - **All-or-nothing failure semantics.** [`resolve_profile`] resolves every
//!   entry into a scratch buffer first, and only builds the returned
//!   [`ResolvedEnv`] once every entry has succeeded. Any single entry's
//!   failure returns that error immediately — no partial map is ever
//!   returned, and the scratch buffer's already-resolved values are
//!   zeroized as it drops on the error path (each held in a
//!   [`zeroize::Zeroizing`] wrapper), so a failed entry cannot leave another
//!   entry's secret sitting resolved in memory or observable to a caller.
//! - **Does not spawn.** `resolve_profile` never touches
//!   [`HostPlatform::exec`]. The host supplies key-state I/O for minting.
//!   Process launch belongs to the caller.
//!
//! A `materialize: "lease"` entry backed by a `signingKey` source (a session
//! signing lease) is not yet implemented — see the epic
//! (issue #276)'s "session mint, presence-at-mint... (to be filed)" work
//! item — and is refused with [`VaultError::MaterializeModeUnsupported`],
//! naming both the entry and its `signingKey` source, rather than silently
//! no-oping or minting an incomplete claims shape.
//!
//! A `materialize: "lease"` entry with `requirePresenceAtMint: true` on a
//! `secret` source is refused the same way. The resolver has no host approval
//! policy for secret-backed leases, so it cannot issue one with that guarantee.
//!
//! For `requirePresencePerUse`, the keeper checks the backend's read capability
//! before retrieval and the same operation's evidence before release.
//!
//! Elevated-trust secret and lease entries require caller-supplied verified
//! identity at least as strong as their minimum, before backend retrieval.
//! Lease claims bind that identity's hash; Dev-tier leases use `"dev"`.
//!
//! A `materialize: "lease"` entry's `exp` computation ([`mint_secret_lease`])
//! is deliberately overflow-safe: `ttl_seconds` is capped at
//! [`LEASE_TTL_MAX_SECONDS`] and the vault adds it to the issue time with `saturating_add`,
//! so neither an adversarial/malformed profile's huge `ttlSeconds` nor the
//! (never-`0`) defensive fallback ([`DEFENSIVE_DEFAULT_TTL_SECONDS`]) can
//! panic or mint an already-expired lease. The #277 loader itself now
//! rejects an explicit `ttlSeconds: 0` at load time; the resolver's fallback
//! is defense in depth for a `ProfileEntry` built by some other path.

use std::collections::HashMap;

use zeroize::Zeroizing;

use vaultkeeper_keeper::{AuditSink, Keeper};

use crate::backend::HostPlatform;
use crate::errors::VaultError;
use crate::identity::IdentityInfo;
use crate::profile::loader::{EntrySource, LoadedProfile, ProfileEntry};
use crate::profile::types::MaterializeMode;
use crate::types::TrustTier;
use crate::vault::{SecretTokenOptions, VaultKeeper};

/// A resolved environment: env-var name → resolved string value (either the
/// real secret, for `materialize: "secret"`, or a compact JWE lease string,
/// for `materialize: "lease"`).
pub type ResolvedEnv = HashMap<String, String>;

/// The dependencies [`resolve_profile`] needs to materialize a profile's
/// entries.
///
/// ```compile_fail
/// use vaultkeeper_core::ResolveOptions;
/// use vaultkeeper_keeper::AuditSink;
/// async fn bypass<A: AuditSink>(options: ResolveOptions<'_, A>) {
///     options.keeper.retrieve("secret").await.unwrap();
/// }
/// ```
pub struct ResolveOptions<'a, A> {
    /// Keeper bound to the active backend and the embedder's audit sink.
    pub keeper: &'a Keeper<A>,
    /// The open vault that owns issuance and checks key state for each lease.
    pub vault: &'a mut VaultKeeper,
    /// The vault's host, using the same configuration directory as at open.
    /// Sealed issuance uses this host to check persisted token keys.
    pub host: &'a dyn HostPlatform,
    /// Evidence obtained by the caller for the executable receiving the
    /// environment. The resolver does not perform verification itself: it
    /// relies on the caller to supply authentic, applicable evidence. Raw
    /// secrets and leases requiring Sigstore or TOFU are refused before
    /// retrieval unless the identity is verified and meets the required tier.
    /// Its hash binds elevated leases; Dev leases use the `"dev"` sentinel.
    pub executable_identity: Option<IdentityInfo>,
}

/// Resolve every entry of a loaded profile into a single environment map.
///
/// See the module docs for the all-or-nothing failure semantics and the
/// mint-path reuse rationale.
///
/// # Errors
/// Returns the first entry's resolution failure (in profile entry order).
/// On any error, no environment map is returned and no other entry's
/// resolved value is observable to the caller.
pub async fn resolve_profile<A: AuditSink>(
    profile: &LoadedProfile,
    opts: &mut ResolveOptions<'_, A>,
) -> Result<ResolvedEnv, VaultError> {
    // A scratch buffer, not the final return value: each already-resolved
    // entry's value is held in a `Zeroizing` wrapper so that if a later
    // entry fails, the early `?` return drops `resolved` here — zeroizing
    // every value already resolved — before any of it is observable to the
    // caller. Only once every entry succeeds does the successful `Ok` arm
    // below convert this into the returned `ResolvedEnv`.
    let mut resolved: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(profile.entries.len());

    for (name, entry) in &profile.entries {
        let value = resolve_entry(name, entry, opts).await?;
        resolved.push((name.clone(), Zeroizing::new(value)));
    }

    Ok(resolved
        .into_iter()
        .map(|mut name_value| {
            let value = std::mem::take(&mut *name_value.1);
            (name_value.0, value)
        })
        .collect())
}

/// Resolve a single entry to its materialized string value.
async fn resolve_entry<A: AuditSink>(
    name: &str,
    entry: &ProfileEntry,
    opts: &mut ResolveOptions<'_, A>,
) -> Result<String, VaultError> {
    match &entry.source {
        EntrySource::SigningKey(key_name) => {
            // The loader rejects `signingKey` + `materialize: "secret"` at
            // load time (a signing key's private material never leaves the
            // backend), so every signingKey entry that reaches here has
            // `materialize: "lease"` — a session signing lease. That mint
            // path (presence-at-mint, `kty: "signing-key"` claims shape) is
            // a distinct, not-yet-implemented work item (see the module
            // docs), so it is refused explicitly rather than silently
            // producing an incomplete/incorrect claims shape.
            Err(VaultError::MaterializeModeUnsupported {
                message: format!(
                    "Profile entry \"{name}\" (signingKey \"{key_name}\") requests a session \
                     signing lease, which resolve_profile does not yet support — this is a \
                     separate work item tracked by the environment-profiles epic (issue #276)."
                ),
                mode: "signing-key-lease".to_string(),
            })
        }
        EntrySource::Secret(secret_name) => {
            // Secret-backed leases have no presence-at-mint approval policy.
            if entry.materialize == MaterializeMode::Lease && entry.require_presence_at_mint {
                return Err(VaultError::MaterializeModeUnsupported {
                    message: format!(
                        "Profile entry \"{name}\" (secret \"{secret_name}\") requests \
                         requirePresenceAtMint on a materialize: \"lease\" entry, but \
                         secret-backed leases cannot attest presence at mint. Remove \
                         requirePresenceAtMint from this entry to issue without that guarantee."
                    ),
                    mode: "secret-lease-presence-at-mint".to_string(),
                });
            }

            // Enforce the executable-trust policy for raw secrets before
            // touching backend plaintext. `resolve_profile` itself does not
            // verify executables; a non-Dev `minTrust` therefore requires the
            // caller to provide a pre-verified executable identity, exactly as
            // the lease path requires before minting a token with a verified
            // `exe` claim.
            let executable_hash =
                verified_executable_hash_for_entry(name, secret_name, entry, opts)?;

            // Environment values and JWE claims both require text. Borrow it
            // from the keeper's zeroizing value until materializing the entry.
            let secret = opts
                .keeper
                .read_profile_secret(secret_name, entry.require_presence_per_use)
                .await?;
            let value = std::str::from_utf8(secret.as_bytes()).map_err(|_| {
                VaultError::InvalidSecretEncoding {
                    message: format!(
                        "Cannot materialize profile entry {name} because this operation requires UTF-8 text. \
                         Use a UTF-8 secret or store the binary value encoded as text."
                    ),
                }
            })?;
            match entry.materialize {
                MaterializeMode::Secret => Ok(value.to_owned()),
                MaterializeMode::Lease => {
                    mint_secret_lease(secret_name, value, executable_hash, entry, opts).await
                }
            }
        }
    }
}

/// Return the pre-verified executable identity required by an entry's
/// `minTrust` policy, or `None` for Dev-tier entries that need no binding.
fn verified_executable_hash_for_entry<A>(
    name: &str,
    secret_name: &str,
    entry: &ProfileEntry,
    opts: &ResolveOptions<'_, A>,
) -> Result<Option<String>, VaultError> {
    let tier = entry.min_trust.to_trust_tier();
    // Raw secret materialization and lease minting both grant the resolving
    // executable access to backend plaintext. The `exe` claim must not carry
    // the unverified `"dev"` sentinel under a trust tier that claims
    // Sigstore/TOFU verification, and raw secrets must not be returned to an
    // unverified caller under that same policy. `resolve_profile` performs no
    // executable-trust verification itself, so the caller supplies evidence.
    match tier {
        TrustTier::Dev => Ok(None),
        TrustTier::Sigstore | TrustTier::Tofu => match &opts.executable_identity {
            Some(identity)
                if identity.verified
                    && identity.hash.len() == 96
                    && identity
                        .hash
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    && matches!(
                        (tier, identity.trust_tier),
                        (TrustTier::Sigstore, TrustTier::Sigstore)
                            | (TrustTier::Tofu, TrustTier::Sigstore | TrustTier::Tofu)
                    ) =>
            {
                Ok(Some(identity.hash.clone()))
            }
            _ => Err(VaultError::ExecutableTrustRequired {
                message: format!(
                    "Profile entry \"{name}\" (secret \"{secret_name}\") resolves to trust \
                     tier {tier:?}, but resolve_profile was given no sufficiently verified executable identity. \
                     Supply ResolveOptions::executable_identity with sufficient verification \
                     or lower the entry's minTrust to \"unverified\"."
                ),
                reason: crate::errors::ExecutableTrustRequiredReason::MissingChoice,
            }),
        },
    }
}

/// Hard cap (seconds) on the effective TTL a `materialize: "lease"` entry can
/// mint with here, regardless of what `ttlSeconds` requests. The #277 loader
/// does not itself cap a *secret*-backed lease's `ttlSeconds` (unlike a
/// `signingKey`-backed lease — see
/// `crate::profile::loader::SIGNING_LEASE_MAX_TTL_SECONDS`), so a malformed
/// or adversarial profile could otherwise request an astronomically large
/// (even `u64::MAX`) TTL. Capping here, before the `exp` computation, keeps
/// `now + ttl_seconds` (below) comfortably clear of `u64` overflow even
/// without the `saturating_add` — the `saturating_add` is defense in depth,
/// not a substitute for this cap. 30 days.
const LEASE_TTL_MAX_SECONDS: u64 = 30 * 24 * 60 * 60;

// NOTE: the loader now rejects a secret-backed lease requesting more than
// LEASE_TTL_MAX_SECONDS with a typed ConfigValidation error, so the `.min`
// cap below is defense in depth for a ProfileEntry constructed by some other
// path, never a silent rewrite of a loader-accepted profile.

/// Defensive fallback applied only if a `materialize: "lease"` entry somehow
/// reaches this function with no resolved `ttlSeconds` at all. The #277
/// loader always resolves a `Secret` + `Lease` entry's `ttlSeconds` to `Some`
/// (either the profile's explicit value or the config `defaults.ttlMinutes`
/// fallback — see `ProfileEntry::ttl_seconds` and
/// `loader::resolve_ttl_seconds`), so this path should never actually
/// execute against a loader-produced profile. It must never be `0`: a
/// `0`-second TTL would silently mint an already-expired lease. Mirrors the
/// loader's session-signing-lease default TTL
/// (`crate::profile::loader::SIGNING_LEASE_DEFAULT_TTL_SECONDS`, 8h) as a
/// reasonable systemwide default in the absence of any config to fall back
/// to at this call site.
const DEFENSIVE_DEFAULT_TTL_SECONDS: u64 =
    crate::profile::loader::SIGNING_LEASE_DEFAULT_TTL_SECONDS;

/// Issue a secret-backed lease with the entry's resolved policy. The vault
/// selects the key after the entry has retrieved the secret.
async fn mint_secret_lease<A: AuditSink>(
    secret_name: &str,
    value: &str,
    executable_hash: Option<String>,
    entry: &ProfileEntry,
    opts: &mut ResolveOptions<'_, A>,
) -> Result<String, VaultError> {
    let mut ttl_seconds = entry
        .ttl_seconds
        .unwrap_or(DEFENSIVE_DEFAULT_TTL_SECONDS)
        .min(LEASE_TTL_MAX_SECONDS);
    debug_assert_ne!(
        ttl_seconds, 0,
        "ttl_seconds must never be 0 here — the #277 loader now rejects an explicit \
         ttlSeconds: 0 at load time, so reaching 0 here would indicate a ProfileEntry built \
         by some other path"
    );
    // Defense in depth, matching the debug_assert above: a `0` here would
    // mint an already-expired lease in a release build, where the assert is
    // compiled out.
    if ttl_seconds == 0 {
        ttl_seconds = DEFENSIVE_DEFAULT_TTL_SECONDS;
    }

    opts.vault
        .mint_secret_token(
            opts.host,
            SecretTokenOptions {
                name: secret_name,
                value,
                ttl_seconds,
                executable_hash: executable_hash.unwrap_or_else(|| "dev".into()),
                use_limit: entry.use_limit,
                trust_tier: entry.min_trust.to_trust_tier(),
                backend_type: opts.keeper.backend_type().to_string(),
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretValue;
    use crate::backend::{CustodyOutcome, InMemoryBackend, PresenceEvidence, SecretBackend};
    use crate::jwe::decrypt_token;
    use crate::keys::KeyManager;
    use crate::profile::loader::{ProfileDefaults, load_profile_from_str};
    use crate::profile::types::MinTrust;
    use crate::types::TrustTier;
    use crate::vault::{TokenTestHost, VaultKeeperOptions};
    use assert_matches::assert_matches;
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;
    use vaultkeeper_keeper::{AuditRecord, Decision, Outcome};

    /// Acknowledges records and can refuse one at a chosen boundary.
    #[derive(Default)]
    struct TestAudit {
        records: Arc<Mutex<Vec<AuditRecord>>>,
        fail_on: Option<usize>,
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl AuditSink for TestAudit {
        async fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
            let mut records = self.records.lock().unwrap();
            records.push(record.clone());
            if self.fail_on == Some(records.len()) {
                return Err(VaultError::Other("audit unavailable".into()));
            }
            Ok(())
        }
    }

    fn test_keeper(backend: &SpyBackend) -> Keeper<TestAudit> {
        Keeper::new(Box::new(backend.clone()), TestAudit::default())
    }

    fn defaults() -> ProfileDefaults {
        ProfileDefaults {
            ttl_seconds: 3600,
            trust_tier: TrustTier::Dev,
        }
    }

    /// Resolver unit tests use isolated token keys and leave host storage untouched.
    async fn in_memory_vault(host: &dyn HostPlatform) -> VaultKeeper {
        VaultKeeper::init(
            host,
            Some(VaultKeeperOptions {
                config: Some(crate::config::default_config()),
                skip_doctor: true,
            }),
        )
        .await
        .unwrap()
    }

    async fn seeded_backend(entries: &[(&str, &str)]) -> SpyBackend {
        let backend = SpyBackend::new();
        for &(id, value) in entries {
            backend.store(id, &value.into()).await.unwrap();
        }
        backend
    }

    /// Both output modes depend on the release acknowledgement. Failure on
    /// the second entry withholds the first and prevents subsequent reads.
    #[tokio::test]
    async fn failing_release_withholds_the_entire_profile() {
        let host = TokenTestHost::new(false);
        let profile = load_profile_from_str(
            r#"{"version":1,"name":"mixed","entries":{
              "FIRST":{"secret":"one","materialize":"secret"},
              "SECOND":{"secret":"two","materialize":"lease"},
              "THIRD":{"secret":"three","materialize":"secret"}
            }}"#,
            &defaults(),
        )
        .unwrap();
        for (fail_on, expected_reads) in [(1, &[][..]), (4, &["one", "two"][..])] {
            let backend = seeded_backend(&[("one", "v1"), ("two", "v2"), ("three", "v3")]).await;
            let records = Arc::new(Mutex::new(Vec::new()));
            let keeper = Keeper::new(
                Box::new(backend.clone()),
                TestAudit {
                    records: records.clone(),
                    fail_on: Some(fail_on),
                },
            );
            let mut vault = in_memory_vault(&host).await;
            let mut options = ResolveOptions {
                keeper: &keeper,
                host: &host,
                vault: &mut vault,
                executable_identity: None,
            };
            let error = resolve_profile(&profile, &mut options)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("audit")
                    && error.contains("nothing was released")
                    && error.contains("retry")
            );
            assert_eq!(backend.retrieve_calls(), expected_reads);
            let records = records.lock().unwrap();
            assert_eq!(records.len(), fail_on);
            assert_eq!(records[0].decision, Decision::Allow);
            if fail_on == 4 {
                assert_eq!(records[1].outcome, Outcome::Released);
                assert_eq!(records[2].outcome, Outcome::Decision);
                assert_eq!(records[3].outcome, Outcome::Released);
                assert_eq!(records[2].request_digest, records[3].request_digest);
            }
        }
    }

    #[tokio::test]
    async fn refuses_binary_secrets_at_the_environment_and_lease_text_boundaries() {
        let backend = SpyBackend::new();
        backend
            .store("binary", &SecretValue::from(vec![0xff]))
            .await
            .unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };
        for mode in ["secret", "lease"] {
            let json = format!(
                r#"{{"version":1,"name":"binary","entries":{{"CREDENTIAL":{{"secret":"binary","materialize":"{mode}"}}}}}}"#
            );
            let profile = load_profile_from_str(&json, &defaults()).unwrap();
            let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
            assert!(matches!(err, VaultError::InvalidSecretEncoding { .. }));
            let message = err.to_string();
            assert!(message.contains("Cannot materialize profile entry CREDENTIAL"));
            assert!(message.contains("requires UTF-8"));
            assert!(message.contains("Use a UTF-8 secret"));
        }
    }

    // --- AC1: mixed-rung profile resolves both a real secret and a
    // --- decryptable JWE lease into one map ---

    #[tokio::test]
    async fn resolves_a_mixed_rung_profile_to_one_map_with_a_real_secret_and_a_decryptable_lease() {
        let json = r#"{
            "version": 1, "name": "mixed",
            "entries": {
                "GITHUB_TOKEN": { "secret": "github-pat", "materialize": "secret" },
                "VK_DB_CREDENTIAL": {
                    "secret": "prod-db-password", "materialize": "lease",
                    "minTrust": "sigstore", "ttlSeconds": 900, "useLimit": 5
                }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[
            ("github-pat", "ghp_realtoken"),
            ("prod-db-password", "s3cr3t-db-pw"),
        ])
        .await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            // The entry's minTrust ("sigstore") requires a verified
            // executable hash to mint a coherent lease — see the
            // exe/tid trust-seam tests below for the refusal without one.
            executable_identity: Some(crate::identity::IdentityInfo {
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                trust_tier: TrustTier::Sigstore,
                verified: true,
            }),
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        assert_eq!(resolved.len(), 2);

        // materialize: "secret" -> the real value, verbatim.
        assert_eq!(resolved.get("GITHUB_TOKEN").unwrap(), "ghp_realtoken");

        // materialize: "lease" -> a decryptable JWE whose claims match the
        // entry's policy and the retrieved secret value.
        let lease = resolved.get("VK_DB_CREDENTIAL").unwrap();
        assert_ne!(
            lease, "s3cr3t-db-pw",
            "lease must not be the plaintext secret"
        );
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, lease).unwrap();
        assert_eq!(claims.sub, "prod-db-password");
        assert_eq!(claims.val.as_deref(), Some("s3cr3t-db-pw"));
        assert_eq!(claims.tid, TrustTier::Sigstore);
        assert_eq!(
            claims.exe,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(claims.use_limit, Some(5));
        assert_eq!(claims.exp, claims.iat + 900);
    }

    // --- AC2: all-or-nothing failure on a mid-profile resolution error ---

    /// A `SecretBackend` that wraps an [`InMemoryBackend`] and records every
    /// id passed to `retrieve_with_outcome()`, in call order. Used to prove
    /// `resolve_profile` genuinely short-circuits on a failing entry — i.e.
    /// it never even *attempts* to resolve a later entry — rather than
    /// merely relying on the `Result` signature to withhold a partial map
    /// (which would be true even of a resolver that kept resolving every
    /// entry and only discarded the results at the end).
    #[derive(Clone)]
    struct SpyBackend {
        inner: Arc<InMemoryBackend>,
        retrieve_calls: Arc<Mutex<Vec<String>>>,
        /// Pause retrieval so a writer can publish while a lease entry waits for its backend.
        retrieval_gate: Option<Arc<(Notify, Notify)>>,
        /// When `true`, this backend reports `presence_per_use: true` for
        /// every operation — used by the requirePresencePerUse tests below
        /// to model a qualifying backend.
        presence_capable: bool,
    }

    impl SpyBackend {
        fn new() -> Self {
            Self {
                inner: Arc::new(InMemoryBackend::new()),
                retrieve_calls: Arc::new(Mutex::new(Vec::new())),
                retrieval_gate: None,
                presence_capable: false,
            }
        }

        fn new_presence_capable() -> Self {
            Self {
                inner: Arc::new(InMemoryBackend::new()),
                retrieve_calls: Arc::new(Mutex::new(Vec::new())),
                retrieval_gate: None,
                presence_capable: true,
            }
        }

        fn retrieve_calls(&self) -> Vec<String> {
            self.retrieve_calls.lock().expect("lock poisoned").clone()
        }
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl SecretBackend for SpyBackend {
        fn backend_type(&self) -> &str {
            self.inner.backend_type()
        }

        fn display_name(&self) -> &str {
            self.inner.display_name()
        }

        async fn is_available(&self) -> bool {
            self.inner.is_available().await
        }

        async fn store(&self, id: &str, secret: &SecretValue) -> Result<(), VaultError> {
            self.inner.store(id, secret).await
        }

        async fn retrieve(&self, _: &str) -> Result<SecretValue, VaultError> {
            panic!("profile resolution must retain the custody outcome")
        }

        async fn retrieve_with_outcome(
            &self,
            id: &str,
        ) -> Result<CustodyOutcome<SecretValue>, VaultError> {
            self.retrieve_calls
                .lock()
                .expect("lock poisoned")
                .push(id.to_string());
            if let Some((started, proceed)) = self.retrieval_gate.as_deref() {
                started.notify_one();
                proceed.notified().await;
            }
            let mut outcome = CustodyOutcome::new(self.inner.retrieve(id).await?);
            if self.presence_capable {
                outcome.evidence = Some(PresenceEvidence::new("test-touch".into(), 42));
            }
            Ok(outcome)
        }

        async fn delete(&self, id: &str) -> Result<(), VaultError> {
            self.inner.delete(id).await
        }

        async fn exists(&self, id: &str) -> Result<bool, VaultError> {
            self.inner.exists(id).await
        }

        fn as_presence_capable(&self) -> Option<&dyn crate::backend::PresenceCapableBackend> {
            if self.presence_capable {
                Some(self)
            } else {
                None
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl crate::backend::PresenceCapableBackend for SpyBackend {
        async fn get_capabilities(
            &self,
        ) -> Result<crate::backend::BackendCapabilities, VaultError> {
            Ok(crate::backend::BackendCapabilities {
                presence_per_use: true,
                presence_enforced_operations: None,
            })
        }
    }

    /// Publication during an entry's backend interaction must be visible when
    /// that entry issues its lease. A check at profile entry would be too early.
    #[tokio::test]
    async fn profile_mint_checks_keys_after_backend_retrieval() {
        let host = TokenTestHost::new(false);
        let open = || {
            VaultKeeper::init(
                &host,
                Some(VaultKeeperOptions {
                    config: None,
                    skip_doctor: true,
                }),
            )
        };
        let mut reader = open().await.unwrap();
        let mut writer = open().await.unwrap();
        let backend = SpyBackend {
            retrieval_gate: Some(Arc::new((Notify::new(), Notify::new()))),
            ..SpyBackend::new_presence_capable()
        };
        backend.store("shared", &"value".into()).await.unwrap();
        let profile = load_profile_from_str(
            r#"{"version":1,"name":"lease","entries":{"LEASE":{"secret":"shared","materialize":"lease","requirePresencePerUse":true}}}"#,
            &defaults(),
        ).unwrap();
        let mut options = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut reader,
            host: &host,
            executable_identity: None,
        };
        let (started, proceed) = backend.retrieval_gate.as_deref().unwrap();
        let publish = async {
            started.notified().await;
            let result = writer.revoke_key(&host).await;
            proceed.notify_one();
            result
        };
        let (env, published) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(resolve_profile(&profile, &mut options), publish)
        })
        .await
        .unwrap();
        published.unwrap();
        let env = env.unwrap();
        assert_eq!(
            crate::jwe::extract_kid(&env["LEASE"]).unwrap().as_deref(),
            Some(writer.key_manager().get_current_key().unwrap().id.as_str())
        );
    }

    #[tokio::test]
    async fn a_failing_entry_aborts_the_whole_call_with_no_partial_env_map_observable() {
        let json = r#"{
            "version": 1, "name": "mixed",
            "entries": {
                "ONE": { "secret": "one", "materialize": "secret" },
                "TWO": { "secret": "two", "materialize": "secret" },
                "THREE": { "secret": "missing", "materialize": "secret" },
                "FOUR": { "secret": "four", "materialize": "secret" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        // "missing" is deliberately never stored, so entry THREE fails to
        // resolve while ONE, TWO, and FOUR would all succeed if attempted.
        let backend = SpyBackend::new();
        backend.store("one", &"value-one".into()).await.unwrap();
        backend.store("two", &"value-two".into()).await.unwrap();
        backend.store("four", &"value-four".into()).await.unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(err, VaultError::SecretNotFound { .. });

        // Genuine short-circuit, not merely "no `Ok` value returned": the
        // resolver must never even have attempted FOUR (the entry after the
        // failing THREE) — proving resolution stops at the first failure
        // rather than resolving everything and discarding the results.
        assert_eq!(
            backend.retrieve_calls(),
            vec!["one", "two", "missing"],
            "resolution must short-circuit at the failing entry and never \
             attempt a later entry"
        );
    }

    // --- AC3: exercised against InMemoryBackend, no process/launcher
    // --- involved ---

    #[tokio::test]
    async fn resolves_against_in_memory_backend_with_no_process_or_launcher_involved() {
        let json = r#"{
            "version": 1, "name": "decoupled",
            "entries": { "TOKEN": { "secret": "s", "materialize": "secret" } }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        // `InMemoryBackend` is a concrete, non-launcher-backed
        // `SecretBackend` impl; `ResolveOptions` never mentions a
        // `Command` or any process type, demonstrating
        // `resolve_profile` is decoupled from both a concrete backend type
        // and any launcher.
        let backend = seeded_backend(&[("s", "the-secret-value")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        assert_eq!(resolved.get("TOKEN").unwrap(), "the-secret-value");
    }

    // --- Overflow-safe lease expiry: a huge ttlSeconds must not panic and
    // --- must not produce an already-expired lease ---

    #[tokio::test]
    async fn a_huge_ttl_seconds_neither_panics_nor_produces_an_already_expired_lease() {
        // The loader now refuses a secret-backed lease whose ttlSeconds
        // exceeds the 30-day hard cap (typed ConfigValidation — asserted by
        // the loader's own tests), so a huge value can only reach the
        // resolver through a directly-constructed ProfileEntry. This keeps
        // regression coverage for an unchecked `now + ttl_seconds` add,
        // which panics in debug and wraps to a past `exp` in release.
        let profile = LoadedProfile {
            version: 1,
            name: "overflow".to_string(),
            entries: vec![(
                "HUGE".to_string(),
                ProfileEntry {
                    source: EntrySource::Secret("s".to_string()),
                    materialize: MaterializeMode::Lease,
                    min_trust: MinTrust::Unverified,
                    ttl_seconds: Some(u64::MAX),
                    use_limit: None,
                    require_presence_per_use: false,
                    require_presence_at_mint: false,
                },
            )],
        };
        let backend = seeded_backend(&[("s", "the-secret-value")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        // Must not panic (this call alone is the overflow regression check).
        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();

        let lease = resolved.get("HUGE").unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, lease).unwrap();
        assert!(
            claims.exp > claims.iat,
            "an astronomically large requested ttlSeconds must still mint a \
             lease with exp strictly after iat, never an already-expired one"
        );
    }

    // --- Default TTL fallback must never be 0 ---

    #[tokio::test]
    async fn a_lease_entry_with_no_resolved_ttl_seconds_falls_back_to_a_nonzero_default() {
        // Bypasses the loader (which always resolves ttlSeconds to Some for
        // a Secret + Lease entry) to exercise mint_secret_lease's own
        // defensive fallback directly, proving it is a sane non-zero default
        // rather than the previous `unwrap_or(0)` — a 0-second TTL would
        // silently mint an already-expired lease.
        let profile = LoadedProfile {
            version: 1,
            name: "no-ttl".to_string(),
            entries: vec![(
                "NO_TTL".to_string(),
                ProfileEntry {
                    source: EntrySource::Secret("s".to_string()),
                    materialize: MaterializeMode::Lease,
                    min_trust: MinTrust::Unverified,
                    ttl_seconds: None,
                    use_limit: None,
                    require_presence_per_use: false,
                    require_presence_at_mint: false,
                },
            )],
        };
        let backend = seeded_backend(&[("s", "the-secret-value")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        let lease = resolved.get("NO_TTL").unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, lease).unwrap();
        assert_eq!(
            claims.exp - claims.iat,
            DEFENSIVE_DEFAULT_TTL_SECONDS,
            "an entry reaching mint_secret_lease with no ttlSeconds must fall \
             back to a sane non-zero default, never 0"
        );
        assert_ne!(DEFENSIVE_DEFAULT_TTL_SECONDS, 0);
    }

    // --- Not-yet-supported signingKey + lease path is refused, not
    // --- silently mishandled ---

    #[tokio::test]
    async fn signing_key_lease_entries_are_refused_as_not_yet_supported() {
        let json = r#"{
            "version": 1, "name": "signing",
            "entries": { "SESSION": { "signingKey": "release-signer", "materialize": "lease" } }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = SpyBackend::new();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(
            err,
            VaultError::MaterializeModeUnsupported { ref message, .. }
                if message.contains("SESSION") && message.contains("release-signer")
        );
    }

    // --- Item 2: requirePresenceAtMint on a secret-backed lease is refused,
    // --- not silently minted presence-less ---

    #[tokio::test]
    async fn require_presence_at_mint_on_a_secret_backed_lease_is_refused() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "DB_LEASE": {
                    "secret": "prod-db-password", "materialize": "lease",
                    "requirePresenceAtMint": true
                }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("prod-db-password", "s3cr3t")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(
            err,
            VaultError::MaterializeModeUnsupported { ref message, .. }
                if message.contains("DB_LEASE") && message.contains("prod-db-password")
        );
    }

    // --- Item 1: requirePresencePerUse is enforced before retrieve ---

    #[tokio::test]
    async fn require_presence_per_use_refuses_before_retrieve_when_backend_is_not_capable() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "TOKEN": {
                    "secret": "s", "materialize": "secret", "requirePresencePerUse": true
                }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = SpyBackend::new();
        backend.store("s", &"v".into()).await.unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(err, VaultError::NotCapable { .. });
        assert!(
            backend.retrieve_calls().is_empty(),
            "retrieve must never be attempted when presence enforcement refuses"
        );
    }

    #[tokio::test]
    async fn require_presence_per_use_permits_retrieve_when_backend_is_capable() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "TOKEN": {
                    "secret": "s", "materialize": "secret", "requirePresencePerUse": true
                }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = SpyBackend::new_presence_capable();
        backend.store("s", &"v".into()).await.unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        assert_eq!(resolved.get("TOKEN").unwrap(), "v");
        assert_eq!(backend.retrieve_calls(), vec!["s"]);
    }

    // --- Item 5: exe/tid trust seam ---

    #[tokio::test]
    async fn weaker_or_unverified_identity_cannot_release_a_sigstore_secret() {
        let raw = r#"{"version":1,"name":"p","entries":{"K":{"secret":"s","materialize":"secret","minTrust":"sigstore"}}}"#;
        let lease = r#"{"version":1,"name":"p","entries":{"K":{"secret":"s","materialize":"lease","minTrust":"sigstore"}}}"#;
        let backend = SpyBackend::new();
        backend.store("s", &"v".into()).await.unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        for (tier, verified, hash) in [
            (
                TrustTier::Tofu,
                true,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                TrustTier::Sigstore,
                false,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (TrustTier::Sigstore, true, "dev"),
        ] {
            let mut opts = ResolveOptions {
                keeper: &test_keeper(&backend),
                vault: &mut vault,
                host: &host,
                executable_identity: Some(crate::identity::IdentityInfo {
                    hash: hash.to_string(),
                    trust_tier: tier,
                    verified,
                }),
            };
            for json in [raw, lease] {
                let profile = load_profile_from_str(json, &defaults()).unwrap();
                assert_matches!(
                    resolve_profile(&profile, &mut opts).await,
                    Err(VaultError::ExecutableTrustRequired { .. })
                );
                assert!(backend.retrieve_calls().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn sigstore_tier_secret_without_executable_hash_is_refused_before_retrieve() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "secret", "minTrust": "sigstore" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = SpyBackend::new();
        backend.store("s", &"v".into()).await.unwrap();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(
            err,
            VaultError::ExecutableTrustRequired { ref message, .. }
                if message.contains('K') && message.contains("executable identity")
        );
        assert!(
            backend.retrieve_calls().is_empty(),
            "elevated-trust raw secrets must be refused before retrieving backend plaintext"
        );
    }

    #[tokio::test]
    async fn sigstore_tier_secret_with_executable_hash_resolves_plaintext() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "secret", "minTrust": "sigstore" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: Some(crate::identity::IdentityInfo {
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                trust_tier: TrustTier::Sigstore,
                verified: true,
            }),
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        assert_eq!(resolved.get("K").unwrap(), "v");
    }

    #[tokio::test]
    async fn sigstore_tier_lease_without_executable_hash_is_refused() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "lease", "minTrust": "sigstore" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(
            err,
            VaultError::ExecutableTrustRequired { ref message, .. } if message.contains('K')
        );
    }

    #[tokio::test]
    async fn tofu_tier_lease_without_executable_hash_is_refused() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "lease", "minTrust": "registry" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(err, VaultError::ExecutableTrustRequired { .. });
    }

    #[tokio::test]
    async fn sigstore_tier_lease_with_executable_hash_binds_it_into_the_exe_claim() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "lease", "minTrust": "sigstore" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: Some(crate::identity::IdentityInfo {
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                trust_tier: TrustTier::Sigstore,
                verified: true,
            }),
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, resolved.get("K").unwrap()).unwrap();
        assert_eq!(claims.tid, TrustTier::Sigstore);
        assert_eq!(
            claims.exe,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[tokio::test]
    async fn dev_tier_lease_keeps_the_dev_marker_even_when_executable_hash_is_supplied() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "K": { "secret": "s", "materialize": "lease", "minTrust": "unverified" }
            }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            // A caller-supplied hash must not leak into a Dev-tier lease's
            // exe claim — Dev always keeps the "dev" sentinel.
            executable_identity: Some(crate::identity::IdentityInfo {
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                trust_tier: TrustTier::Sigstore,
                verified: true,
            }),
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, resolved.get("K").unwrap()).unwrap();
        assert_eq!(claims.tid, TrustTier::Dev);
        assert_eq!(claims.exe, "dev");
    }

    #[tokio::test]
    async fn min_trust_matrix_flows_through_to_the_minted_tid_and_exe() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": {
                "REG": { "secret": "a", "materialize": "lease", "minTrust": "registry" },
                "UNV": { "secret": "b", "materialize": "lease", "minTrust": "unverified" },
                "DEF": { "secret": "c", "materialize": "lease" }
            }
        }"#;
        // `defaults()` uses TrustTier::Dev, so the DEF entry (omitted
        // minTrust) resolves to Dev via the profile/config default.
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("a", "va"), ("b", "vb"), ("c", "vc")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: Some(crate::identity::IdentityInfo {
                hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                trust_tier: TrustTier::Sigstore,
                verified: true,
            }),
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();

        let reg_claims = decrypt_token(&current_key.key, resolved.get("REG").unwrap()).unwrap();
        assert_eq!(reg_claims.tid, TrustTier::Tofu);
        assert_eq!(
            reg_claims.exe,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        let unv_claims = decrypt_token(&current_key.key, resolved.get("UNV").unwrap()).unwrap();
        assert_eq!(unv_claims.tid, TrustTier::Dev);
        assert_eq!(unv_claims.exe, "dev");

        let def_claims = decrypt_token(&current_key.key, resolved.get("DEF").unwrap()).unwrap();
        assert_eq!(def_claims.tid, TrustTier::Dev);
        assert_eq!(def_claims.exe, "dev");
    }

    // --- Coverage additions ---

    #[tokio::test]
    async fn zero_entry_profile_resolves_to_an_empty_map_with_no_backend_calls() {
        let json = r#"{ "version": 1, "name": "empty", "entries": {} }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = SpyBackend::new();
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        assert!(resolved.is_empty());
        // No entry means the loop body never runs at all, so neither
        // `SecretBackend::retrieve` nor token issuance is called.
        assert!(backend.retrieve_calls().is_empty());
    }

    #[tokio::test]
    async fn get_current_key_failure_propagates_from_resolve_profile() {
        let json = r#"{
            "version": 1, "name": "p",
            "entries": { "K": { "secret": "s", "materialize": "lease" } }
        }"#;
        let profile = load_profile_from_str(json, &defaults()).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        // Deliberately uninitialized — `get_current_key()` fails.
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        *vault.key_manager_mut() = KeyManager::new();
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let err = resolve_profile(&profile, &mut opts).await.unwrap_err();
        assert_matches!(err, VaultError::Other(ref message) if message.contains("not initialized"));
    }

    #[tokio::test]
    async fn loader_default_ttl_flows_end_to_end_through_the_resolver() {
        let config_defaults = ProfileDefaults {
            ttl_seconds: 3600,
            trust_tier: TrustTier::Dev,
        };
        let json = r#"{
            "version": 1, "name": "p",
            "entries": { "K": { "secret": "s", "materialize": "lease" } }
        }"#;
        let profile = load_profile_from_str(json, &config_defaults).unwrap();
        let backend = seeded_backend(&[("s", "v")]).await;
        let host = TokenTestHost::new(false);
        let mut vault = in_memory_vault(&host).await;
        let mut opts = ResolveOptions {
            keeper: &test_keeper(&backend),
            vault: &mut vault,
            host: &host,
            executable_identity: None,
        };

        let resolved = resolve_profile(&profile, &mut opts).await.unwrap();
        let current_key = vault.key_manager().get_current_key().unwrap();
        let claims = decrypt_token(&current_key.key, resolved.get("K").unwrap()).unwrap();
        assert_eq!(claims.exp - claims.iat, 3600);
    }
}
