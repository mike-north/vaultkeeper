//! Opaque capability-handle table (issue #241).
//!
//! `VaultKeeper::authorize()` used to hand validated [`VaultClaims`] — the raw
//! secret (`val`) included — straight back to the caller (mirroring the WASM
//! layer's pre-#241 `WasmAuthorization { claims, response, secret }`, which
//! collapsed authorize into one call and returned the plaintext secret
//! immediately). That shape must never leak into the public TypeScript
//! package's security model, where a `CapabilityToken`
//! (`packages/vaultkeeper/src/identity/session.ts`) is deliberately opaque:
//! the claims live in a module-private `WeakMap`, and reading the secret is a
//! separate, explicit, one-time step (`getSecret`/`SecretAccessor`).
//!
//! A secret handle separates metadata from its one-time zeroizing secret.
//! `resolve_secret_claims` and `read_secret` refuse signing handles. A signing
//! handle can only be consumed within the core, where its authenticated lease
//! scope and eligibility are checked by the vault and keeper before release.
//!
//! Explicit release, lazy expiry, sweeping and capacity eviction bound the
//! handle table. Signing handles always inherit the authenticated lease's
//! finite deadline. Removing or consuming a handle does not erase its token's
//! separate admission charge.
//!
//! Secret handles inherit a caller-supplied deadline, ordinarily the JWE's
//! `exp`. The secret-only insertion API also accepts an unbounded deadline
//! for callers that manage lifetime through explicit release.
//!
//! # Usage-limit accounting: single authority (AC5)
//!
//! JTI-level legacy usage counting — how many times a given token has been
//! presented to `authorize()` — used to live in a bare
//! `HashMap<String, u64>` field directly on `VaultKeeper`
//! (`crates/vaultkeeper-core/src/vault.rs`, pre-#241). It now lives here
//! ([`HandleTable::current_usage`]/[`HandleTable::record_usage`]) alongside
//! per-handle expiry. Authorization uses a separate expiry-aware bounded
//! finite-use table; the public legacy counters retain their standalone API.
//! The handle table is the single place that
//! understands both "when does this token's use-budget run out" and "when
//! does the resulting handle stop being resolvable" — instead of two
//! separately-maintained data structures that could drift out of sync.
//!
//! **Process-global (TS) vs. per-instance (Rust) divergence.** The
//! TypeScript library's `usageCounts` (`packages/vaultkeeper/src/vault.ts`)
//! is a **module-level `Map`, shared by every `VaultKeeper` instance in the
//! process** (capped at 10,000 live entries). This table is
//! **owned per `VaultKeeper` instance** — two independently-constructed
//! `VaultKeeper`s (Rust has no ambient module-global singleton idiom
//! equivalent to a TS top-level `const`) do not share usage counts or
//! handles. This divergence predates #241 (the pre-#241 `usage_counts` field
//! was already instance-scoped); this issue only relocates where the
//! bookkeeping lives, it does not change the scoping. Rust callers
//! (native CLI, WASM SDK) are expected to construct one `VaultKeeper` per
//! host process without hidden cross-instance sharing, so per-instance
//! scoping is the intentional, correct behavior here — see
//! `handle_table_usage_counts_are_not_shared_across_instances` below for a
//! test that pins this down.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use zeroize::Zeroizing;

use super::expiry_clock::ExpiryClock;
use crate::errors::VaultError;
use crate::types::VaultClaims;

/// Independent entry cap for the handle map, legacy JTI counters, and finite
/// authorization budgets. The handle map and legacy counters evict their
/// oldest entries when full. Finite authorization budgets remain until expiry
/// and refuse new entries while all slots are live.
pub const HANDLE_TABLE_MAX_SIZE: usize = 10_000;

/// Opaque identifier for access admitted by this vault.
///
/// Carries no claims data itself — it is a bare, unguessable (UUID v4)
/// lookup key. **It is bearer capability material, not a public
/// identifier**: this table has no secondary check beyond a `HashMap`
/// lookup by id. Possession allows a live secret handle to be read once or
/// an admitted signing handle to be presented to the keeper's use flow.
/// Treat it with the same handling discipline as its JWE: never log it or
/// otherwise expose it to an untrusted party, and pass it only across
/// trusted boundaries (e.g. the WASM FFI boundary within the same trust
/// domain, as `wasm_impl.rs` does). This deliberately differs from the
/// TypeScript `CapabilityToken` (`packages/vaultkeeper/src/identity/session.ts`),
/// whose unforgeability comes from JS object identity in a module-private
/// `WeakMap` rather than a value that can be copied or printed — there is no
/// equivalent "just don't expose the reference" guarantee for a stringly-typed
/// id crossing an FFI boundary, so the caller has to uphold it explicitly.
/// An id this table does not recognize (already released, evicted, or never
/// minted by this table) errors with [`VaultError::AuthorizationDenied`],
/// mirroring `validateCapabilityToken` rejecting a token from a different
/// `WeakMap`/module instance — and, like every other error this module
/// raises that names a handle, that message carries only
/// [`HandleId::redacted`]'s non-reversible fingerprint, never the bearer id
/// itself (see [`fmt::Display`] below): these errors are exactly the kind
/// that get logged or shipped to telemetry, so the id must not round-trip
/// through them.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HandleId(String);

impl HandleId {
    fn new() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    /// The underlying opaque identifier string. Exposed so a host bridge
    /// (e.g. the WASM boundary) can carry it across an FFI boundary as a
    /// plain string. **This is bearer capability material, not a public
    /// identifier** (see the struct docs) — do not log it, persist it
    /// insecurely, or otherwise expose it outside a trusted boundary.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A short, non-reversible fingerprint of this id, safe to include in
    /// error messages, logs, or telemetry: `"hid_"` followed by the first 8
    /// hex characters of the id's SHA-384 digest. Two different handle ids
    /// fingerprint differently with overwhelming probability, so log lines
    /// can still be correlated against each other, but — unlike a truncated
    /// prefix of the id itself — the fingerprint cannot be reversed or
    /// combined with brute force to recover the bearer id, since a
    /// cryptographic hash destroys that relationship. This is what backs
    /// both [`fmt::Display`] and [`fmt::Debug`] below, so every call site
    /// that interpolates a `HandleId` into a message is safe by
    /// construction — there is no separate "redacted" formatting path to
    /// forget to use.
    #[must_use]
    pub fn redacted(&self) -> String {
        let digest = crate::identity::hash::hash_bytes(self.0.as_bytes());
        format!("hid_{}", &digest[..8])
    }
}

impl fmt::Display for HandleId {
    /// Renders only [`HandleId::redacted`]'s fingerprint — never the full
    /// bearer id. This module's own error messages (`unknown_handle_error`,
    /// the expiry branch of `ensure_live`, `read_secret`'s
    /// `AccessorConsumed`) interpolate a `HandleId` directly (`{id}`) and
    /// rely on this to stay leak-safe without a separate call at each site.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.redacted())
    }
}

impl fmt::Debug for HandleId {
    /// Same fingerprint as `Display` (see [`HandleId::redacted`]) — `{:?}`
    /// is the common *accidental* logging path (`debug!("{:?}", handle)`, a
    /// bare `dbg!(handle)`, an auto-derived `Debug` on a containing struct),
    /// so it must be exactly as safe as the deliberate `Display` path.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HandleId({})", self.redacted())
    }
}

impl From<HandleId> for String {
    fn from(id: HandleId) -> Self {
        id.0
    }
}

impl From<String> for HandleId {
    /// Reconstruct a `HandleId` from its opaque string form — used by a host
    /// bridge (e.g. the WASM boundary) that carried a `HandleId::as_str()`
    /// value across an FFI boundary and needs to look it up again. Does not
    /// validate that the string was ever actually minted by a
    /// [`HandleTable`] — an unrecognized value simply fails the table's own
    /// lookup with [`VaultError::AuthorizationDenied`].
    fn from(id: String) -> Self {
        Self(id)
    }
}

/// Signing authority admitted from a sealed token. The authenticating vault
/// key identifies the key eligible for this existing lease, including the
/// actual current key used to authenticate a legacy header without `kid`.
#[derive(Debug)]
pub(crate) struct SigningLease {
    /// Authenticated lease scope, expiry, and persisted revocation coordinates.
    pub(crate) claims: VaultClaims,
    /// Identifier of the vault key that authenticated these claims.
    pub(crate) vault_key_id: String,
}

/// A handle retains its kind; only a secret entry can carry readable material.
enum StoredClaims {
    /// The value is held in the entry's one-use zeroizing buffer.
    Secret(Box<VaultClaims>),
    /// Holds the authenticated scope and revocation coordinates for signing.
    Signing(Box<SigningLease>),
}

impl StoredClaims {
    /// Whether these are signing-key claims (as opposed to secret claims).
    #[must_use]
    pub fn is_signing(&self) -> bool {
        matches!(self, StoredClaims::Signing(_))
    }
}

fn wrong_kind_error(expected: &str, found: &str) -> VaultError {
    VaultError::AuthorizationDenied {
        message: format!(
            "This capability handle authorizes a {found}, not a {expected} — it cannot be used \
             for {expected} access. Use the {found} path instead."
        ),
    }
}

fn unknown_handle_error(id: &HandleId) -> VaultError {
    VaultError::AuthorizationDenied {
        message: format!(
            "Unknown or already-released capability handle: {id} (not created by this vault \
             instance, already released, or evicted)"
        ),
    }
}

struct HandleEntry {
    claims: StoredClaims,
    /// The one-time-readable secret. `None` once [`HandleTable::read_secret`]
    /// has consumed it, or always for a [`StoredClaims::Signing`] entry
    /// (which never carries a secret).
    secret: Option<Zeroizing<String>>,
    /// Unix-seconds absolute expiry. `None` is reserved for secret handles
    /// whose owners rely on explicit release or the FIFO size cap.
    expires_at: Option<u64>,
}

/// Opaque capability-handle table. See the module docs for the full design
/// rationale (lifetime/eviction policy, signing-vs-secret discrimination,
/// usage-limit accounting).
#[derive(Default)]
pub struct HandleTable {
    entries: HashMap<HandleId, HandleEntry>,
    /// FIFO insertion order for `entries`, used only by the max-size
    /// backstop eviction.
    entry_order: VecDeque<HandleId>,
    /// Standalone legacy counters; authorization uses `finite_usage` instead.
    usage_counts: HashMap<String, u64>,
    /// FIFO insertion order for `usage_counts`, used only by the max-size
    /// backstop eviction.
    usage_order: VecDeque<String>,
    /// Finite token budgets retained until their expiry, independently of handles.
    finite_usage: HashMap<String, (u64, u64)>,
    /// Keep JWE issuance, validation, and handle expiry on the same time base.
    expiry_clock: ExpiryClock,
    /// Avoid repeating a full expiry sweep within the same observed second.
    finite_last_sweep: Option<u64>,
}

impl HandleTable {
    /// Observe the shared clock before minting, validating, or reclaiming authority.
    pub(crate) fn expiry_time(&self) -> u64 {
        self.expiry_clock.read()
    }

    /// Count successful finite-use authorizations for this vault instance.
    pub(crate) fn finite_usage(&self, jti: &str) -> u64 {
        self.finite_usage.get(jti).map_or(0, |record| record.0)
    }

    /// Charge a validated budget, refusing new entries when all slots are live.
    pub(crate) fn charge_finite_usage(
        &mut self,
        jti: &str,
        exp: u64,
        now: u64,
    ) -> Result<u64, VaultError> {
        if !self.finite_usage.contains_key(jti) && self.finite_usage.len() >= HANDLE_TABLE_MAX_SIZE
        {
            if self.finite_last_sweep != Some(now) {
                self.finite_usage.retain(|_, record| record.1 > now);
                self.finite_last_sweep = Some(now);
            }
            if self.finite_usage.len() >= HANDLE_TABLE_MAX_SIZE {
                return Err(VaultError::AuthorizationDenied {
                    message: "Finite-use accounting is at capacity".to_string(),
                });
            }
        }
        let record = self.finite_usage.entry(jti.to_string()).or_insert((0, exp));
        record.0 += 1;
        record.1 = record.1.max(exp);
        Ok(record.0)
    }
    /// Create an empty handle table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the standalone legacy counter for `jti`, or zero if absent.
    /// Vault authorization uses separate expiry-aware accounting.
    #[must_use]
    pub fn current_usage(&self, jti: &str) -> u64 {
        self.usage_counts.get(jti).copied().unwrap_or(0)
    }

    /// Increment a standalone legacy counter, evicting its oldest entry at capacity.
    ///
    /// Vault authorization instead uses expiry-aware finite-use accounting.
    pub fn record_usage(&mut self, jti: &str) -> u64 {
        if !self.usage_counts.contains_key(jti) {
            if self.usage_counts.len() >= HANDLE_TABLE_MAX_SIZE
                && let Some(oldest) = self.usage_order.pop_front()
            {
                self.usage_counts.remove(&oldest);
            }
            self.usage_order.push_back(jti.to_string());
        }
        let new_usage = self.current_usage(jti) + 1;
        self.usage_counts.insert(jti.to_string(), new_usage);
        new_usage
    }

    /// Register a secret-access handle. `claims.val` is taken out into the
    /// handle's own one-time-readable secret storage — the stored
    /// [`StoredClaims::Secret`] always has an empty `val` — before being
    /// inserted, so nothing downstream of this call can observe the secret
    /// through the claims themselves.
    ///
    /// `expires_at` is caller-supplied (see the module docs for why this
    /// must not be hardcoded here) — `authorize()` passes the token's own
    /// `exp` claim.
    pub fn insert_secret(&mut self, mut claims: VaultClaims, expires_at: Option<u64>) -> HandleId {
        // This API creates only secret handles. Signing authority enters the
        // table separately, after the vault validates and admits its lease.
        let secret = claims.val.take().map(Zeroizing::new);
        self.insert(StoredClaims::Secret(Box::new(claims)), secret, expires_at)
    }

    /// Register only admitted lease authority, which has a mandatory expiry.
    pub(crate) fn insert_signing(&mut self, lease: SigningLease) -> HandleId {
        let expires_at = lease.claims.exp;
        self.insert(
            StoredClaims::Signing(Box::new(lease)),
            None,
            Some(expires_at),
        )
    }

    fn insert(
        &mut self,
        claims: StoredClaims,
        secret: Option<Zeroizing<String>>,
        expires_at: Option<u64>,
    ) -> HandleId {
        self.sweep_expired();
        if self.entries.len() >= HANDLE_TABLE_MAX_SIZE
            && let Some(oldest) = self.entry_order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        let id = HandleId::new();
        self.entries.insert(
            id.clone(),
            HandleEntry {
                claims,
                secret,
                expires_at,
            },
        );
        self.entry_order.push_back(id.clone());
        id
    }

    /// Check the handle exists and has not expired, evicting it (and
    /// returning [`VaultError::TokenExpired`]) if it has just crossed its
    /// `expires_at`. Returns [`VaultError::AuthorizationDenied`] for an
    /// unrecognized id.
    fn ensure_live(&mut self, id: &HandleId) -> Result<(), VaultError> {
        let expired = match self.entries.get(id) {
            None => return Err(unknown_handle_error(id)),
            Some(entry) => entry
                .expires_at
                .is_some_and(|exp| self.expiry_time() >= exp),
        };
        if expired {
            self.entries.remove(id);
            self.entry_order.retain(|existing| existing != id);
            return Err(VaultError::TokenExpired {
                message: format!("Capability handle {id} has expired"),
                can_refresh: false,
            });
        }
        Ok(())
    }

    /// Resolve non-secret claims for a fetch/exec/`getSecret`-style consumer
    /// (AC2 — "no secret egress"). Returns a clone of the stored
    /// [`VaultClaims`], whose `val` is always empty. Refuses a signing-key
    /// handle with [`VaultError::AuthorizationDenied`] (AC3).
    pub fn resolve_secret_claims(&mut self, id: &HandleId) -> Result<VaultClaims, VaultError> {
        self.ensure_live(id)?;
        // ensure_live just confirmed presence and non-expiry.
        let entry = self.entries.get(id).expect("checked live above");
        match &entry.claims {
            StoredClaims::Secret(claims) => Ok((**claims).clone()),
            StoredClaims::Signing(_) => Err(wrong_kind_error("secret", "signing key")),
        }
    }

    /// Take admitted signing authority once, without exposing its backend
    /// reference outside core. Taking a handle of the wrong kind leaves it live.
    pub(crate) fn take_signing(&mut self, id: &HandleId) -> Result<SigningLease, VaultError> {
        self.ensure_live(id)?;
        if !self
            .entries
            .get(id)
            .expect("checked live above")
            .claims
            .is_signing()
        {
            return Err(wrong_kind_error("signing key", "secret"));
        }
        self.entry_order.retain(|existing| existing != id);
        let entry = self.entries.remove(id).expect("checked live above");
        let StoredClaims::Signing(lease) = entry.claims else {
            unreachable!("checked kind above")
        };
        Ok(*lease)
    }

    /// Read the raw secret behind `id` exactly once (AC2). A second call —
    /// or any call against a handle whose secret was already read — returns
    /// [`VaultError::AccessorConsumed`] (issue #236). Refuses a signing-key
    /// handle with [`VaultError::AuthorizationDenied`] (AC3): a signing key
    /// carries no secret and must never be readable this way.
    pub fn read_secret(&mut self, id: &HandleId) -> Result<Zeroizing<String>, VaultError> {
        self.ensure_live(id)?;
        let entry = self.entries.get_mut(id).expect("checked live above");
        if entry.claims.is_signing() {
            return Err(wrong_kind_error("secret", "signing key"));
        }
        entry
            .secret
            .take()
            .ok_or_else(|| VaultError::AccessorConsumed {
                message: format!(
                    "Secret for capability handle {id} has already been read; the one-time \
                 accessor is consumed"
                ),
            })
    }

    /// Explicitly release `id`, evicting it immediately regardless of
    /// expiry/usage state. Returns `true` if a handle was actually present
    /// and removed. This is the primary, cheap eviction path (see the module
    /// docs) — a caller that is done with a handle should call this rather
    /// than waiting on expiry or the size-cap backstop.
    pub fn release(&mut self, id: &HandleId) -> bool {
        self.entry_order.retain(|existing| existing != id);
        self.entries.remove(id).is_some()
    }

    /// Proactively evict every handle whose `expires_at` has passed. Returns
    /// the number of handles evicted.
    ///
    /// This is not required for correctness — every resolve/read method
    /// checks expiry lazily on its own — but lets a host that wants to bound
    /// memory more eagerly than "next access" do so (e.g. a CLI daemon
    /// loop's periodic tick).
    pub fn sweep_expired(&mut self) -> usize {
        let now = self.expiry_time();
        // A `HashSet` membership test (below) is O(1); the previous
        // `Vec<HandleId>` + `Vec::contains` inside `entry_order.retain(...)`
        // made this O(n^2) in the number of expired entries.
        let expired: std::collections::HashSet<HandleId> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at.is_some_and(|exp| now >= exp))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            self.entries.remove(id);
        }
        if !expired.is_empty() {
            self.entry_order.retain(|id| !expired.contains(id));
        }
        expired.len()
    }

    /// The number of live handles currently held (not including entries
    /// past their `expires_at` that haven't been swept/accessed yet).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table currently holds no handles.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TrustTier;
    use crate::util::time::{now_millis, now_secs};

    fn secret_claims(jti: &str, val: &str) -> VaultClaims {
        VaultClaims {
            jti: jti.to_string(),
            exp: now_secs() + 3600,
            iat: now_secs(),
            sub: "test-secret".to_string(),
            exe: "dev".to_string(),
            use_limit: None,
            tid: TrustTier::Dev,
            bkd: Some("file".to_string()),
            val: Some(val.to_string()),
            reference: "test-secret".to_string(),
            kty: None,
            kid: None,
            kgen: None,
            pres: None,
        }
    }

    fn signing_lease(exp: u64) -> SigningLease {
        let mut claims = secret_claims("signing-jti", "");
        claims.val = None;
        claims.kid = Some("kid-1".to_owned());
        claims.reference = "signing-key:test".to_owned();
        claims.kty = Some(crate::types::ClaimsKind::SigningKey);
        claims.exp = exp;
        SigningLease {
            claims,
            vault_key_id: "vault-key".to_owned(),
        }
    }

    /// Regression test: `HandleId` is bearer capability material (see the
    /// struct docs) — mere possession redeems it. Both `Debug` (the common
    /// *accidental* logging path: `{:?}`, `dbg!(..)`, an auto-derived
    /// `Debug` on a containing struct) and `Display` (the deliberate path
    /// this module's own error messages use) must never print the full
    /// bearer id — both now render only [`HandleId::redacted`]'s
    /// non-reversible fingerprint.
    #[test]
    fn handle_id_debug_and_display_never_reveal_the_full_bearer_id() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);

        let debug_output = format!("{id:?}");
        let display_output = format!("{id}");

        for (label, output) in [("Debug", &debug_output), ("Display", &display_output)] {
            assert_ne!(
                output,
                id.as_str(),
                "{label} must not print the full bearer id verbatim"
            );
            assert!(
                !output.contains(id.as_str()),
                "{label} output {output:?} must not contain the full bearer id {}",
                id.as_str()
            );
            assert!(
                output.contains(&id.redacted()),
                "{label} output {output:?} should contain the redacted fingerprint {}",
                id.redacted()
            );
        }

        // The fingerprint itself is stable (same id -> same fingerprint,
        // so log lines about the same handle can be correlated) and short
        // (cheap to embed in every error message).
        assert_eq!(id.redacted(), id.redacted());
        assert!(id.redacted().len() < id.as_str().len());
    }

    /// Group A regression test: the three error constructions that name a
    /// handle (`AuthorizationDenied` for an unrecognized/wrong-kind id,
    /// `TokenExpired` for an expired one, `AccessorConsumed` for a
    /// double-read) must never leak the full bearer id through their
    /// `Display`/`Debug` output — only the redacted fingerprint.
    #[test]
    fn handle_related_errors_never_leak_the_full_bearer_id() {
        let mut table = HandleTable::new();

        // AuthorizationDenied via an unrecognized id.
        let unknown = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        table.release(&unknown);
        let denied = table.resolve_secret_claims(&unknown).unwrap_err();
        assert!(matches!(denied, VaultError::AuthorizationDenied { .. }));
        assert_message_omits_full_id_but_has_fingerprint(&denied, &unknown);

        // TokenExpired via an already-expired handle.
        let expired = table.insert_secret(secret_claims("jti-2", "s3cret"), Some(now_secs() - 1));
        let expired_err = table.resolve_secret_claims(&expired).unwrap_err();
        assert!(matches!(expired_err, VaultError::TokenExpired { .. }));
        assert_message_omits_full_id_but_has_fingerprint(&expired_err, &expired);

        // AccessorConsumed via a double-read.
        let consumed = table.insert_secret(secret_claims("jti-3", "s3cret"), None);
        table.read_secret(&consumed).unwrap();
        let consumed_err = table.read_secret(&consumed).unwrap_err();
        assert!(matches!(consumed_err, VaultError::AccessorConsumed { .. }));
        assert_message_omits_full_id_but_has_fingerprint(&consumed_err, &consumed);
    }

    /// Shared assertion for the test above: neither the `Display` (via
    /// `VaultError`'s `#[error("{message}")]`) nor the `Debug` rendering of
    /// `err` may contain `id`'s full bearer string, but both should contain
    /// its redacted fingerprint (proving the fingerprint is what actually
    /// went into the message, not that the id was omitted by accident).
    fn assert_message_omits_full_id_but_has_fingerprint(err: &VaultError, id: &HandleId) {
        let display = err.to_string();
        let debug = format!("{err:?}");
        for (label, output) in [("Display", &display), ("Debug", &debug)] {
            assert!(
                !output.contains(id.as_str()),
                "{label} of {err:?} must not contain the full bearer id {}",
                id.as_str()
            );
            assert!(
                output.contains(&id.redacted()),
                "{label} of {err:?} should contain the redacted fingerprint {}",
                id.redacted()
            );
        }
    }

    #[test]
    fn insert_secret_strips_val_from_stored_claims() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        let claims = table.resolve_secret_claims(&id).unwrap();
        assert_eq!(
            claims.val, None,
            "resolve_secret_claims must never egress the secret"
        );
        assert_eq!(claims.sub, "test-secret");
    }

    #[test]
    fn read_secret_returns_the_original_value_once() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        let secret = table.read_secret(&id).unwrap();
        assert_eq!(secret.as_str(), "s3cret");
    }

    /// AC7: double-read of the one-time secret accessor.
    #[test]
    fn read_secret_twice_returns_accessor_consumed() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        table.read_secret(&id).unwrap();
        let err = table.read_secret(&id).unwrap_err();
        assert!(
            matches!(err, VaultError::AccessorConsumed { .. }),
            "expected AccessorConsumed, got {err:?}"
        );
    }

    /// AC7: wrong-kind handle — a signing handle refuses secret-access paths.
    #[test]
    fn signing_handle_refuses_secret_reads() {
        let mut table = HandleTable::new();
        let id = table.insert_signing(signing_lease(u64::MAX));

        let err = table.read_secret(&id).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));

        let err = table.resolve_secret_claims(&id).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));
    }

    /// AC7: wrong-kind handle — a secret handle refuses the signing path.
    #[test]
    fn secret_handle_refuses_signing_resolution() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        let err = table.take_signing(&id).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));
    }

    #[test]
    fn taking_a_signing_handle_consumes_it() {
        let mut table = HandleTable::new();
        let id = table.insert_signing(signing_lease(u64::MAX));
        let claims = table.take_signing(&id).unwrap();
        assert_eq!(claims.claims.kid.as_deref(), Some("kid-1"));
        assert_eq!(claims.claims.reference, "signing-key:test");
        assert!(table.take_signing(&id).is_err());
    }

    /// AC7: expired handle.
    #[test]
    fn expired_handle_is_rejected_and_evicted() {
        let mut table = HandleTable::new();
        // expires_at in the past.
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), Some(now_secs() - 1));
        let err = table.resolve_secret_claims(&id).unwrap_err();
        assert!(matches!(err, VaultError::TokenExpired { .. }));
        // The expired handle was evicted as a side effect — it's now unknown,
        // not merely still-expired, proving AC4's "no unbounded growth".
        assert_eq!(table.len(), 0);
        let err = table.resolve_secret_claims(&id).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));
    }

    /// AC4: `ensure_live`'s boundary check is `now_secs() >= exp`, i.e.
    /// inclusive of the exact expiry second — a handle whose `expires_at` is
    /// exactly the current second must already be treated as expired, not
    /// live for one more tick. Regression guard against an off-by-one that
    /// would flip the comparison to strictly-greater-than (`>`), which would
    /// let a handle remain resolvable during the very second it was
    /// documented to expire.
    #[test]
    fn handle_expiring_at_exactly_now_is_treated_as_expired_inclusive_boundary() {
        let mut table = HandleTable::new();
        let now = now_secs();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), Some(now));
        let err = table.resolve_secret_claims(&id).unwrap_err();
        assert!(
            matches!(err, VaultError::TokenExpired { .. }),
            "a handle expiring at exactly the current second must be treated as expired, got {err:?}"
        );
    }

    #[test]
    fn sweep_expired_evicts_only_expired_handles() {
        let mut table = HandleTable::new();
        // Insert the not-yet-expired entries first: `insert` lazily sweeps
        // expired entries before inserting, so an already-expired entry must
        // be inserted last to survive until the explicit `sweep_expired()`
        // call below (rather than being swept as a side effect of a later
        // `insert_secret` call).
        let live = table.insert_secret(secret_claims("jti-2", "b"), Some(now_secs() + 3600));
        let unbounded = table.insert_secret(secret_claims("jti-3", "c"), None);
        let expired = table.insert_secret(secret_claims("jti-1", "a"), Some(now_secs() - 1));

        let evicted = table.sweep_expired();
        assert_eq!(evicted, 1);
        assert_eq!(table.len(), 2);
        assert!(table.resolve_secret_claims(&expired).is_err());
        assert!(table.resolve_secret_claims(&live).is_ok());
        // A handle with no core-imposed expiry (the long-lived,
        // non-interactive automation case, AC4) survives a sweep untouched.
        assert!(table.resolve_secret_claims(&unbounded).is_ok());
    }

    /// Regression test for the O(n^2) `sweep_expired` rewrite: exercises
    /// several already-expired entries evicted in a single sweep call
    /// (rather than just one, as `sweep_expired_evicts_only_expired_handles`
    /// above does), and asserts both correctness (the right ids are gone,
    /// the live one survives) and that `entry_order`'s bookkeeping stays
    /// internally consistent afterward (its length still matches the live
    /// entry count — needed for the FIFO backstop eviction to keep working).
    ///
    /// Bypasses the public `insert_secret`/`insert_signing` API to seed
    /// several already-expired entries directly into the table's private
    /// fields: `insert()` sweeps expired entries *before* inserting, so
    /// inserting several already-expired handles through the public API
    /// would sweep each prior one away on the very next call, never letting
    /// more than one coexist for `sweep_expired()` to evict in a single
    /// pass.
    #[test]
    fn sweep_expired_evicts_all_expired_entries_in_one_pass() {
        let mut table = HandleTable::new();
        let now = now_secs();

        let live = table.insert_secret(secret_claims("jti-live", "keep"), Some(now + 3600));

        let expired_ids: Vec<HandleId> = (0..5)
            .map(|i| {
                let id = HandleId::new();
                table.entries.insert(
                    id.clone(),
                    HandleEntry {
                        claims: StoredClaims::Secret(Box::new(secret_claims(
                            &format!("jti-exp-{i}"),
                            "x",
                        ))),
                        secret: None,
                        expires_at: Some(now - 1),
                    },
                );
                table.entry_order.push_back(id.clone());
                id
            })
            .collect();

        let evicted = table.sweep_expired();
        assert_eq!(evicted, 5);
        assert_eq!(table.len(), 1);
        for id in &expired_ids {
            assert!(table.resolve_secret_claims(id).is_err());
        }
        assert!(table.resolve_secret_claims(&live).is_ok());
        assert_eq!(table.entry_order.len(), table.entries.len());
    }

    #[test]
    fn release_evicts_immediately_regardless_of_expiry() {
        let mut table = HandleTable::new();
        let id = table.insert_secret(secret_claims("jti-1", "s3cret"), None);
        assert!(table.release(&id));
        assert!(
            !table.release(&id),
            "double release must not panic or re-evict"
        );
        let err = table.resolve_secret_claims(&id).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));
    }

    /// AC4: no unbounded growth — the FIFO size-cap backstop evicts the
    /// oldest handle once the table is full, even for handles that never
    /// expire and are never explicitly released (the pathological case a
    /// forgetful caller could otherwise trigger).
    #[test]
    fn table_evicts_oldest_handle_once_full() {
        let mut table = HandleTable::new();
        let first = table.insert_secret(secret_claims("jti-first", "a"), None);
        for i in 1..HANDLE_TABLE_MAX_SIZE {
            table.insert_secret(secret_claims(&format!("jti-{i}"), "x"), None);
        }
        assert_eq!(table.len(), HANDLE_TABLE_MAX_SIZE);
        // Table is now full; one more insert must evict the oldest (`first`).
        table.insert_secret(secret_claims("jti-overflow", "z"), None);
        assert_eq!(table.len(), HANDLE_TABLE_MAX_SIZE);
        let err = table.resolve_secret_claims(&first).unwrap_err();
        assert!(matches!(err, VaultError::AuthorizationDenied { .. }));
    }

    #[test]
    fn handle_read_respects_an_expiry_already_observed_by_token_enforcement() {
        let mut table = HandleTable::new();
        let wall = now_secs();
        let id = table.insert_secret(secret_claims("jti-old", "secret"), Some(wall + 60));
        // The wall reading has been corrected back below the observed deadline.
        table.expiry_clock.read_with(|| (now_millis() + 120_000, 0));

        assert!(matches!(
            table.read_secret(&id),
            Err(VaultError::TokenExpired { .. })
        ));
    }

    #[test]
    fn finite_usage_refuses_live_capacity_and_reclaims_expired_entries() {
        let mut table = HandleTable::new();
        for i in 0..HANDLE_TABLE_MAX_SIZE {
            table
                .charge_finite_usage(&format!("jti-{i}"), 100, 50)
                .unwrap();
        }
        assert!(matches!(
            table.charge_finite_usage("overflow", 200, 50),
            Err(VaultError::AuthorizationDenied { .. })
        ));
        assert_eq!(table.finite_usage("jti-0"), 1);
        assert_eq!(table.charge_finite_usage("overflow", 200, 100).unwrap(), 1);
        assert_eq!(table.finite_usage("jti-0"), 0);
    }

    #[test]
    fn record_usage_increments_and_current_usage_reflects_it() {
        let mut table = HandleTable::new();
        assert_eq!(table.current_usage("jti-1"), 0);
        assert_eq!(table.record_usage("jti-1"), 1);
        assert_eq!(table.record_usage("jti-1"), 2);
        assert_eq!(table.current_usage("jti-1"), 2);
    }

    /// AC5: two independently-constructed handle tables (mirroring two
    /// independently-constructed `VaultKeeper` instances) do not share usage
    /// counts or handles — the intentional per-instance-vs-TS-process-global
    /// divergence documented in the module docs.
    #[test]
    fn handle_table_usage_counts_are_not_shared_across_instances() {
        let mut first = HandleTable::new();
        let mut second = HandleTable::new();
        first.record_usage("jti-shared");
        first.record_usage("jti-shared");
        assert_eq!(first.current_usage("jti-shared"), 2);
        assert_eq!(second.current_usage("jti-shared"), 0);

        let id = first.insert_secret(secret_claims("jti-shared", "s3cret"), None);
        assert!(second.resolve_secret_claims(&id).is_err());
    }
}
