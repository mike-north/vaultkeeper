//! Encrypted persistence for [`KeyManager`](super::KeyManager) state.
//!
//! Mirrors `packages/vaultkeeper/src/keys/storage.ts` byte-for-byte on disk:
//! key state is written under the host's config directory as two owner-only
//! (`0o600`) files, so a store written by one implementation is readable by
//! the other.
//!
//! - `keys.enc` — the AES-256-GCM envelope (`iv:authTag:ciphertext`, each part
//!   base64) of the JSON-serialized key state.
//! - `.keys.wrap` — the random 32-byte wrapping key that protects `keys.enc`.
//!
//! Persisting key material lets a JWE minted by one process be authorized by
//! a later process within the token's validity window: the `kid` a token
//! embeds still resolves to a known key after the minting process exits.
//! Without this, every process generated fresh keys, so a cached token always
//! failed authorization.
//!
//! All I/O goes through [`HostPlatform`] (never `std::fs` directly) so this
//! module works identically under wasm.

use std::collections::HashMap;
use std::path::Path;

use crate::util::persistent_key::{
    FileStoreSecrets, Links, Publication, SealedDir, SealedRecords,
    open_key_for_write_unless_sealed, read_if_present, read_key,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::backend::{FileFingerprint, FileFingerprintStatus, HostPlatform};
use crate::errors::VaultError;
use crate::keys::KeyManager;
use crate::keys::types::{JtiEntry, KeyMaterial, KeyStateSnapshot, RevocationState};
use crate::util::time;

const KEY_STATE_FILE: &str = "keys.enc";
/// Filename of the shared wrap key. `pub(crate)` so the `backend::signing_store`
/// module (backing [`crate::backend::FileBackend`]'s `SigningBackend` impl) can
/// HKDF-derive its own seal key from the same material (see that module's
/// docs) without duplicating the filename literal.
pub(crate) const KEY_WRAP_FILE: &str = ".keys.wrap";
const GCM_IV_BYTES: usize = 12;
const GCM_KEY_BYTES: usize = 32;
const GCM_TAG_BYTES: usize = 16;

/// Base64 (de)serialization for a `Vec<u8>` field, matching the TS
/// implementation's `Buffer.toString('base64')` / `Buffer.from(_, 'base64')`.
mod base64_key {
    use base64ct::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base64::encode_string(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        let s = Zeroizing::new(String::deserialize(deserializer)?);
        // The decoder can write a valid prefix before reporting malformed input.
        let mut bytes = Zeroizing::new(vec![0; s.len()]);
        let len = Base64::decode(s.as_bytes(), &mut bytes)
            .map_err(serde::de::Error::custom)?
            .len();
        bytes.truncate(len);
        Ok(bytes)
    }
}

/// On-disk JSON shape for a single key (raw bytes base64-encoded), matching
/// the TS `RawKeyMaterial`.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RawKeyMaterial {
    id: String,
    #[serde(with = "base64_key")]
    key: Zeroizing<Vec<u8>>,
    created_at: String,
}

/// On-disk JSON shape for a single revoked-jti entry, matching
/// [`JtiEntry`](crate::keys::types::JtiEntry).
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RawJtiEntry {
    jti: String,
    exp: u64,
}

impl From<RawJtiEntry> for JtiEntry {
    fn from(raw: RawJtiEntry) -> Self {
        JtiEntry {
            jti: raw.jti,
            exp: raw.exp,
        }
    }
}

impl From<&JtiEntry> for RawJtiEntry {
    fn from(entry: &JtiEntry) -> Self {
        RawJtiEntry {
            jti: entry.jti.clone(),
            exp: entry.exp,
        }
    }
}

/// On-disk JSON shape for the whole key state, matching the TS `RawKeyState`.
///
/// `rev_state_gen`/`jti`/`key_generations` are the two-axis lease revocation
/// store (issue #298) — co-located in this same encrypted envelope rather
/// than a new file; see the module doc and
/// [`RevocationState`](crate::keys::types::RevocationState) for the design.
/// `#[serde(default)]` on all three keeps this format readable by a key
/// state written before #298 (no revocation activity yet is exactly the
/// default: generation 0, no revocations).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawKeyState {
    version: u32,
    current: RawKeyMaterial,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_previous"
    )]
    previous: Option<RawKeyMaterial>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "grace_expiry::deserialize"
    )]
    grace_period_expires_at: Option<u64>,
    #[serde(default)]
    rev_state_gen: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    jti: Vec<RawJtiEntry>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    key_generations: HashMap<String, u64>,
}

/// Reader for a `previous` field that is present: it must be a key object.
/// An absent field is `None` via `#[serde(default)]`, but an explicit `null`
/// is invalid state, as the TS `isRawKeyState` treats it, not "no previous
/// key" (issue #476).
fn present_previous<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawKeyMaterial>, D::Error> {
    RawKeyMaterial::deserialize(deserializer).map(Some)
}

/// Lenient reader for `gracePeriodExpiresAt` (issue #476).
///
/// Older TypeScript versions wrote the expiry as `Date.now() + graceMs`
/// without rounding, so a store they rotated can hold a fractional number of
/// milliseconds. A finite, non-negative number is accepted and rounded up (a
/// grace period never ends early); a negative number, one that rounds up
/// past `Number.MAX_SAFE_INTEGER` (2^53 - 1, the largest JSON-safe integer;
/// spec 001 L8), or any value that is not a number (including `null`), is
/// invalid state. JSON cannot encode NaN or an infinity, and a literal too
/// large for an `f64` fails to parse, so those never reach the visitor; the
/// finiteness check is defence in depth. Values are always written back as
/// integers.
mod grace_expiry {
    use serde::Deserializer;
    use serde::de::{self, Visitor};
    use std::fmt;

    struct ExpiryVisitor;

    impl Visitor<'_> for ExpiryVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a finite, non-negative number of milliseconds")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            if v > MAX_SAFE_INTEGER {
                return Err(E::custom(
                    "gracePeriodExpiresAt is above Number.MAX_SAFE_INTEGER",
                ));
            }
            Ok(v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
            let v = u64::try_from(v).map_err(|_| E::custom("gracePeriodExpiresAt is negative"))?;
            self.visit_u64(v)
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<u64, E> {
            from_f64(v).ok_or_else(|| {
                E::custom("gracePeriodExpiresAt must be a finite, non-negative number")
            })
        }
    }

    /// `Number.MAX_SAFE_INTEGER`: the largest expiry accepted (2^53 - 1).
    pub(super) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

    /// Round a finite, non-negative millisecond count up to an integer no
    /// greater than [`MAX_SAFE_INTEGER`].
    pub(super) fn from_f64(v: f64) -> Option<u64> {
        // Exactly representable: 2^53 - 1 is below 2^53.
        const LIMIT: f64 = 9_007_199_254_740_991.0;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        let ceil = v.ceil();
        if ceil > LIMIT {
            return None;
        }
        // Exact: `ceil` is a non-negative integer no greater than 2^53 - 1.
        Some(ceil as u64)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        deserializer.deserialize_any(ExpiryVisitor).map(Some)
    }
}

fn serialize_key(key: &KeyMaterial) -> RawKeyMaterial {
    RawKeyMaterial {
        id: key.id.clone(),
        key: Zeroizing::new(key.key.clone()),
        created_at: epoch_secs_to_iso8601(key.created_at),
    }
}

/// Validate every field so a corrupt or truncated entry degrades to "no
/// persisted state" rather than yielding malformed key material (mirrors the
/// TS `deserializeKey` type guard).
fn deserialize_key(mut raw: RawKeyMaterial) -> Option<KeyMaterial> {
    if raw.id.is_empty() || raw.key.len() != GCM_KEY_BYTES {
        return None;
    }
    let created_at = iso8601_to_epoch_secs(&raw.created_at)?;
    Some(KeyMaterial {
        id: raw.id,
        key: std::mem::take(&mut *raw.key),
        created_at,
    })
}

// ---------------------------------------------------------------------------
// AES-256-GCM envelope (iv:authTag:ciphertext, base64) — same shape as
// `backend::file` and the TS `util/at-rest.ts`, kept self-contained here so
// this module has no dependency on sibling modules under active parallel
// development.
// ---------------------------------------------------------------------------

fn encrypt_gcm(key: &[u8], plaintext: &str) -> Result<String, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Other(format!("Invalid wrap key: {e}")))?;

    let mut iv = [0u8; GCM_IV_BYTES];
    getrandom::fill(&mut iv)
        .map_err(|e| VaultError::Other(format!("Failed to generate IV: {e}")))?;
    let nonce = Nonce::from_slice(&iv);

    let ciphertext_with_tag = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| VaultError::Other(format!("Encryption failed: {e}")))?;

    let tag_start = ciphertext_with_tag.len() - GCM_TAG_BYTES;
    let ciphertext = &ciphertext_with_tag[..tag_start];
    let auth_tag = &ciphertext_with_tag[tag_start..];

    Ok(format!(
        "{}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(auth_tag),
        Base64::encode_string(ciphertext),
    ))
}

/// Decrypt an `iv:authTag:ciphertext` envelope. Returns `None` on any
/// malformation or authentication failure — callers treat that as "no
/// recoverable state" rather than a hard error (a tampered envelope, or a
/// wrap key that no longer matches, is not distinguishable from corruption).
fn decrypt_gcm(key: &[u8], encoded: &str) -> Option<Zeroizing<Vec<u8>>> {
    let parts: Vec<&str> = encoded.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let iv = Base64::decode_vec(parts[0]).ok()?;
    if iv.len() != GCM_IV_BYTES {
        return None;
    }
    let auth_tag = Base64::decode_vec(parts[1]).ok()?;
    if auth_tag.len() != GCM_TAG_BYTES {
        return None;
    }
    let ciphertext = Base64::decode_vec(parts[2]).ok()?;

    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(&iv);

    let mut combined = ciphertext;
    combined.extend_from_slice(&auth_tag);

    cipher
        .decrypt(nonce, combined.as_slice())
        .ok()
        .map(Zeroizing::new)
}

/// Outcome of attempting to decode the persisted `keys.enc` envelope.
/// Distinguishes "nothing was ever persisted" ([`RawLoad::Absent`]) from
/// "something is persisted but did not authenticate/parse"
/// ([`RawLoad::Corrupt`]) — [`load_key_state`] collapses both into `None`
/// for callers inspecting key material, but the revocation-aware
/// loaders below must not make that same collapse, since silently treating
/// "corrupt" as "no revocations yet" would be a revocation bypass.
enum RawLoad {
    Absent,
    Corrupt,
    /// The decoded state and the exact envelope bytes it was read from.
    Present(Box<RawKeyState>, Vec<u8>),
}

/// Read and decode `keys.enc` into its raw on-disk shape, without validating
/// individual key-material fields (that is [`deserialize_key`]'s job, used
/// only by [`load_key_state`]). Shared by every loader in this module so the
/// envelope-decode logic (read, base64/UTF-8, AES-GCM auth, JSON parse,
/// version check) lives in exactly one place.
async fn try_load_raw(host: &dyn HostPlatform) -> Result<RawLoad, VaultError> {
    let state_path = host.config_dir().join(KEY_STATE_FILE);

    let read = read_if_present(host, &state_path).await.map_err(|err| {
        if is_not_regular_file(&err) {
            not_regular_state_file(&state_path)
        } else {
            err
        }
    })?;
    let Some(envelope_bytes) = read else {
        return Ok(RawLoad::Absent);
    };
    let Ok(envelope) = String::from_utf8(envelope_bytes) else {
        return Ok(RawLoad::Corrupt);
    };

    // A missing, malformed or non-regular `.keys.wrap` beside an existing
    // `keys.enc` is the same unusable state as a mismatched one (issues #383,
    // #476): say how to recover, as the TS library does.
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    let wrap_key = read_key(host, &wrap_path).await.map_err(|err| match err {
        VaultError::Decryption { message, path } => {
            unusable_key_state(&format!("{message} at {path}"), &state_path)
        }
        err if is_not_regular_file(&err) => unusable_key_state(
            &format!(
                "Refusing to use wrapping key file at {}: it is not a regular file, so \
                 vaultkeeper will not read or replace it. Move it aside and restore the \
                 original 32-byte key file from a backup; the records sealed under it cannot \
                 be decrypted without it",
                wrap_path.display()
            ),
            &state_path,
        ),
        err => err,
    })?;

    let json = decrypt_gcm(&wrap_key, &envelope);
    drop(wrap_key);
    let Some(json) = json else {
        return Ok(RawLoad::Corrupt);
    };

    // Validate the entire plaintext, including fields unknown to this version.
    let Ok(json_text) = std::str::from_utf8(&json) else {
        return Ok(RawLoad::Corrupt);
    };
    let Ok(parsed) = serde_json::from_str::<RawKeyState>(json_text) else {
        return Ok(RawLoad::Corrupt);
    };
    if parsed.version != 1 {
        return Ok(RawLoad::Corrupt);
    }

    Ok(RawLoad::Present(Box::new(parsed), envelope.into_bytes()))
}

fn revocation_from_raw(parsed: &RawKeyState) -> RevocationState {
    RevocationState {
        rev_state_gen: parsed.rev_state_gen,
        jti: parsed.jti.iter().cloned().map(Into::into).collect(),
        key_generations: parsed.key_generations.clone(),
    }
}

/// Load persisted token key material. Absent or undecodable state returns
/// `None`. Filesystem errors and missing or malformed wrapping keys for an
/// existing record surface as typed errors. Reads never create a wrapping key.
pub async fn load_key_state(
    host: &dyn HostPlatform,
) -> Result<Option<KeyStateSnapshot>, VaultError> {
    let parsed = match try_load_raw(host).await? {
        RawLoad::Present(parsed, _) => parsed,
        RawLoad::Absent | RawLoad::Corrupt => return Ok(None),
    };
    Ok(snapshot_from_raw(*parsed).ok())
}

/// Decode the initial cache for a vault opening an existing token store.
pub(crate) async fn load_token_store(
    host: &dyn HostPlatform,
) -> Result<Option<(KeyStateSnapshot, RevocationState)>, VaultError> {
    let parsed = match try_load_raw(host).await? {
        RawLoad::Present(parsed, _) => parsed,
        RawLoad::Absent | RawLoad::Corrupt => return Ok(None),
    };
    let revocations = revocation_from_raw(&parsed);
    Ok(snapshot_from_raw(*parsed)
        .ok()
        .map(|snapshot| (snapshot, revocations)))
}

/// Sample the published token store once, without taking its mutation lock.
pub(crate) async fn stat_key_state(
    host: &dyn HostPlatform,
) -> Result<Option<FileFingerprint>, VaultError> {
    let path = host.config_dir().join(KEY_STATE_FILE);
    let status = host
        .file_fingerprint(&path)
        .await
        .map_err(|err| match err {
            // A malformed host response already identifies what the host
            // must fix. Restoring the file cannot repair that contract.
            VaultError::ConfigValidation { .. } => err,
            err => key_state_io_failure("check", &path, Some(err)),
        })?;
    match status {
        FileFingerprintStatus::Absent => Ok(None),
        FileFingerprintStatus::Present(file) if file.inode != 0 => Ok(Some(file)),
        FileFingerprintStatus::Present(_) => Err(VaultError::Filesystem {
            message: format!(
                "Cannot check token keys at {}: the filesystem did not report a file identity. \
                 Use a filesystem that reports file identities for the vault configuration and retry.",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "read".into(),
            code: Some("ENOTSUP".into()),
        }),
        FileFingerprintStatus::NotImplemented => Err(VaultError::Filesystem {
            message: format!(
                "Cannot check token keys at {}: the host supplies no file fingerprint operation. \
                 Implement HostPlatform::file_fingerprint in Rust or WasmHostPlatform.fileFingerprint \
                 in JavaScript. The Node host returned by createNodeHost() provides it.",
                path.display()
            ),
            path: path.display().to_string(),
            permission: "read".into(),
            code: Some("ENOTSUP".into()),
        }),
    }
}

/// A running vault expects its store to exist. Removal cannot trigger bootstrap.
pub(crate) async fn check_key_state(
    host: &dyn HostPlatform,
) -> Result<FileFingerprint, VaultError> {
    stat_key_state(host)
        .await?
        .ok_or_else(|| key_state_io_failure("check", &host.config_dir().join(KEY_STATE_FILE), None))
}

/// Give a read or metadata failure the recovery context of the token store.
fn key_state_io_failure(action: &str, path: &Path, cause: Option<VaultError>) -> VaultError {
    // Preserve the file's own path and remediation, which differ for an alias.
    let cause = match cause {
        Some(err) if matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EMLINK") =>
        {
            return err;
        }
        cause => cause,
    };
    let code = match &cause {
        Some(VaultError::Filesystem { code, .. }) => code.clone(),
        None => Some("ENOENT".into()),
        _ => None,
    };
    let detail = cause.map_or_else(
        || "the key state file is missing".into(),
        |err| err.to_string(),
    );
    let recovery = if action == "check" && matches!(code.as_deref(), Some("ENOTSUP" | "EOPNOTSUPP"))
    {
        "Use a filesystem that reports file identities for the vault configuration and retry."
    } else {
        "Restore access to keys.enc and .keys.wrap, or restore both from the same backup, then retry."
    };
    VaultError::Filesystem {
        message: format!(
            "Cannot {action} token keys at {}: {}. {recovery}",
            path.display(),
            detail.trim_end_matches('.')
        ),
        path: path.display().to_string(),
        permission: "read".into(),
        code,
    }
}

/// Reload both uses of the same authenticated envelope. Retain the settled
/// key-file reader so pending initialization publications still resolve.
pub(crate) async fn reload_key_state(
    host: &dyn HostPlatform,
) -> Result<(KeyStateSnapshot, RevocationState), VaultError> {
    let path = host.config_dir().join(KEY_STATE_FILE);
    match try_load_raw(host).await.map_err(|err| match err {
        VaultError::Filesystem { .. } => key_state_io_failure("reload", &path, Some(err)),
        err => err,
    })? {
        RawLoad::Absent => Err(key_state_io_failure("reload", &path, None)),
        RawLoad::Corrupt => Err(unusable_key_state(
            "Cannot authenticate or parse token keys",
            &path,
        )),
        RawLoad::Present(parsed, _) => {
            let revocations = revocation_from_raw(&parsed);
            let snapshot =
                snapshot_from_raw(*parsed).map_err(|reason| unusable_key_state(reason, &path))?;
            Ok((snapshot, revocations))
        }
    }
}

/// The usable key material in a decoded store, or why the store is unusable.
///
/// Mirrors the TS `readKeyState` (issues #383, #476): a malformed current key,
/// a previous key or grace expiry that appears without the other, and a
/// malformed previous key whose grace period is still running are all invalid
/// state, never "no previous key": dropping a previous key that tokens may
/// still need would let the next update erase it. An expired previous key can
/// no longer verify anything, so it is dropped unparsed.
fn snapshot_from_raw(parsed: RawKeyState) -> Result<KeyStateSnapshot, &'static str> {
    let current = deserialize_key(parsed.current).ok_or("Invalid current token key")?;

    // The previous key and its grace expiry are written together or not at
    // all; one without the other is invalid state.
    if parsed.previous.is_some() != parsed.grace_period_expires_at.is_some() {
        return Err("Invalid key state: previous and gracePeriodExpiresAt must appear together");
    }

    let mut snapshot = KeyStateSnapshot {
        current,
        previous: None,
        grace_period_expires_at_ms: None,
    };

    if let (Some(prev_raw), Some(expires_at)) = (parsed.previous, parsed.grace_period_expires_at)
        // Only surface the previous key while its grace period is still
        // active; an expired grace period is equivalent to no previous key.
        && time::now_millis() < u128::from(expires_at)
    {
        // `snapshot` (and with it the current key) is dropped, and zeroized,
        // on the error path.
        let previous = deserialize_key(prev_raw).ok_or("Invalid previous token key")?;
        snapshot.previous = Some(previous);
        snapshot.grace_period_expires_at_ms = Some(expires_at);
    }

    Ok(snapshot)
}

/// Load the persisted revocation state for **lease validation** (issue #298).
/// Deliberately a different contract from [`load_key_state`]'s "degrade
/// silently to no state": silence here would be a revocation bypass —
/// "absence is not empty". Every failure mode a lease validator must treat
/// identically — a missing envelope, a broken GCM tag / corrupt payload
/// (modification), or a `revStateGen` lower than `min_rev_state_gen`
/// (rollback/replay) — is surfaced as a [`VaultError::TokenRevoked`] with a
/// message naming which one, rather than collapsed into `None` the way
/// [`load_key_state`] collapses it. Reusing `TokenRevoked` (instead of a new
/// error-taxonomy variant) is deliberate: the safe answer to "can this
/// revocation store be trusted?" being "no" *is* "treat the lease as
/// revoked" — see this crate's error-taxonomy docs for why a new variant
/// would also require WASM/TS parity plumbing this PR does not otherwise
/// need.
///
/// `min_rev_state_gen` is the highest `revStateGen` the caller has itself
/// observed so far in this process's lifetime (`0` on a fresh process/first
/// call) — the caller is the anti-rollback anchor, not this function; see
/// [`crate::vault::VaultKeeper::validate_lease_revocation`].
///
/// **Honest integrity limit** (see also the `keys.enc` module doc): an
/// attacker who can read the vault key can forge a valid GCM tag and a
/// self-consistent `revStateGen`, so this does not defend against full
/// same-UID compromise. It does defend against modification by anything that
/// cannot read the vault key, accidental corruption, partial writes, and
/// off-box manipulation of a synced/backed-up config directory.
pub async fn load_revocation_for_validation(
    host: &dyn HostPlatform,
    min_rev_state_gen: u64,
) -> Result<RevocationState, VaultError> {
    let parsed = match try_load_raw(host).await? {
        RawLoad::Present(parsed, _) => parsed,
        RawLoad::Absent => {
            return Err(VaultError::TokenRevoked {
                message: "Lease refused: no revocation store is persisted (keys.enc is \
                          missing). A signing lease requires a persisted revocation store to \
                          validate against; its absence fails closed rather than being treated \
                          as \"nothing has ever been revoked\". Recovery: restore keys.enc and \
                          .keys.wrap from backup."
                    .to_string(),
            });
        }
        RawLoad::Corrupt => {
            return Err(VaultError::TokenRevoked {
                message: "Lease refused: the revocation store (keys.enc) failed to \
                          authenticate or parse — modified, corrupted, truncated, or wrapped \
                          under a different key. Recovery: restore keys.enc and .keys.wrap \
                          from backup."
                    .to_string(),
            });
        }
    };

    let state = revocation_from_raw(&parsed);
    require_revocation_generation(&state, min_rev_state_gen)?;
    Ok(state)
}

/// Apply the lease rollback guard to a just-read or metadata-verified state.
pub(crate) fn require_revocation_generation(
    state: &RevocationState,
    min_rev_state_gen: u64,
) -> Result<(), VaultError> {
    if state.rev_state_gen < min_rev_state_gen {
        return Err(VaultError::TokenRevoked {
            message: format!(
                "Lease refused: revocation store rollback detected (revStateGen {} is lower \
                 than the {min_rev_state_gen} this process has already observed). Recovery: \
                 restore the latest keys.enc, or re-apply every revocation issued since the \
                 restored copy was taken.",
                state.rev_state_gen
            ),
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Cross-process advisory lock (issue #322) — built entirely on
// [`HostPlatform::try_create_lock_file`]/[`HostPlatform::delete_file`], so it
// works identically under wasm on any host that opts in, exactly like the
// rest of this module.
//
// A single lock guards every read-modify-write of an existing `keys.enc` —
// lease revocations ([`mutate_revocation_state`]) and token-key rotation and
// revocation ([`mutate_key_state`], issue #382) — because the races issues
// #322 and #382 exist to fix are a `rotateKey`/`revokeKey` call overlapping a
// `session revoke` call, or a vault opened earlier writing back a stale copy
// of the key state, not just two calls to the same function.
//
// Writes to an existing store fail closed on a host that cannot create the
// lock file exclusively (`VaultError::LockingNotSupported`): an unlocked
// read-modify-write could still lose a concurrent writer's revocation.
// ---------------------------------------------------------------------------

/// Filename of the advisory lock file, co-located with `keys.enc` in the same
/// config directory.
const REVOCATION_LOCK_FILE: &str = "keys.enc.lock";

/// Filename of the OS-level lock file (see
/// [`HostPlatform::try_lock_exclusive`]) that hosts able to take one hold
/// around the whole `keys.enc.lock` protocol and critical section. Created
/// once and never deleted, so every writer locks the same file. Its name
/// does not start with `keys.enc.lock.`, so the aside-file sweep never
/// touches it.
const OS_LOCK_FILE: &str = "keys.enc.oslock";

/// How long (ms) an unrenewed lock file is treated as abandoned and eligible
/// for takeover by another acquirer — recovers a lock left behind by a
/// process that crashed or panicked mid-critical-section, at the cost of a
/// bounded window during which a still-alive-but-unusually-slow holder could
/// theoretically be pre-empted. 30s is generously longer than this module's
/// own critical sections (a handful of small file I/O calls), so a
/// legitimate holder is never actually still running when this fires in
/// practice.
///
/// Staleness is judged against a wall-clock (`SystemTime`/`Date.now()`)
/// epoch-ms marker, not a monotonic clock, because the marker must be
/// meaningful when read back by a *different* OS process from disk —
/// monotonic clocks have no cross-process shared origin. A backward
/// wall-clock step (NTP correction, manual clock change) would make an
/// abandoned lock look fresh for the size of the step, so a marker more than
/// this far in the *future* is treated as stale too (see [`lock_is_stale`]).
const LOCK_STALE_AFTER_MS: u128 = 30_000;

/// Wall-clock budget for acquiring the lock, on native and wasm32 hosts alike
/// (the TypeScript library uses the same value). Each attempt
/// either succeeds, hits genuine contention from a still-live holder
/// (retried after a jittered back-off pause), or hits a stale lock (taken
/// over, then retried after the same pause). This bounds the total wait so acquisition
/// fails loudly rather than looping forever if something keeps re-contending.
///
/// The budget is measured in elapsed time, not attempts: how long a waiter
/// needs depends on how many writers are queued and how long each holds the
/// lock, and on a loaded CI runner or a slow filesystem (antivirus, slow
/// `fsync`) each critical section can take tens of milliseconds. An attempt
/// count turned that into an effective budget that shrank exactly when the
/// machine was slowest. 10s is ample for many queued writers while staying
/// well below [`LOCK_STALE_AFTER_MS`]. Staleness is judged by the age of the
/// holder's marker, not by how long a waiter has waited, so this budget has
/// no effect on when a lock becomes eligible for takeover.
const LOCK_WAIT_BUDGET_MS: u64 = 10_000;

// Keep the wait budget well below the stale-lock threshold, so a waiter
// queued behind a crashed holder times out (and reports it) rather than
// spending most of its wait on a lock that only becomes eligible for
// takeover much later.
const _: () = assert!((LOCK_WAIT_BUDGET_MS as u128) < LOCK_STALE_AFTER_MS);

/// RAII guard for the key-state lock, returned by [`acquire_lock_within`].
///
/// Release the lock via the explicit async [`LockGuard::release`] — every
/// caller in this module goes through [`with_revocation_lock`], which
/// releases on **every** return from the wrapped critical section, success
/// or error (issue #322 AC: "guard releases on the error/early-return
/// path"), and reports a release that fails.
///
/// Rust has no async `Drop`, so a guard dropped without `release()` — the
/// critical section panicked, or the caller dropped the future while it was
/// pending (task cancellation, a `select!` that lost, a JS promise that was
/// abandoned) — cannot delete the lock file. That is deliberate rather than
/// a gap: a cancelled section may have left host I/O in flight (a rename the
/// host is still performing, a JS promise still pending), so the lock keeps
/// excluding other writers until it is older than [`LOCK_STALE_AFTER_MS`],
/// and the next acquirer then takes it over (see [`take_over_if_stale`]). It
/// never wedges the store permanently. See
/// `cancelled_writer_keeps_excluding_until_its_lock_is_stale` and
/// `panicking_critical_section_is_recovered_by_stale_lock_takeover`.
struct LockGuard<'a> {
    host: &'a dyn HostPlatform,
    lock_path: std::path::PathBuf,
    /// The marker this guard wrote (see [`new_lock_marker`]): a timestamp
    /// plus a random per-holder nonce, so no two holders ever write the same
    /// marker. "The lock file at `lock_path` holds this marker" is what
    /// holding the lock means; the fence and release both check it. If this
    /// holder stalled past [`LOCK_STALE_AFTER_MS`] and another writer took
    /// the lock over, the file now holds that writer's marker and must be
    /// left alone.
    marker: Vec<u8>,
    /// Whether this holder saw its lock missing or being rewritten while it
    /// confirmed it (or adopted it after a taker put it back). A taker may
    /// then still hold a copy it is about to put back, so release leaves a
    /// tombstone for this marker (see [`abandon_marker`]).
    interfered: bool,
}

impl LockGuard<'_> {
    /// What a critical section needs to confirm, just before it publishes,
    /// that this guard still holds the lock.
    fn fence(&self) -> LockFence {
        LockFence {
            lock_path: self.lock_path.clone(),
            marker: self.marker.clone(),
        }
    }

    /// Remove the lock file if it is still this guard's. A lock already
    /// taken over by another writer (or already gone) is left alone and is
    /// not an error; a failure to move our own lock out of the way is
    /// returned.
    ///
    /// Release reads the marker first and touches the lock path only when
    /// it holds this guard's own marker. A holder that was taken over (it
    /// stalled past [`LOCK_STALE_AFTER_MS`]) therefore never moves its
    /// successor's live lock, even for a moment: moving it aside, even to
    /// put it back, would fail the successor's fence and could let a third
    /// writer create the lock in the gap.
    ///
    /// When the marker is ours, release does not delete by path: a writer
    /// that stalled between the read and a delete for longer than
    /// [`LOCK_STALE_AFTER_MS`] would delete the lock of the writer that took
    /// over from it (issue #473). It atomically renames the lock to a name
    /// only this releaser uses and inspects what it moved (see
    /// [`claim_aside`]): its own marker is deleted, and anything else (a
    /// takeover that landed between the read and the rename) is put back.
    ///
    /// A lock missing at release is normally already gone. It can also be
    /// ours, moved aside for a moment by a taker that misjudged it and is
    /// about to put it back, so release looks again a few times before
    /// concluding there is nothing to remove; otherwise the restored lock
    /// would exclude every writer until it went stale.
    ///
    /// Unless release removed its own lock and nothing ever interfered with
    /// it, a taker may still hold a copy it is about to put back, after this
    /// holder has gone. Release then leaves a tombstone for its marker (see
    /// [`abandon_marker`]) so such a phantom lock is reclaimed at once.
    async fn release(self) -> Result<(), VaultError> {
        let (removed_own, result) = self.remove_own_lock().await;
        if self.interfered || !removed_own {
            abandon_marker(self.host, &self.lock_path, &self.marker).await;
        }
        result
    }

    /// The body of [`LockGuard::release`]: also reports whether it deleted
    /// this holder's own lock file.
    async fn remove_own_lock(&self) -> (bool, Result<(), VaultError>) {
        let aside = aside_path(&self.lock_path, "rel", &marker_nonce(&self.marker));
        let mut failure = None;
        for attempt in 0..ACQUIRE_CONFIRM_ATTEMPTS {
            if attempt > 0 {
                pause_before_retry(0).await;
            }
            match self.host.read_file(&self.lock_path).await {
                Ok(current) if current == self.marker => {}
                // Another writer's lock (or one being created right now):
                // ours is gone, and theirs must not be touched.
                Ok(_) => return (false, Ok(())),
                // Missing, or unreadable: look again.
                Err(err) => {
                    failure = Some(err);
                    continue;
                }
            }
            match self.host.rename_file(&self.lock_path, &aside).await {
                Ok(()) => {
                    let marker = self.marker.as_slice();
                    return match claim_aside(self.host, &self.lock_path, &aside, |captured, _| {
                        captured == marker
                    })
                    .await
                    {
                        Ok(removed_own) => (removed_own, Ok(())),
                        Err(err) => (false, Err(err)),
                    };
                }
                Err(err) => failure = Some(err),
            }
        }
        let result = match self.host.read_file(&self.lock_path).await {
            Ok(current) if current == self.marker => Err(failure.unwrap_or_else(|| {
                VaultError::Other(format!(
                    "Could not release the key-state lock at {}",
                    self.lock_path.display()
                ))
            })),
            Ok(_) => Ok(()),
            Err(err) => match self.host.file_exists(&self.lock_path).await {
                Ok(false) => Ok(()),
                Ok(true) | Err(_) => Err(err),
            },
        };
        (false, result)
    }
}

/// A critical section's proof of which lock it holds, checked again
/// immediately before it publishes `keys.enc` (fencing).
///
/// Stale-lock takeover can pre-empt a holder that stalled past
/// [`LOCK_STALE_AFTER_MS`], and a taker that misjudges a fresh lock moves it
/// aside and may fail to put it back (see [`claim_aside`]). Either way the
/// pre-empted writer finds a marker that is not its own here and abandons
/// its write instead of publishing over the new holder's update.
///
/// **Residual window** (issues #459, #473): the check and the `keys.enc`
/// rename that follows it are two host calls, and no portable filesystem
/// primitive makes "publish only while the lock holds my marker" atomic. A
/// lost update does **not** need a long stall. It needs ordinary preemption
/// in the gap between this check and the rename, coinciding with a mistaken
/// move-aside of this holder's lock that lets a second writer acquire: for
/// example, the takeover race in which a lock is recreated between
/// [`take_over_if_stale`]'s confirmation read and its rename (a crashed
/// holder plus three or more waiters), where the mistaken taker's restore
/// loses to a new creator. The second writer then publishes while this
/// holder, already past its check, publishes too.
///
/// **Closed among writers with an OS lock.** Hosts that implement
/// [`HostPlatform::try_lock_exclusive`] (the native CLI host) hold an OS
/// lock on `keys.enc.oslock` around the whole marker protocol and critical
/// section (see [`acquire_os_lock`]). Two such writers are never inside it
/// at once, so neither can move the other's marker lock aside or acquire it
/// while the other is in this gap: among them no update can be lost.
///
/// **Narrowed for mixed fleets.** The TypeScript library and the WASM SDK
/// cannot take an OS lock, so they use the marker protocol alone. When such
/// writers share a directory with each other or with native writers, at
/// most one native writer is inside the protocol at a time, but the window
/// above remains between it and them, and among them. Closing it there
/// needs an OS lock in those runtimes or a compare-and-publish primitive,
/// which the WASM host contract cannot offer today. The check runs after the
/// replacement file is fully written, immediately before the rename, to keep
/// the gap as small as it can be.
struct LockFence {
    lock_path: std::path::PathBuf,
    marker: Vec<u8>,
}

impl LockFence {
    /// Confirm that the lock still holds this writer's marker and that
    /// `keys.enc` still holds exactly `envelope`, the bytes this writer read
    /// under the lock. Fails with [`VaultError::Filesystem`]
    /// (`permission: "lock"`) otherwise, before anything is published.
    async fn confirm(&self, host: &dyn HostPlatform, envelope: &[u8]) -> Result<(), VaultError> {
        let held =
            matches!(host.read_file(&self.lock_path).await, Ok(current) if current == self.marker);
        if !held {
            return Err(VaultError::Filesystem {
                message: format!(
                    "The key-state lock at {} was taken over by another writer before this \
                     update was saved, so nothing was written. Retry the operation",
                    self.lock_path.display()
                ),
                path: self.lock_path.display().to_string(),
                permission: "lock".to_string(),
                code: None,
            });
        }
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let unchanged = matches!(read_if_present(host, &state_path).await, Ok(Some(current)) if current == envelope);
        if !unchanged {
            return Err(VaultError::Filesystem {
                message: format!(
                    "{} changed while this update held the key-state lock, so nothing was \
                     written. Retry the operation",
                    state_path.display()
                ),
                path: state_path.display().to_string(),
                permission: "lock".to_string(),
                code: None,
            });
        }
        Ok(())
    }
}

/// Length, in hex digits, of the per-holder nonce in a lock marker.
const LOCK_NONCE_HEX_LEN: usize = 32;

/// A fresh lock marker: `<epoch ms>-<32 lowercase hex digits>`.
///
/// The timestamp is what [`lock_is_stale`] judges. The random nonce makes
/// every holder's marker unique, so a holder (its fence and its release) and
/// a taker that moved a lock aside can tell one holder's lock from another's
/// even when both were created in the same millisecond (issue #472).
///
/// Compatibility: every runtime that writes this lock (Rust core, TypeScript
/// library, WASM SDK) has, since the release that introduced the empty-marker
/// reclaim (#409), judged a marker that is not purely decimal by the lock
/// file's modification time, which for these markers is the creation time.
/// Those readers therefore still reclaim a stale new-format lock, and this
/// reader still accepts the older purely decimal marker. Releases older than
/// that never reclaim a non-decimal marker; they wait out their budget and a
/// current writer reclaims the lock instead.
fn new_lock_marker() -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; LOCK_NONCE_HEX_LEN / 2];
    getrandom::fill(&mut nonce).map_err(|e| {
        VaultError::Other(format!("Failed to generate a key-state lock nonce: {e}"))
    })?;
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{}-{nonce_hex}", time::now_millis()).into_bytes())
}

/// The creation time a lock marker carries: a bare decimal epoch-ms
/// timestamp (written by older releases) or [`new_lock_marker`]'s
/// `<epoch ms>-<nonce>`. `None` for an empty or malformed marker.
fn marker_created_ms(marker: &[u8]) -> Option<u128> {
    let text = std::str::from_utf8(marker).ok()?.trim();
    let (millis, nonce) = match text.split_once('-') {
        Some((millis, nonce)) => (millis, Some(nonce)),
        None => (text, None),
    };
    if millis.is_empty() || !millis.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(nonce) = nonce
        && (nonce.len() != LOCK_NONCE_HEX_LEN
            || !nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return None;
    }
    millis.parse::<u128>().ok()
}

/// A filesystem-safe token that names the holder of `marker` in the aside
/// file its release uses. Markers are unique per holder, so this is too; an
/// older bare-timestamp marker (never written by this release) or a
/// malformed one falls back to a random token.
fn marker_nonce(marker: &[u8]) -> String {
    std::str::from_utf8(marker)
        .ok()
        .and_then(|text| text.trim().split_once('-'))
        .map(|(_, nonce)| nonce.to_string())
        .filter(|nonce| nonce.len() == LOCK_NONCE_HEX_LEN)
        .unwrap_or_else(random_token)
}

/// 16 random hex digits for an aside name. Aside names only need to differ
/// between writers acting on the lock at the same moment, which 64 random
/// bits make certain in practice. A failing OS random source falls back to
/// the jitter generator, which hashes the time and thread with a
/// per-process random key, rather than failing the takeover.
fn random_token() -> String {
    let mut bytes = [0u8; 8];
    let value = if getrandom::fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        jitter_random()
    };
    format!("{value:016x}")
}

/// Where a taker or releaser moves the lock file while it inspects it:
/// `keys.enc.lock.<token>.<kind>` beside the lock.
fn aside_path(lock_path: &Path, kind: &str, token: &str) -> std::path::PathBuf {
    let mut name = lock_path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".{token}.{kind}"));
    lock_path.with_file_name(name)
}

/// Whether a lock file holding `marker`, last modified at `modified_ms`
/// (when the host can tell), is abandoned at wall-clock time `now_ms`.
///
/// - A marker carrying a creation time (see [`marker_created_ms`]) is stale
///   once that time is more than [`LOCK_STALE_AFTER_MS`] away from `now_ms`
///   in **either** direction. Capping a future-dated marker the same way
///   bounds the wait after a backward clock step (NTP correction, a bad
///   RTC) to the stale threshold instead of the size of the step.
/// - An empty or malformed marker is left by a writer killed between
///   creating the file and writing its marker (creators do not `fsync`), so
///   power loss can leave a zero-byte file too. It is judged by the file's
///   own modification time, with the same two-sided threshold. A host that
///   cannot report modification times (`Ok(None)` from
///   [`HostPlatform::file_modified_ms`]) never reclaims such a file: with no
///   evidence of its age, reclaiming it could admit a second holder.
fn lock_is_stale(marker: &[u8], modified_ms: Option<u64>, now_ms: u128) -> bool {
    match (marker_created_ms(marker), modified_ms) {
        (Some(created_ms), _) => now_ms.abs_diff(created_ms) > LOCK_STALE_AFTER_MS,
        (None, Some(modified_ms)) => now_ms.abs_diff(u128::from(modified_ms)) > LOCK_STALE_AFTER_MS,
        (None, None) => false,
    }
}

/// Inspect a lock file this caller atomically moved from `lock_path` to
/// `aside`, which no other writer touches. If `discard(bytes, modified_ms)`
/// says it is the file the caller meant to remove, delete it. Otherwise it
/// is someone else's live lock that the caller moved by mistake: put it back
/// with an exclusive create (never replacing a lock another writer created
/// meanwhile), then delete the aside copy.
///
/// Putting it back can fail because another writer created a lock in the
/// moment the path was empty. The writer whose lock was moved then no longer
/// holds the lock: its fence ([`LockFence::confirm`]) fails before it
/// publishes, unless it already passed its fence (see [`LockFence`]'s
/// residual window).
///
/// Errors leave the aside file where it is, never deleted and never moved
/// back by rename (a rename replaces, so "move back if the path is free"
/// would be a check-then-act race that could overwrite a lock created in
/// between). That covers a moved entry that cannot be read (nothing tells
/// whose lock it is) and a put-back that fails for a reason other than
/// contention. [`sweep_stale_asides`] removes such a file once it is stale.
async fn claim_aside(
    host: &dyn HostPlatform,
    lock_path: &Path,
    aside: &Path,
    discard: impl FnOnce(&[u8], Option<u64>) -> bool,
) -> Result<bool, VaultError> {
    let captured = host.read_file(aside).await?;
    let modified = host.file_modified_ms(aside).await.ok().flatten();
    let discarded = discard(&captured, modified);
    if !discarded {
        match host.try_create_lock_file(lock_path, &captured).await {
            Ok(()) => {}
            // Lost to a new creator: see above.
            Err(ref err) if is_lock_contention(err) => {}
            Err(err) => return Err(err),
        }
    }
    // Best effort: the lock path is already free (or restored), so a stray
    // aside file only costs disk space until it is swept.
    let _ = host.delete_file(aside).await;
    Ok(discarded)
}

/// Record that the holder of `marker` has stopped using it, by creating the
/// empty tombstone `keys.enc.lock.<nonce>.gone` beside the lock.
///
/// A taker that moved a fresh lock aside by mistake puts it back (see
/// [`claim_aside`]). If its holder has already given that lock up (it saw
/// another writer's marker, failed its fence, or finished), the restored
/// lock is a phantom that nobody will release, and every writer would wait
/// until it went stale. A waiter that finds a lock whose marker has a
/// tombstone takes it over at once (see [`take_over_if_stale`]). Markers
/// are never reused, so a tombstone can only ever match a lock that is
/// abandoned. Best effort: without the tombstone such a phantom is still
/// reclaimed once it is stale. Tombstones are removed by
/// [`sweep_stale_asides`] once stale.
async fn abandon_marker(host: &dyn HostPlatform, lock_path: &Path, marker: &[u8]) {
    if let Some(nonce) = holder_nonce(marker) {
        let _ = host
            .write_file(&aside_path(lock_path, "gone", &nonce), b"", 0o600)
            .await;
    }
}

/// Whether the holder of `marker` has left a tombstone for it (see
/// [`abandon_marker`]). Only a well-formed `<epoch ms>-<nonce>` marker can.
async fn marker_abandoned(host: &dyn HostPlatform, lock_path: &Path, marker: &[u8]) -> bool {
    match holder_nonce(marker) {
        Some(nonce) => matches!(
            host.file_exists(&aside_path(lock_path, "gone", &nonce))
                .await,
            Ok(true)
        ),
        None => false,
    }
}

/// The nonce of a well-formed `<epoch ms>-<nonce>` marker (see
/// [`new_lock_marker`]); `None` for anything else.
fn holder_nonce(marker: &[u8]) -> Option<String> {
    marker_created_ms(marker)?;
    std::str::from_utf8(marker)
        .ok()?
        .trim()
        .split_once('-')
        .map(|(_, nonce)| nonce.to_string())
}

/// Whether `err` is [`HostPlatform::try_create_lock_file`]'s typed
/// contention signal (the lock path already exists).
fn is_lock_contention(err: &VaultError) -> bool {
    matches!(err, VaultError::Filesystem { permission, code, .. }
        if permission == "lock" && code.as_deref() == Some("EEXIST"))
}

/// Whether `name` is one of the aside names [`aside_path`] gives
/// `lock_name`: `<lock_name>.<16 or 32 lowercase hex digits>.<kind>`, where
/// `kind` is `stale` (a taker's), `rel` (a releaser's) or `gone` (a
/// tombstone, see [`abandon_marker`]).
fn is_aside_name(name: &str, lock_name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(lock_name)
        .and_then(|rest| rest.strip_prefix('.'))
    else {
        return false;
    };
    let Some((token, kind)) = rest.split_once('.') else {
        return false;
    };
    matches!(kind, "stale" | "rel" | "gone")
        && matches!(token.len(), 16 | LOCK_NONCE_HEX_LEN)
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `name` is a staging file a host's
/// [`HostPlatform::try_create_lock_file`] writes the marker to before
/// linking it into place: `<lock_name>.<16 lowercase hex digits>.tmp` (the
/// native host, the Node.js WASM host and the TypeScript library all use
/// this name). A creator killed in between leaves it behind.
fn is_lock_staging_name(name: &str, lock_name: &str) -> bool {
    name.strip_prefix(lock_name)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|token| {
            token.len() == 16
                && token
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Delete aside files ([`aside_path`]) left beside `lock_path` by a writer
/// that crashed or failed while it held one, tombstones
/// ([`abandon_marker`]), and lock-creation staging files
/// ([`is_lock_staging_name`]), once they are stale.
///
/// Only names matching those patterns exactly are considered, and only
/// when the host reports a modification time more than
/// [`LOCK_STALE_AFTER_MS`] in the past and the contents (when readable) are
/// a stale lock too. A fresh aside file is one a taker or releaser may be
/// inspecting right now. [`HostPlatform::file_modified_ms`] judges the entry
/// itself and reports `None` for anything other than a regular file (a
/// symbolic link, a FIFO), so such an entry is skipped before anything reads
/// it: the sweep never reads through a link or blocks opening a FIFO.
/// Deletion uses [`HostPlatform::delete_file`], which removes a symbolic
/// link itself rather than its target. Every failure is ignored: the sweep
/// only reclaims disk space.
async fn sweep_stale_asides(host: &dyn HostPlatform, lock_path: &Path) {
    let (Some(dir), Some(lock_name)) = (
        lock_path.parent(),
        lock_path.file_name().and_then(std::ffi::OsStr::to_str),
    ) else {
        return;
    };
    let Ok(names) = host.list_dir(dir).await else {
        return;
    };
    for name in names
        .iter()
        .filter(|name| is_aside_name(name, lock_name) || is_lock_staging_name(name, lock_name))
    {
        let path = dir.join(name);
        let Ok(Some(modified)) = host.file_modified_ms(&path).await else {
            continue;
        };
        let now = time::now_millis();
        if now.saturating_sub(u128::from(modified)) <= LOCK_STALE_AFTER_MS {
            continue;
        }
        if let Ok(contents) = host.read_file(&path).await
            && !lock_is_stale(&contents, Some(modified), now)
        {
            continue;
        }
        let _ = host.delete_file(&path).await;
    }
}

/// Attempt to take over `lock_path` if the lock file currently there is
/// abandoned: stale (see [`lock_is_stale`]), or holding a marker whose
/// holder left a tombstone for it (see [`abandon_marker`]). An unreadable
/// lock file is left alone.
///
/// **Atomicity** (issues #322, #459, #472): several waiters can observe the
/// same stale lock at once. If each deleted what it had judged stale, one
/// could delete the fresh lock that another writer created after a first
/// waiter's takeover, admitting two holders, and a revocation could be lost
/// while its call returned `Ok`. A takeover therefore:
///
/// 1. reads the marker and modification time, and returns if the lock is
///    not stale;
/// 2. reads both again and returns if either changed — a cheap filter that
///    leaves a lock recreated in between alone without touching it;
/// 3. atomically renames the lock file to a name unique to this waiter.
///    Only one renamer can move a given file, so at most one waiter acts on
///    each lock file, and a waiter that lost the race finds nothing to move;
/// 4. judges the file it moved on its own content and age, and deletes it
///    only if that file is itself stale. A fresh lock moved by mistake
///    (recreated between step 2 and step 3) is put back (see
///    [`claim_aside`]).
///
/// Holding the lock means the lock path holds the holder's own unique
/// marker, so the rare restore that loses to a new creator is caught by the
/// displaced holder's fence before it publishes, unless that holder was
/// already between its fence and its `keys.enc` rename (the residual window
/// documented on [`LockFence`]). See
/// `take_over_if_stale_never_deletes_a_lock_recreated_between_its_reads` and
/// `take_over_never_deletes_a_lock_recreated_after_its_confirmation_read`.
async fn take_over_if_stale(host: &dyn HostPlatform, lock_path: &Path) {
    let Ok(existing) = host.read_file(lock_path).await else {
        return;
    };
    let modified = host.file_modified_ms(lock_path).await.ok().flatten();
    let abandoned = marker_abandoned(host, lock_path, &existing).await;
    if !abandoned && !lock_is_stale(&existing, modified, time::now_millis()) {
        return;
    }

    // Re-verify before acting — see the doc comment above.
    let Ok(current) = host.read_file(lock_path).await else {
        // Already gone: a concurrent takeover or a normal release beat us
        // to it.
        return;
    };
    let current_modified = host.file_modified_ms(lock_path).await.ok().flatten();
    if current != existing || current_modified != modified {
        // The lock changed since we decided it was stale, so it is no
        // longer the lock we observed.
        return;
    }

    let aside = aside_path(lock_path, "stale", &random_token());
    if host.rename_file(lock_path, &aside).await.is_err() {
        // Another waiter moved it first, or a holder released it.
        return;
    }
    // An unreadable moved entry was put back (or left aside); either way
    // there is nothing more a waiter can do about it here.
    let _ = claim_aside(host, lock_path, &aside, |captured, captured_modified| {
        (abandoned && captured == existing.as_slice())
            || lock_is_stale(captured, captured_modified, time::now_millis())
    })
    .await;
}

/// How many times [`confirm_acquired`] re-creates a lock it just created
/// and then found missing before giving the attempt up as contention, and
/// how many times release looks for its own lock.
const ACQUIRE_CONFIRM_ATTEMPTS: u32 = 4;

/// After a successful [`HostPlatform::try_create_lock_file`] with `marker`,
/// confirm that the lock path still holds one of `ours` (every marker this
/// acquire call has written, `marker` included) before treating the lock as
/// held (issue #459): a taker that misjudged our brand-new lock may have
/// moved it aside. Returns the marker found when it is ours, and `None`
/// when another writer's marker is there (contention: never touch it),
/// together with whether the lock was ever seen missing or empty (see
/// [`LockGuard`]'s `interfered`).
///
/// - A missing lock means a taker moved ours aside and has not yet put it
///   back (see [`claim_aside`]). Re-creating it with the same marker is safe
///   either way: if the taker puts it back first, the lock holds our marker;
///   if we re-create first, the taker's restore fails and only deletes its
///   aside copy.
/// - An empty lock is one being created right now by a host without hard
///   links (exclusive create, then write), possibly a taker restoring a
///   lock it moved by mistake. It is not yet contention: read again, within
///   the acquire wait budget.
async fn confirm_acquired(
    host: &dyn HostPlatform,
    lock_path: &Path,
    marker: &[u8],
    ours: &[Vec<u8>],
    wait: &LockWait,
) -> Result<(Option<Vec<u8>>, bool), VaultError> {
    let mut recreated = 0;
    let mut interfered = false;
    loop {
        match host.read_file(lock_path).await {
            Ok(current) if current.is_empty() => {
                interfered = true;
                if wait.exhausted() {
                    return Ok((None, interfered));
                }
            }
            Ok(current) => {
                return Ok((ours.iter().find(|m| **m == current).cloned(), interfered));
            }
            Err(err) => {
                interfered = true;
                if recreated == ACQUIRE_CONFIRM_ATTEMPTS {
                    // Still unreadable while present: our own new lock must
                    // be readable, so this is a genuine failure.
                    let missing = matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "ENOENT")
                        || !matches!(host.file_exists(lock_path).await, Ok(true));
                    return if missing || !matches!(err, VaultError::Filesystem { .. }) {
                        Ok((None, interfered))
                    } else {
                        Err(err)
                    };
                }
                recreated += 1;
                // Missing (or replaced while being read): put our marker
                // back. A lock already there, ours restored or another
                // writer's, is read on the next pass.
                match host.try_create_lock_file(lock_path, marker).await {
                    Ok(()) => continue,
                    Err(ref err) if is_lock_contention(err) => {}
                    Err(other) => return Err(other),
                }
            }
        }
        pause_before_retry(0).await;
    }
}

/// Base delay for [`pause_before_retry`]: the ceiling of the pause after
/// the first contended attempt. Later ceilings double up to
/// [`RETRY_PAUSE_MAX_MS`] (see [`retry_pause_ms`]).
const RETRY_PAUSE_MS: u64 = 2;

/// Upper bound on a single [`pause_before_retry`] delay.
///
/// Kept small because the critical sections this lock guards are a handful
/// of small file I/O calls: a long pause mostly leaves the lock idle while
/// every waiter sleeps. The total wait is bounded separately, by elapsed
/// time ([`LOCK_WAIT_BUDGET_MS`]), so this cap only trades wake-ups against
/// idle lock time and does not shrink how long a waiter is willing to wait.
const RETRY_PAUSE_MAX_MS: u64 = 16;

/// Delay before retry number `attempt` (0-based), using "equal jitter": the
/// ceiling is `RETRY_PAUSE_MS` doubled per attempt and capped at
/// [`RETRY_PAUSE_MAX_MS`], and the pause is drawn uniformly from
/// `[ceiling / 2, ceiling]` using `random`.
///
/// Without jitter, writers that start together follow the same schedule,
/// wake in a burst, one wins, and the rest sleep again in lockstep, leaving
/// the lock idle for most of each pause. Keeping the lower half of the
/// ceiling as a floor stops jitter from collapsing pauses towards zero and
/// busy-spinning.
fn retry_pause_ms(attempt: u32, random: u64) -> u64 {
    // Clamp the shift amount first: shifting a u64 by 64 or more panics in
    // debug builds (and masks the shift amount in release). 2 << 16 is
    // already far above the cap, so clamping there loses nothing.
    let ceiling = (RETRY_PAUSE_MS << attempt.min(16)).min(RETRY_PAUSE_MAX_MS);
    let floor = ceiling / 2;
    floor + random % (ceiling - floor + 1)
}

/// A random `u64` for retry jitter. Jitter is a throughput optimisation,
/// not a correctness or security property, so a failure of the OS random
/// source must not fail lock acquisition. It also must not fall back to a
/// constant, which would put every waiter back in lockstep, so the fallback
/// hashes the current time and thread id with a per-process random key.
fn jitter_random() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        return u64::from_le_bytes(bytes);
    }
    use std::hash::BuildHasher;
    let state = std::collections::hash_map::RandomState::new();
    #[cfg(not(target_arch = "wasm32"))]
    {
        state.hash_one((
            time::now_millis(),
            std::time::Instant::now(),
            std::thread::current().id(),
        ))
    }
    #[cfg(target_arch = "wasm32")]
    {
        state.hash_one(time::now_millis())
    }
}

/// Pause briefly between lock-acquisition retries, without blocking the
/// calling OS/executor thread.
///
/// This crate is platform-agnostic (native and wasm32 both build it) and
/// deliberately does not take a real async-runtime dependency (e.g. `tokio`
/// is a dev-only dependency here — see `Cargo.toml`) so it stays usable from
/// any host's own executor, including the WASM/JS bridge's. That rules out
/// `tokio::time::sleep`. It also rules back in `std::thread::sleep`, which
/// blocks whatever OS thread happens to be polling this future — on
/// `NativeHostPlatform`, that thread is a `tokio` worker shared with every
/// other task the CLI process is running, so a blocking sleep there stalls
/// unrelated work for the pause's duration, not just this lock's contention
/// loop.
///
/// # Native: a genuinely non-blocking async sleep
///
/// Spawns a short-lived helper OS thread that sleeps and then wakes this
/// future's `Waker`, so the polling task returns `Pending` immediately and
/// the executor is free to run other work in the meantime — a small
/// hand-rolled `Future` rather than a runtime-provided timer, since no async
/// runtime is a real dependency of this crate. This only ever runs on actual
/// lock contention (bounded by [`LOCK_WAIT_BUDGET_MS`]), so the per-attempt
/// cost of a helper thread is acceptable.
///
/// # WASM: the JavaScript event loop's timer
///
/// `std::thread::spawn` is unavailable on `wasm32-unknown-unknown` (no OS
/// threads). The wasm32 implementation instead awaits a promise resolved by
/// the JS global `setTimeout`, so the event loop — including the lock
/// holder's own pending host I/O — keeps running while this waiter backs
/// off. See the wasm32 [`pause_before_retry`].
#[cfg(not(target_arch = "wasm32"))]
async fn pause_before_retry(attempt: u32) {
    let pause_ms = retry_pause_ms(attempt, jitter_random());
    use std::sync::{Arc, Mutex};

    use std::task::Waker;

    struct SleepState {
        done: bool,
        waker: Option<Waker>,
    }

    struct Sleep(Arc<Mutex<SleepState>>);

    impl std::future::Future for Sleep {
        type Output = ();

        fn poll(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.done {
                std::task::Poll::Ready(())
            } else {
                state.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        }
    }

    let state = Arc::new(Mutex::new(SleepState {
        done: false,
        waker: None,
    }));
    let thread_state = Arc::clone(&state);
    let spawned = std::thread::Builder::new().spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(pause_ms));
        let mut state = thread_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.done = true;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    });
    if spawned.is_err() {
        // The OS refused a new thread (e.g. a process or cgroup thread
        // limit). Fall back to a short blocking sleep rather than panic or
        // retry without pausing: it briefly stalls this executor thread, but
        // keeps the back-off and still bounds the wait. Then yield once, so
        // a single-threaded executor can still run other tasks (including a
        // suspended lock holder) between retries.
        std::thread::sleep(std::time::Duration::from_millis(pause_ms));
        struct YieldOnce(bool);
        impl std::future::Future for YieldOnce {
            type Output = ();
            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<()> {
                if self.0 {
                    std::task::Poll::Ready(())
                } else {
                    self.0 = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }
        }
        YieldOnce(false).await;
        return;
    }

    Sleep(state).await;
}
/// wasm32 back-off: wait `retry_pause_ms` on the JS event loop via the global
/// `setTimeout`. A JS environment without `setTimeout` still yields to the
/// event loop once (the promise resolves on the microtask queue) rather than
/// spinning synchronously.
#[cfg(target_arch = "wasm32")]
async fn pause_before_retry(attempt: u32) {
    use js_sys::wasm_bindgen::{JsCast, JsValue};
    use js_sys::{Function, Promise, Reflect};

    let pause_ms = retry_pause_ms(attempt, jitter_random());
    let promise = Promise::new(&mut |resolve: Function, _reject: Function| {
        let scheduled = Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|set_timeout| set_timeout.dyn_into::<Function>().ok())
            .is_some_and(|set_timeout| {
                // `pause_ms` is at most RETRY_PAUSE_MAX_MS, so the f64 is exact.
                #[allow(clippy::cast_precision_loss)]
                let delay = JsValue::from_f64(pause_ms as f64);
                set_timeout
                    .call2(&JsValue::UNDEFINED, &resolve, &delay)
                    .is_ok()
            });
        if !scheduled {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
    });
    // The promise never rejects; either outcome means the pause is over.
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// Tracks how long [`acquire_lock_within`] has been waiting, in elapsed
/// time: a monotonic clock on native hosts, and the JS wall clock
/// (`Date.now()`) on wasm32, which has no monotonic clock in this crate's
/// dependency set. A backward wall-clock step on wasm32 can only lengthen the
/// wait, never skip it.
struct LockWait {
    #[cfg(not(target_arch = "wasm32"))]
    started: std::time::Instant,
    #[cfg(target_arch = "wasm32")]
    started_ms: u128,
    budget_ms: u64,
    attempts: u32,
}

impl LockWait {
    fn start(budget_ms: u64) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started: std::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            started_ms: time::now_millis(),
            budget_ms,
            attempts: 0,
        }
    }

    fn record_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    fn elapsed_ms(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started.elapsed().as_millis()
        }
        #[cfg(target_arch = "wasm32")]
        {
            time::now_millis().saturating_sub(self.started_ms)
        }
    }

    fn exhausted(&self) -> bool {
        self.elapsed_ms() >= u128::from(self.budget_ms)
    }

    fn describe(&self) -> String {
        format!("{} attempts over {}ms", self.attempts, self.elapsed_ms())
    }
}

/// Acquire the `keys.enc.lock` marker lock alone (without the OS-level lock
/// [`with_revocation_lock_outcome`] also takes), with the production wait
/// budget. Tests use it to play a holder.
#[cfg(test)]
async fn acquire_lock(host: &dyn HostPlatform) -> Result<LockGuard<'_>, VaultError> {
    acquire_lock_within(host, LockWait::start(LOCK_WAIT_BUDGET_MS)).await
}

/// Acquire the `keys.enc.lock` marker lock, with a bounded wait and
/// stale-lock takeover, within the wait bound supplied by the caller (the
/// production [`LOCK_WAIT_BUDGET_MS`], less any time spent on the OS-level
/// lock; tests pass a short budget to exercise the timeout path).
///
/// A host that cannot create the lock file exclusively
/// ([`VaultError::LockingNotSupported`]) fails the write: proceeding unlocked
/// could lose a concurrent writer's revocation.
///
/// **Adopting our own earlier lock.** Every marker this call writes is
/// remembered. A taker that moved one of them aside by mistake can put it
/// back after this call has already given that attempt up as contention
/// (for example: taker W1 moves our lock aside, W4 creates the lock, our
/// confirmation sees W4's marker, W4 releases, then W1's restore lands).
/// Nobody else believes they hold that lock, so if it is left alone every
/// writer waits until it is stale. When the lock path holds one of our own
/// markers, this call adopts it instead.
///
/// When this call ends, it leaves a tombstone for every marker it gave up
/// (see [`abandon_marker`]), so a restore that lands after it has returned
/// (it acquired with a later marker, or ran out of budget) is reclaimed by
/// the next waiter at once instead of blocking writers until it is stale.
/// Only a tombstone write that fails leaves that availability residual
/// (at most [`LOCK_STALE_AFTER_MS`]); it never admits a second holder.
async fn acquire_lock_within(
    host: &dyn HostPlatform,
    mut wait: LockWait,
) -> Result<LockGuard<'_>, VaultError> {
    let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
    if !host.supports_atomic_rename() {
        return Err(VaultError::LockingNotSupported {
            message: format!(
                "Cannot update key state in {}: the key-state lock requires an atomic \
                 HostPlatform::rename_file (renameFile on a WASM host) that fails when the \
                 source is missing, and this host does not declare one \
                 (HostPlatform::supports_atomic_rename).",
                host.config_dir().display()
            ),
        });
    }
    // Every marker this call has written, and those it gave up after
    // seeing another writer's marker in their place (a taker may still put
    // one of those back, so they are tombstoned when this call ends).
    let mut ours: Vec<Vec<u8>> = Vec::new();
    let mut given_up: Vec<Vec<u8>> = Vec::new();

    loop {
        let attempt = wait.attempts;
        wait.record_attempt();
        let marker = new_lock_marker()?;
        ours.push(marker.clone());
        match host.try_create_lock_file(&lock_path, &marker).await {
            Ok(()) => {
                let (held, interfered) =
                    match confirm_acquired(host, &lock_path, &marker, &ours, &wait).await {
                        Ok(confirmed) => confirmed,
                        Err(err) => {
                            given_up.push(marker);
                            abandon_markers(host, &lock_path, &given_up).await;
                            return Err(err);
                        }
                    };
                if let Some(held) = held {
                    // An earlier marker of ours, put back by a mistaken
                    // taker, replaced the one just created: that one was
                    // moved aside, and its taker may still put it back after
                    // this writer has gone, so it is tombstoned. The adopted
                    // lock was interfered with as well.
                    let interfered = interfered || held != marker;
                    if held != marker {
                        given_up.push(marker);
                    }
                    given_up.retain(|m| *m != held);
                    return Ok(acquired(host, lock_path, held, interfered, &given_up).await);
                }
                // Another writer holds the lock after all. Its marker is
                // there now, not ours, so there is nothing of ours to
                // clean up; wait and retry like any other contention.
                given_up.push(marker);
                if wait.exhausted() {
                    abandon_markers(host, &lock_path, &given_up).await;
                    return Err(lock_timeout(&lock_path, &wait));
                }
                pause_before_retry(attempt).await;
            }
            Err(VaultError::LockingNotSupported { message }) => {
                abandon_markers(host, &lock_path, &given_up).await;
                return Err(VaultError::LockingNotSupported {
                    message: format!(
                        "Cannot update key state in {}: writes to keys.enc require exclusive \
                         lock-file creation (HostPlatform::try_create_lock_file, or \
                         tryCreateLockFile on a WASM host). {message}",
                        host.config_dir().display()
                    ),
                });
            }
            // Contention: someone else currently holds this lock, or a
            // mistaken taker has just put back one of ours (see above).
            Err(ref err) if is_lock_contention(err) => {
                if let Ok(current) = host.read_file(&lock_path).await
                    && ours.contains(&current)
                {
                    given_up.retain(|m| *m != current);
                    return Ok(acquired(host, lock_path, current, true, &given_up).await);
                }
                take_over_if_stale(host, &lock_path).await;
                if wait.exhausted() {
                    abandon_markers(host, &lock_path, &given_up).await;
                    return Err(lock_timeout(&lock_path, &wait));
                }
                // Pause even after a stale-lock takeover. Retrying at once
                // would land a fresh lock inside the window between a
                // concurrent taker's confirmation read and its rename (see
                // `take_over_if_stale`), making a mistaken move (and its
                // restore) far more likely, and a stale lock that cannot be
                // removed would turn into a busy loop that never yields the
                // executor thread.
                pause_before_retry(attempt).await;
            }
            // A genuine failure (not contention) — e.g. permission denied,
            // disk full. Propagate rather than retry.
            Err(other) => {
                abandon_markers(host, &lock_path, &given_up).await;
                return Err(other);
            }
        }
    }
}

/// The guard for a lock this writer now holds with `marker`, after
/// tombstoning the markers it gave up (see [`abandon_marker`]) and an
/// opportunistic sweep of stale aside files (see [`sweep_stale_asides`]).
async fn acquired<'a>(
    host: &'a dyn HostPlatform,
    lock_path: std::path::PathBuf,
    marker: Vec<u8>,
    interfered: bool,
    given_up: &[Vec<u8>],
) -> LockGuard<'a> {
    abandon_markers(host, &lock_path, given_up).await;
    sweep_stale_asides(host, &lock_path).await;
    LockGuard {
        host,
        lock_path,
        marker,
        interfered,
    }
}

/// [`abandon_marker`] for each of `markers`.
async fn abandon_markers(host: &dyn HostPlatform, lock_path: &Path, markers: &[Vec<u8>]) {
    for marker in markers {
        abandon_marker(host, lock_path, marker).await;
    }
}

/// The error for a waiter that ran out of [`LOCK_WAIT_BUDGET_MS`].
fn lock_timeout(lock_path: &Path, wait: &LockWait) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "Timed out waiting for the key-state lock at {} after {}. Another \
             vaultkeeper process is updating key state; retry the operation. A \
             lock left by a process that crashed is reclaimed automatically \
             once it is more than {}s old, so do not delete it by hand",
            lock_path.display(),
            wait.describe(),
            LOCK_STALE_AFTER_MS / 1000
        ),
        path: lock_path.display().to_string(),
        permission: "lock".to_string(),
        code: Some("EEXIST".to_string()),
    }
}

/// Run `critical_section` with the key-state lock held, releasing the lock
/// before this function returns whether `critical_section` succeeds or
/// fails. `critical_section` receives the [`LockFence`] it must confirm
/// immediately before publishing.
///
/// Returns the critical section's own result and, separately, the outcome
/// of releasing the lock, so a caller whose update was saved can adopt it
/// before reporting a failed release (see [`release_failure`]). Fails only
/// when the lock cannot be acquired.
async fn with_revocation_lock_outcome<T, F, Fut>(
    host: &dyn HostPlatform,
    critical_section: F,
) -> Result<(Result<T, VaultError>, Result<(), VaultError>), VaultError>
where
    F: FnOnce(LockFence) -> Fut,
    Fut: std::future::Future<Output = Result<T, VaultError>>,
{
    let mut wait = LockWait::start(LOCK_WAIT_BUDGET_MS);
    // Taken first and released last, so the whole marker protocol, the
    // read-modify-write and the publication run under it (see
    // `acquire_os_lock`).
    let os_lock = acquire_os_lock(host, &mut wait).await?;
    let guard = acquire_lock_within(host, wait).await?;
    let lock_path = guard.lock_path.clone();
    let result = critical_section(guard.fence()).await;
    let released = guard
        .release()
        .await
        .map_err(|err| release_failure(&lock_path, &err));
    drop(os_lock);
    Ok((result, released))
}

/// Take the OS-level exclusive lock on [`OS_LOCK_FILE`] when the host can
/// (see [`HostPlatform::try_lock_exclusive`]), waiting within `wait`'s
/// budget, which the `keys.enc.lock` acquisition that follows then shares.
///
/// Returns `None` when the host has no OS lock: the marker protocol alone
/// then excludes writers, as it does for the TypeScript library and the
/// WASM SDK. Any other host failure is returned, so a write never proceeds
/// without a lock the host claims to support.
///
/// Why both locks: the marker protocol has a residual window between
/// [`LockFence::confirm`] and the `keys.enc` rename (issue #459). Writers
/// that hold the OS lock never overlap, so no other writer of that kind can
/// take the marker lock over, move it aside, or acquire it while one of them
/// is in that window. The OS lock is released by the OS when its holder
/// exits or crashes, so it never needs takeover. The marker lock stays
/// inside it so that writers without an OS lock still exclude, and are
/// excluded by, these writers.
async fn acquire_os_lock(
    host: &dyn HostPlatform,
    wait: &mut LockWait,
) -> Result<Option<Box<dyn Send>>, VaultError> {
    let os_lock_path = host.config_dir().join(OS_LOCK_FILE);
    loop {
        let attempt = wait.attempts;
        match host.try_lock_exclusive(&os_lock_path).await {
            Ok(Some(guard)) => return Ok(Some(guard)),
            Ok(None) => {
                wait.record_attempt();
                if wait.exhausted() {
                    return Err(os_lock_timeout(&os_lock_path, wait));
                }
                pause_before_retry(attempt).await;
            }
            Err(VaultError::LockingNotSupported { .. }) => return Ok(None),
            Err(other) => return Err(other),
        }
    }
}

/// The error for a waiter that ran out of [`LOCK_WAIT_BUDGET_MS`] waiting
/// for the OS-level lock. Same shape as [`lock_timeout`], so callers treat
/// both alike.
fn os_lock_timeout(os_lock_path: &Path, wait: &LockWait) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "Timed out waiting for the key-state lock at {} after {}. Another \
             vaultkeeper process is updating key state; retry the operation. This \
             lock is released by the operating system when its holder exits, so do \
             not delete it",
            os_lock_path.display(),
            wait.describe(),
        ),
        path: os_lock_path.display().to_string(),
        permission: "lock".to_string(),
        code: Some("EEXIST".to_string()),
    }
}

/// The error for a lock that could not be released after a saved update. It
/// says the update itself was persisted, so the caller does not retry
/// blindly. Release leaves a tombstone for a lock it could not remove (see
/// [`abandon_marker`]), so the next writer normally reclaims it at once; only
/// if that tombstone could not be written either do other writers wait
/// until the lock is reclaimed as stale.
fn release_failure(lock_path: &Path, err: &VaultError) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "The key-state update was saved, but releasing the lock at {} failed: {err}. \
             The next writer normally reclaims the lock at once; if it cannot, the lock \
             is reclaimed once it is more than {}s old, so do not delete it by hand",
            lock_path.display(),
            LOCK_STALE_AFTER_MS / 1000
        ),
        path: lock_path.display().to_string(),
        permission: "lock".to_string(),
        code: None,
    }
}

/// [`with_revocation_lock_outcome`] folded into one result. When the critical
/// section failed, its error is returned (it is the more useful one); when it
/// succeeded, a failed release is returned.
async fn with_revocation_lock<T, F, Fut>(
    host: &dyn HostPlatform,
    critical_section: F,
) -> Result<T, VaultError>
where
    F: FnOnce(LockFence) -> Fut,
    Fut: std::future::Future<Output = Result<T, VaultError>>,
{
    let (result, released) = with_revocation_lock_outcome(host, critical_section).await?;
    let value = result?;
    released?;
    Ok(value)
}

/// Read-modify-write a mutation into the persisted revocation state, without
/// disturbing whatever key material (`current`/`previous`/grace period) is on
/// disk at write time — the counterpart a `rotateKey`/`revokeKey` write must
/// not clobber, and vice versa (issue #298 AC10).
///
/// **Concurrency** (issues #322, #382): runs under the key-state lock
/// [`with_revocation_lock`] acquires, shared with token-key rotation and
/// revocation, so two writers whose read-modify-write windows genuinely
/// overlap never race last-writer-wins: the second acquirer waits (bounded
/// by elapsed time, with stale-lock takeover for an abandoned holder) until
/// the first releases. See `crates/vaultkeeper-cli/src/host.rs`'s
/// `ac10_genuinely_concurrent_revoke_and_rotate_lose_neither_mutation` and
/// `ac10_many_genuinely_concurrent_revokers_lose_no_mutation` for the tests
/// that prove this against real OS threads and a real filesystem.
///
/// A host that does not implement [`HostPlatform::try_create_lock_file`]
/// gets [`VaultError::LockingNotSupported`] instead of an unlocked write.
///
/// Requires that key state has already been persisted at least once (i.e.
/// [`crate::vault::VaultKeeper::init`] has run against this config dir) —
/// there is nothing meaningful to revoke against before any key material
/// exists. A genuinely corrupt store is also refused rather than silently
/// reset to empty: a reset here would silently discard real revocations
/// rather than merely refuse to validate against them.
pub async fn mutate_revocation_state(
    host: &dyn HostPlatform,
    mutate: impl FnOnce(&mut RevocationState),
) -> Result<RevocationState, VaultError> {
    with_revocation_lock(host, |fence| {
        mutate_revocation_state_locked(host, fence, mutate)
    })
    .await
}

async fn mutate_revocation_state_locked(
    host: &dyn HostPlatform,
    fence: LockFence,
    mutate: impl FnOnce(&mut RevocationState),
) -> Result<RevocationState, VaultError> {
    let (parsed, envelope) = load_existing_raw(host, "revoke").await?;

    let mut revocation = revocation_from_raw(&parsed);
    mutate(&mut revocation);

    write_raw_state(
        host,
        parsed.current,
        parsed.previous,
        parsed.grace_period_expires_at,
        &revocation,
        Some(&Replace {
            fence: &fence,
            envelope: &envelope,
        }),
    )
    .await?;

    Ok(revocation)
}

/// Load the authenticated on-disk state that a read-modify-write starts
/// from. A missing store or one that fails to authenticate/parse refuses the
/// write: there is nothing to update, or writing forward would discard
/// whatever revocation state the unreadable envelope holds.
async fn load_existing_raw(
    host: &dyn HostPlatform,
    action: &str,
) -> Result<(Box<RawKeyState>, Vec<u8>), VaultError> {
    match try_load_raw(host).await? {
        RawLoad::Present(parsed, envelope) => Ok((parsed, envelope)),
        RawLoad::Absent => Err(VaultError::Other(format!(
            "Cannot {action}: no key state has been persisted yet. Initialize the vault \
             first (e.g. run `vaultkeeper doctor`)."
        ))),
        RawLoad::Corrupt => {
            let state_path = host.config_dir().join(KEY_STATE_FILE);
            Err(VaultError::Decryption {
                message: format!(
                    "Cannot {action}: keys.enc failed to authenticate or parse. Writing forward \
                     would silently discard whatever revocation state it might contain and \
                     un-revoke every outstanding lease. Restore keys.enc and .keys.wrap, \
                     together with the signing/ identities sealed under .keys.wrap, from the \
                     same backup before retrying."
                ),
                path: state_path.display().to_string(),
            })
        }
    }
}

/// Apply a token-key mutation (rotation or emergency revocation) to the
/// **authoritative on-disk** key state, under the key-state lock, and return
/// the manager that now matches what was persisted (issue #382).
///
/// The mutation starts from what `keys.enc` holds at the moment the lock is
/// held, never from a caller's in-memory snapshot, so a vault opened before
/// another process revoked or rotated a key cannot write the revoked key back
/// or discard the newer lease revocations. The revocation portion is carried
/// forward, with `rev_state_gen` bumped so a validator that observed this
/// write rejects a restored copy from before it (rollback detection, the
/// same anchor lease revocations use).
///
/// Fails without writing when the store is missing or corrupt (see
/// [`load_existing_raw`]), when `mutate` fails (e.g.
/// [`VaultError::RotationInProgress`] because another process already
/// rotated), when the host cannot lock, or when the lock was taken over or
/// `keys.enc` changed before publication (see [`LockFence`]).
///
/// On success, returns the published manager together with the outcome of
/// releasing the lock: a caller adopts the manager first, since the update
/// was saved even when the release failed.
pub(crate) async fn mutate_key_state(
    host: &dyn HostPlatform,
    mutate: impl FnOnce(&mut KeyManager) -> Result<(), VaultError>,
) -> Result<(KeyManager, Result<(), VaultError>), VaultError> {
    let (result, released) = with_revocation_lock_outcome(host, |fence| async move {
        let (parsed, envelope) = load_existing_raw(host, "update the token keys").await?;
        let mut revocation = revocation_from_raw(&parsed);
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let snapshot =
            snapshot_from_raw(*parsed).map_err(|reason| unusable_key_state(reason, &state_path))?;
        let mut manager = KeyManager::new();
        manager.hydrate(snapshot);
        mutate(&mut manager)?;
        revocation.rev_state_gen = revocation.rev_state_gen.saturating_add(1);
        write_snapshot(
            host,
            &manager.snapshot()?,
            &revocation,
            Some(&Replace {
                fence: &fence,
                envelope: &envelope,
            }),
        )
        .await?;
        Ok(manager)
    })
    .await?;
    Ok((result?, released))
}

/// Create the persisted key state from `snapshot`. The state file and its
/// wrapping key are both written owner-only (`0o600`).
///
/// **Create-only** (issue #382): an existing store is never replaced from a
/// caller-held snapshot. A snapshot taken before another process revoked or
/// rotated a key would otherwise write the revoked key back. An existing
/// store fails with [`VaultError::Filesystem`] (`code: Some("EEXIST")`);
/// update it through [`crate::vault::VaultKeeper::rotate_key`] /
/// [`crate::vault::VaultKeeper::revoke_key`], which read-modify-write the
/// on-disk state under the key-state lock. A corrupt store fails with the
/// typed [`VaultError::Decryption`] error lease revocations use. Publication
/// is single-winner (create-if-absent), so two concurrent first writers
/// cannot both succeed.
pub async fn save_key_state(
    host: &dyn HostPlatform,
    snapshot: &KeyStateSnapshot,
) -> Result<(), VaultError> {
    let state_path = host.config_dir().join(KEY_STATE_FILE);
    let exists = || VaultError::Filesystem {
        message: format!(
            "Key state already exists at {}; save_key_state only creates it. Update an \
             existing store with VaultKeeper::rotate_key or VaultKeeper::revoke_key",
            state_path.display()
        ),
        path: state_path.display().to_string(),
        permission: "write".to_string(),
        code: Some("EEXIST".to_string()),
    };
    match try_load_raw(host).await? {
        RawLoad::Present(..) => return Err(exists()),
        RawLoad::Corrupt => {
            return Err(VaultError::Decryption {
                message: format!(
                    "Cannot persist key state: {}",
                    unusable_key_state_message(&state_path)
                ),
                path: state_path.display().to_string(),
            });
        }
        RawLoad::Absent => {}
    }
    if write_snapshot(host, snapshot, &RevocationState::default(), None).await? {
        Ok(())
    } else {
        Err(exists())
    }
}

/// An existing `keys.enc` that cannot be authenticated or parsed fails closed:
/// replacing it would discard its revocation state. Say how to recover.
fn unusable_key_state_message(state_path: &Path) -> String {
    format!(
        "Cannot load published key state: {}",
        unusable_key_state_guidance(state_path)
    )
}

fn unusable_key_state_guidance(state_path: &Path) -> String {
    format!(
        "{} exists but cannot be authenticated or parsed with .keys.wrap, so vaultkeeper \
         will not replace it. Restore keys.enc and .keys.wrap, together with the signing/ \
         identities sealed under .keys.wrap, from the same backup, or delete keys.enc to start \
         a fresh key state; every token issued so far then stops working",
        state_path.display()
    )
}

/// [`unusable_key_state_message`] with the specific reason first, worded as
/// the TS library's `unusableKeyState`.
fn unusable_key_state(reason: &str, state_path: &Path) -> VaultError {
    VaultError::Decryption {
        message: format!("{reason}. {}", unusable_key_state_guidance(state_path)),
        path: state_path.display().to_string(),
    }
}

/// Whether a host read failed because the path is not a regular file: a
/// directory (`EISDIR`), or a link or special file a no-follow read refused
/// (`ELOOP`).
fn is_not_regular_file(err: &VaultError) -> bool {
    matches!(
        err,
        VaultError::Filesystem { code: Some(code), .. } if code == "EISDIR" || code == "ELOOP"
    )
}

/// A directory (or other non-regular file) at `keys.enc` is not a key store,
/// but it is not an absent one either: it must neither be read as one nor
/// replaced (issues #383, #476). Worded as the TS library's `readStateFile`.
fn not_regular_state_file(state_path: &Path) -> VaultError {
    VaultError::Decryption {
        message: format!(
            "{} is not a regular file, so vaultkeeper will not read or replace it. Move it \
             aside and restore keys.enc and .keys.wrap, together with the signing/ identities \
             sealed under .keys.wrap, from the same backup, or remove it to start a fresh key \
             state; every token issued so far then stops working",
            state_path.display()
        ),
        path: state_path.display().to_string(),
    }
}

pub(crate) async fn initialize_key_state(
    host: &dyn HostPlatform,
    snapshot: KeyStateSnapshot,
) -> Result<KeyStateSnapshot, VaultError> {
    // An existing unreadable record is not an invitation to create a new wrap key.
    // A concurrent winner may have appeared since the caller's initial read.
    let state_path = host.config_dir().join(KEY_STATE_FILE);
    let present = read_if_present(host, &state_path).await.map_err(|err| {
        if is_not_regular_file(&err) {
            not_regular_state_file(&state_path)
        } else {
            err
        }
    })?;
    if present.is_some() {
        return load_published_key_state(host).await;
    }
    if write_snapshot(host, &snapshot, &RevocationState::default(), None).await? {
        return Ok(snapshot);
    }
    load_published_key_state(host).await
}

/// Load a key state that is known to have been published, failing closed
/// with recovery guidance (and the specific reason, when there is one) if it
/// is unusable.
async fn load_published_key_state(host: &dyn HostPlatform) -> Result<KeyStateSnapshot, VaultError> {
    let state_path = host.config_dir().join(KEY_STATE_FILE);
    match try_load_raw(host).await? {
        RawLoad::Present(parsed, _) => {
            snapshot_from_raw(*parsed).map_err(|reason| unusable_key_state(reason, &state_path))
        }
        RawLoad::Absent | RawLoad::Corrupt => Err(VaultError::Decryption {
            message: unusable_key_state_message(&state_path),
            path: state_path.display().to_string(),
        }),
    }
}

/// How [`write_raw_state`] replaces an existing `keys.enc`: only while the
/// writer still holds the lock it read `envelope` under, and `keys.enc` still
/// holds `envelope`.
struct Replace<'a> {
    fence: &'a LockFence,
    envelope: &'a [u8],
}

async fn write_snapshot(
    host: &dyn HostPlatform,
    snapshot: &KeyStateSnapshot,
    revocation: &RevocationState,
    replace: Option<&Replace<'_>>,
) -> Result<bool, VaultError> {
    write_raw_state(
        host,
        serialize_key(&snapshot.current),
        snapshot.previous.as_ref().map(serialize_key),
        match (&snapshot.previous, snapshot.grace_period_expires_at_ms) {
            (Some(_), Some(expiry)) => Some(expiry),
            _ => None,
        },
        revocation,
        replace,
    )
    .await
}

/// Shared envelope-encrypt-and-atomically-write path for both
/// [`save_key_state`] and [`mutate_revocation_state`]. Without `replace`,
/// the store is created only if absent; with it, an existing store is
/// replaced by write-then-rename after [`LockFence::confirm`].
async fn write_raw_state(
    host: &dyn HostPlatform,
    current: RawKeyMaterial,
    previous: Option<RawKeyMaterial>,
    grace_period_expires_at: Option<u64>,
    revocation: &RevocationState,
    replace: Option<&Replace<'_>>,
) -> Result<bool, VaultError> {
    // Never write an expiry the reader rejects (spec 001 L8): such a store
    // would fail every later load.
    if grace_period_expires_at.is_some_and(|expiry| expiry > grace_expiry::MAX_SAFE_INTEGER) {
        return Err(VaultError::Other(
            "Refusing to write key state: gracePeriodExpiresAt would exceed Number.MAX_SAFE_INTEGER"
                .to_string(),
        ));
    }

    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    let wrap_key = if replace.is_some() {
        read_key(host, &wrap_path).await?
    } else {
        let repair_path = host.config_dir().join(".keys.wrap.r");
        // `.keys.wrap` seals `keys.enc`, legacy `signing/*.enc` identities,
        // and every current identity published at `signing/*.sig`.
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let signing = host.config_dir().join("signing");
        open_key_for_write_unless_sealed(
            host,
            &wrap_path,
            &repair_path,
            Publication::Ordinary,
            SealedRecords {
                files: &[&state_path],
                dirs: &[SealedDir {
                    path: &signing,
                    suffixes: &[".enc", ".sig"],
                    // A configured file store can share the signing
                    // directory; its secrets are sealed under its own key.
                    // Its entries are scanned without following links (see
                    // `SealedRecords::first`).
                    foreign: Some(&FileStoreSecrets),
                }],
            },
            // `.keys.wrap` itself is still read through links.
            Links::Follow,
        )
        .await?
    };

    let raw = RawKeyState {
        version: 1,
        current,
        previous,
        grace_period_expires_at,
        rev_state_gen: revocation.rev_state_gen,
        jti: revocation.jti.iter().map(Into::into).collect(),
        key_generations: revocation.key_generations.clone(),
    };

    let json = Zeroizing::new(
        serde_json::to_string(&raw)
            .map_err(|e| VaultError::Other(format!("Failed to serialize key state: {e}")))?,
    );
    let envelope = encrypt_gcm(&wrap_key, &json);
    drop(wrap_key);
    let envelope = envelope?;

    let state_path = host.config_dir().join(KEY_STATE_FILE);
    let Some(replace) = replace else {
        return host
            .publish_file_if_absent(&state_path, envelope.as_bytes())
            .await;
    };

    let mut suffix = [0u8; 4];
    getrandom::fill(&mut suffix)
        .map_err(|e| VaultError::Other(format!("Failed to generate temp suffix: {e}")))?;
    let suffix_hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = host
        .config_dir()
        .join(format!("{KEY_STATE_FILE}.{suffix_hex}.tmp"));

    let published = async {
        host.write_file(&tmp_path, envelope.as_bytes(), 0o600)
            .await?;
        replace.fence.confirm(host, replace.envelope).await?;
        host.rename_file(&tmp_path, &state_path).await
    }
    .await;
    if let Err(err) = published {
        // Best-effort: do not leave the sealed temp file behind.
        let _ = host.delete_file(&tmp_path).await;
        return Err(err);
    }

    Ok(true)
}

// ---------------------------------------------------------------------------
// ISO-8601 <-> epoch-seconds conversion
//
// `KeyMaterial::created_at` is epoch seconds (`u64`); the shared on-disk JSON
// stores it as an ISO-8601 UTC string (matching JavaScript's
// `Date.prototype.toISOString()`), since that's the wire format the TS
// implementation reads and writes. A single conversion doesn't justify a
// date/time crate dependency, so this uses Howard Hinnant's well-known
// `civil_from_days`/`days_from_civil` integer algorithm.
// ---------------------------------------------------------------------------

/// Convert epoch seconds to an ISO-8601 UTC string with millisecond precision
/// (e.g. `"2024-01-15T10:30:00.000Z"`). `created_at` only has second
/// precision, so the millisecond field is always `.000`.
fn epoch_secs_to_iso8601(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

/// Parse an ISO-8601 / RFC-3339 UTC timestamp (as produced by JS
/// `Date.prototype.toISOString()` or `epoch_secs_to_iso8601` above) into
/// epoch seconds, truncating any fractional seconds. Returns `None` for
/// anything that doesn't parse as a plausible timestamp; the caller treats
/// that as corrupt state.
fn iso8601_to_epoch_secs(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;

    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() {
        return None;
    }

    // Fractional seconds (if any) are ignored — created_at has second precision.
    let time = time.split('.').next()?;
    let mut time_parts = time.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let minute: u64 = time_parts.next()?.parse().ok()?;
    let second: u64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        // Pre-1970 timestamps are not representable in epoch seconds (u64).
        return None;
    }
    Some(days as u64 * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Convert a day count since 1970-01-01 into a proleptic-Gregorian
/// `(year, month, day)`. See Howard Hinnant's "chrono-Compatible Low-Level
/// Date Algorithms" (<https://howardhinnant.github.io/date_algorithms.html>).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Whether `y` is a leap year in the proleptic Gregorian calendar.
fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Number of days in Gregorian calendar month `m` of year `y`. `m` must
/// already be known to be in `1..=12`; an out-of-range `m` returns `0`, which
/// makes any `d` fail the `d > days_in_month(y, m)` check in
/// [`days_from_civil`] rather than panicking.
fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Inverse of [`civil_from_days`].
///
/// Validates `d` against the actual number of days in month `m` of year `y`
/// (leap years included) — not just a blanket `1..=31` — so an impossible
/// calendar date (e.g. `2024-02-31`, or `2023-02-29` in a non-leap year) is
/// rejected as `None` rather than being silently normalized into some other
/// timestamp. A corrupt persisted `created_at` string must degrade to "no
/// recoverable state" (the contract [`iso8601_to_epoch_secs`] documents), not
/// resolve to a different date than whatever was actually on disk.
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let doy = (153 * u64::from(if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(d) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ExecOptions, ExecOutput, Platform};
    use crate::util::persistent_key::open_key_for_write;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    /// A host inheriting the default metadata capability needs a host fix,
    /// even when the token store has already been successfully published.
    #[tokio::test]
    async fn unsupported_fingerprint_names_the_missing_host_capability() {
        let host = TestHost::new();
        let mut vault = crate::VaultKeeper::init(
            &host,
            Some(crate::vault::VaultKeeperOptions {
                skip_doctor: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        let options = crate::vault::SetupOptions {
            skip_trust: Some(true),
            ..Default::default()
        };
        let err = vault
            .setup(&host, "secret", "value", Some(&options))
            .await
            .unwrap_err();
        let VaultError::Filesystem { code, message, .. } = err else {
            panic!("expected a typed filesystem error, got {err:?}");
        };
        assert_eq!(code.as_deref(), Some("ENOTSUP"));
        assert!(message.contains("keys.enc") && message.contains("HostPlatform::file_fingerprint"));
        assert!(message.contains("Implement"));
        assert!(!message.to_lowercase().contains("restore"));
    }

    /// An implemented stat can fail if the key store's filesystem cannot
    /// report identities. That errno is independent of the host capability.
    #[test]
    fn metadata_enotsup_points_to_a_filesystem_that_reports_file_identity() {
        let path = Path::new("/config/keys.enc");
        let cause = VaultError::Filesystem {
            message: "Filesystem does not support this operation".into(),
            path: path.display().to_string(),
            permission: "read".into(),
            code: Some("ENOTSUP".into()),
        };
        let err = key_state_io_failure("check", path, Some(cause));
        let VaultError::Filesystem { code, message, .. } = err else {
            panic!("expected a typed filesystem error, got {err:?}");
        };
        assert_eq!(code.as_deref(), Some("ENOTSUP"));
        assert!(message.contains("Use a filesystem that reports file identities"));
        assert!(!message.contains("Implement"));
        assert!(!message.contains("Restore"));
    }

    /// A hard-link refusal identifies the exact file to recover. Wrapping a
    /// refusal on `.keys.wrap` as a generic `keys.enc` error loses that path.
    #[test]
    fn hard_link_refusal_keeps_the_source_path_and_recovery() {
        let state = Path::new("/config/keys.enc");
        let wrap = "/config/.keys.wrap";
        let refusal = "The wrapping key has an extra hard link. Remove the verified staging link.";
        for action in ["check", "reload"] {
            let err = key_state_io_failure(
                action,
                state,
                Some(VaultError::Filesystem {
                    message: refusal.into(),
                    path: wrap.into(),
                    permission: "read".into(),
                    code: Some("EMLINK".into()),
                }),
            );
            let VaultError::Filesystem {
                message,
                path,
                code,
                ..
            } = err
            else {
                panic!("expected a filesystem refusal, got {err:?}");
            };
            assert_eq!(code.as_deref(), Some("EMLINK"));
            assert_eq!(path, wrap);
            assert_eq!(message, refusal);
        }
    }

    /// Decrypted state remains in a zeroizing owner even on parse failures.
    #[test]
    fn decrypted_state_is_owned_by_zeroizing_buffer() {
        let key = [42; GCM_KEY_BYTES];
        let envelope = encrypt_gcm(&key, "not valid JSON").unwrap();
        let plaintext: Zeroizing<Vec<u8>> = decrypt_gcm(&key, &envelope).unwrap();
        assert!(serde_json::from_slice::<RawKeyState>(&plaintext).is_err());
    }

    /// Decoded key bytes stay guarded even when the surrounding record is rejected.
    #[test]
    fn decoded_key_is_owned_by_zeroizing_buffer() {
        let raw: RawKeyMaterial =
            serde_json::from_str(r#"{"id":"","key":"AQID","createdAt":"invalid"}"#).unwrap();
        let _: &Zeroizing<Vec<u8>> = &raw.key;
        assert!(deserialize_key(raw).is_none());
    }

    // -------------------------------------------------------------------
    // ISO-8601 conversion
    // -------------------------------------------------------------------

    #[test]
    fn iso8601_round_trip_epoch_zero() {
        assert_eq!(epoch_secs_to_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601_to_epoch_secs("1970-01-01T00:00:00.000Z"), Some(0));
    }

    #[test]
    fn iso8601_round_trip_known_timestamp() {
        // 2024-01-15T10:30:00Z, verified against the shared fixed test date
        // used throughout this repo's TS test suite.
        let secs = 1_705_314_600u64;
        assert_eq!(epoch_secs_to_iso8601(secs), "2024-01-15T10:30:00.000Z");
        assert_eq!(
            iso8601_to_epoch_secs("2024-01-15T10:30:00.000Z"),
            Some(secs)
        );
    }

    #[test]
    fn iso8601_parses_js_millisecond_fraction() {
        // JS `Date.toISOString()` always emits milliseconds; a non-zero
        // fraction must still parse (truncated to whole seconds).
        assert_eq!(
            iso8601_to_epoch_secs("2024-01-15T10:30:00.123Z"),
            Some(1_705_314_600)
        );
    }

    #[test]
    fn iso8601_rejects_malformed_input() {
        assert_eq!(iso8601_to_epoch_secs("not-a-date"), None);
        assert_eq!(iso8601_to_epoch_secs("2024-01-15T10:30:00.000"), None); // missing Z
        assert_eq!(iso8601_to_epoch_secs("2024-13-01T00:00:00.000Z"), None); // month 13
        assert_eq!(iso8601_to_epoch_secs("2024-01-15T25:00:00.000Z"), None); // hour 25
    }

    /// Regression test: `days_from_civil` previously only bounded the day
    /// component to `1..=31`, so an impossible calendar date like
    /// `2024-02-31` normalized into whatever date the underlying arithmetic
    /// happened to produce instead of being rejected. A corrupt persisted
    /// `created_at` must degrade to `None` ("no recoverable state"), not
    /// silently resolve to a different timestamp than what was on disk.
    #[test]
    fn iso8601_rejects_impossible_calendar_dates() {
        assert_eq!(iso8601_to_epoch_secs("2024-02-31T00:00:00.000Z"), None); // Feb never has 31 days
        assert_eq!(iso8601_to_epoch_secs("2023-02-29T00:00:00.000Z"), None); // 2023 is not a leap year
        assert_eq!(iso8601_to_epoch_secs("2024-04-31T00:00:00.000Z"), None); // April has 30 days
        assert_eq!(iso8601_to_epoch_secs("2024-01-00T00:00:00.000Z"), None); // day 0
    }

    /// The leap-day case the above test's non-leap-year rejection is a
    /// counterpart to: `2024-02-29` is a real date and must still parse.
    #[test]
    fn iso8601_accepts_leap_day() {
        assert!(iso8601_to_epoch_secs("2024-02-29T00:00:00.000Z").is_some());
    }

    // -------------------------------------------------------------------
    // Test host double (in-memory, self-contained to this module).
    // -------------------------------------------------------------------

    struct TestHost {
        files: Mutex<HashMap<PathBuf, Vec<u8>>>,
        first_use: Option<tokio::sync::Barrier>,
        config_dir: PathBuf,
        deny_read: Mutex<HashSet<PathBuf>>,
        /// A file a concurrent writer installs just as `.keys.wrap` is found absent.
        arrives_with_wrap_check: Mutex<Option<(PathBuf, Vec<u8>)>>,
        /// Leave every `rename_file` pending forever, like host I/O that a
        /// cancelled writer started but never saw settle.
        hang_rename: std::sync::atomic::AtomicBool,
        /// Fail `delete_file` for the key-state lock file, and renaming it
        /// away (release and takeover rename it before deleting).
        fail_lock_delete: std::sync::atomic::AtomicBool,
        /// Fail every `rename_file`.
        fail_rename: std::sync::atomic::AtomicBool,
        /// Fail every `try_create_lock_file` with a non-contention error.
        fail_lock_create: std::sync::atomic::AtomicBool,
        /// Modification times (epoch ms), set to now on every write and
        /// back-dated by tests.
        modified: Mutex<HashMap<PathBuf, u64>>,
        /// Paths that exist as directories: reading one fails with
        /// `EISDIR`, as the native and Node hosts report it.
        directories: Mutex<HashSet<PathBuf>>,
        /// An in-memory OS-level lock (see
        /// [`HostPlatform::try_lock_exclusive`]): `None` (the default) means
        /// the host has none, like the WASM bridge; `Some(held)` is set while
        /// a guard is alive.
        os_lock: Option<Arc<std::sync::atomic::AtomicBool>>,
        /// Fail `try_lock_exclusive` with a genuine (not "unsupported")
        /// error.
        fail_os_lock: std::sync::atomic::AtomicBool,
        /// For each rename of `keys.enc.lock` itself, whether the OS lock
        /// was held at that moment.
        os_lock_held_at_lock_moves: Mutex<Vec<bool>>,
    }

    /// The guard [`TestHost::try_lock_exclusive`] returns: clears the held
    /// flag on drop, like closing a `flock`ed file.
    struct TestOsLockGuard(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for TestOsLockGuard {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl TestHost {
        fn new() -> Self {
            Self {
                files: Mutex::new(HashMap::new()),
                first_use: None,
                config_dir: PathBuf::from("/test/config"),
                deny_read: Mutex::new(HashSet::new()),
                arrives_with_wrap_check: Mutex::new(None),
                hang_rename: std::sync::atomic::AtomicBool::new(false),
                fail_lock_delete: std::sync::atomic::AtomicBool::new(false),
                fail_rename: std::sync::atomic::AtomicBool::new(false),
                fail_lock_create: std::sync::atomic::AtomicBool::new(false),
                modified: Mutex::new(HashMap::new()),
                directories: Mutex::new(HashSet::new()),
                os_lock: None,
                fail_os_lock: std::sync::atomic::AtomicBool::new(false),
                os_lock_held_at_lock_moves: Mutex::new(Vec::new()),
            }
        }

        /// A host with an in-memory OS-level lock, and its held flag.
        fn with_os_lock() -> (Self, Arc<std::sync::atomic::AtomicBool>) {
            let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let host = Self {
                os_lock: Some(Arc::clone(&held)),
                ..Self::new()
            };
            (host, held)
        }

        fn touch(&self, path: &Path) {
            self.modified
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), now_ms());
        }

        fn set_modified(&self, path: &Path, modified_ms: u64) {
            self.modified
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), modified_ms);
        }
    }

    fn now_ms() -> u64 {
        u64::try_from(time::now_millis()).unwrap()
    }

    #[async_trait::async_trait]
    impl HostPlatform for TestHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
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
        /// This double has no links or special files to refuse.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            if self.directories.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Failed to read {}: Is a directory", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("EISDIR".to_string()),
                });
            }
            if self.deny_read.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied reading {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", path.display())))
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
            self.touch(path);
            Ok(())
        }
        async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
            if !self.files.lock().unwrap().contains_key(path) {
                return Ok(None);
            }
            Ok(self.modified.lock().unwrap().get(path).copied())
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
                self.touch(path);
                Ok(true)
            } else {
                Ok(false)
            }
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            let exists = self.files.lock().unwrap().contains_key(path)
                || self.directories.lock().unwrap().contains(path);
            if !exists && path.file_name().is_some_and(|name| name == KEY_WRAP_FILE) {
                if let Some((arrived, bytes)) = self.arrives_with_wrap_check.lock().unwrap().take()
                {
                    self.files.lock().unwrap().insert(arrived, bytes);
                }
                if let Some(gate) = &self.first_use {
                    gate.wait().await;
                }
            }
            Ok(exists)
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            if self
                .fail_lock_delete
                .load(std::sync::atomic::Ordering::SeqCst)
                && path.file_name() == Some(std::ffi::OsStr::new(REVOCATION_LOCK_FILE))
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
            // A directory that refuses to unlink the lock refuses to rename
            // it away too: both need write access to the directory.
            if self
                .fail_lock_delete
                .load(std::sync::atomic::Ordering::SeqCst)
                && from.file_name() == Some(std::ffi::OsStr::new(REVOCATION_LOCK_FILE))
            {
                return Err(VaultError::Filesystem {
                    message: "simulated rename failure".to_string(),
                    path: to.display().to_string(),
                    permission: "write".to_string(),
                    code: Some("EIO".to_string()),
                });
            }
            if from.file_name() == Some(std::ffi::OsStr::new(REVOCATION_LOCK_FILE))
                && let Some(held) = &self.os_lock
            {
                self.os_lock_held_at_lock_moves
                    .lock()
                    .unwrap()
                    .push(held.load(std::sync::atomic::Ordering::SeqCst));
            }
            if self.hang_rename.load(std::sync::atomic::Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.fail_rename.load(std::sync::atomic::Ordering::SeqCst) {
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
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", from.display())))?;
            self.files.lock().unwrap().insert(to.to_path_buf(), data);
            // Like a real rename, keep the file's modification time.
            let mut modified = self.modified.lock().unwrap();
            match modified.remove(from) {
                Some(ms) => modified.insert(to.to_path_buf(), ms),
                None => modified.remove(to),
            };
            Ok(())
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            Ok(self
                .files
                .lock()
                .unwrap()
                .keys()
                .filter(|file| file.parent() == Some(path))
                .filter_map(|file| file.file_name()?.to_str().map(String::from))
                .collect())
        }
        async fn try_lock_exclusive(
            &self,
            path: &Path,
        ) -> Result<Option<Box<dyn Send>>, VaultError> {
            let Some(held) = &self.os_lock else {
                return Err(VaultError::LockingNotSupported {
                    message: format!("no OS lock for {}", path.display()),
                });
            };
            if self.fail_os_lock.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(VaultError::Filesystem {
                    message: "simulated OS lock failure".to_string(),
                    path: path.display().to_string(),
                    permission: "lock".to_string(),
                    code: Some("EIO".to_string()),
                });
            }
            assert_eq!(path, self.config_dir.join(OS_LOCK_FILE));
            let acquired = held
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok();
            Ok(acquired.then(|| -> Box<dyn Send> { Box::new(TestOsLockGuard(Arc::clone(held))) }))
        }
        /// Real locking support (issue #322), simulating `O_EXCL` via a
        /// single `Mutex` critical section spanning the existence check and
        /// the insert — genuine mutual exclusion, including across real OS
        /// threads racing this same in-memory host (see the concurrency
        /// tests below), not just single-threaded-test convenience.
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            if self
                .fail_lock_create
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(VaultError::Filesystem {
                    message: "simulated create failure".to_string(),
                    path: path.display().to_string(),
                    permission: "lock".to_string(),
                    code: Some("EIO".to_string()),
                });
            }
            let mut files = self.files.lock().unwrap();
            if files.contains_key(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Lock contention: {} is already held", path.display()),
                    path: path.display().to_string(),
                    permission: "lock".to_string(),
                    code: Some("EEXIST".to_string()),
                });
            }
            files.insert(path.to_path_buf(), content.to_vec());
            self.touch(path);
            Ok(())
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

    fn make_key(id: &str, byte: u8, created_at: u64) -> KeyMaterial {
        KeyMaterial {
            id: id.to_string(),
            key: vec![byte; GCM_KEY_BYTES],
            created_at,
        }
    }

    /// Flip a byte in the persisted `keys.enc` ciphertext so AES-GCM
    /// authentication fails on the next load — shared by every test that
    /// needs a store which authenticates as [`RawLoad::Corrupt`].
    async fn tamper_stored_envelope(host: &TestHost) {
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let envelope = String::from_utf8(host.read_file(&state_path).await.unwrap()).unwrap();
        let parts: Vec<&str> = envelope.split(':').collect();
        let mut ct = Base64::decode_vec(parts[2]).unwrap();
        if !ct.is_empty() {
            ct[0] ^= 0xff;
        }
        let tampered = format!("{}:{}:{}", parts[0], parts[1], Base64::encode_string(&ct));
        host.write_file(&state_path, tampered.as_bytes(), 0o600)
            .await
            .unwrap();
    }

    // -------------------------------------------------------------------
    // Round trip
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn overlapping_initializers_adopt_the_persisted_token_key() {
        let host = TestHost {
            first_use: Some(tokio::sync::Barrier::new(2)),
            ..TestHost::new()
        };
        let candidate = |id, byte| KeyStateSnapshot {
            current: make_key(id, byte, 1_705_314_600),
            previous: None,
            grace_period_expires_at_ms: None,
        };
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                initialize_key_state(&host, candidate("first", 1)),
                initialize_key_state(&host, candidate("second", 2)),
            )
        })
        .await
        .unwrap();
        let reopened = load_key_state(&host).await.unwrap().unwrap();
        for snapshot in [first.unwrap(), second.unwrap()] {
            assert_eq!(snapshot.current.id, reopened.current.id);
            assert!(snapshot.current.key == reopened.current.key);
        }
    }

    #[tokio::test]
    async fn save_then_load_round_trips_current_key() {
        let host = TestHost::new();
        let current = make_key("k-1-aaaa", 0x11, 1_705_314_600);
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: current.clone(),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.current.id, current.id);
        assert_eq!(loaded.current.key, current.key);
        assert_eq!(loaded.current.created_at, current.created_at);
        assert!(loaded.previous.is_none());
    }

    #[tokio::test]
    async fn load_returns_none_when_no_state_file_exists() {
        let host = TestHost::new();
        assert!(load_key_state(&host).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn save_then_load_round_trips_previous_key_within_grace_period() {
        let host = TestHost::new();
        let expires_at = (time::now_millis() + 60_000) as u64;
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-2-bbbb", 0x22, 1_705_314_600),
                previous: Some(make_key("k-1-aaaa", 0x11, 1_705_300_000)),
                grace_period_expires_at_ms: Some(expires_at),
            },
        )
        .await
        .unwrap();

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(
            loaded.previous.as_ref().map(|k| k.id.as_str()),
            Some("k-1-aaaa")
        );
        assert_eq!(loaded.grace_period_expires_at_ms, Some(expires_at));
    }

    /// The writer never persists a grace expiry the reader would reject
    /// (spec 001 L8): saving one past `Number.MAX_SAFE_INTEGER` fails and
    /// writes nothing.
    #[tokio::test]
    async fn save_refuses_grace_expiry_above_max_safe_integer() {
        let host = TestHost::new();
        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-2-bbbb", 0x22, 1_705_314_600),
                previous: Some(make_key("k-1-aaaa", 0x11, 1_705_300_000)),
                grace_period_expires_at_ms: Some(grace_expiry::MAX_SAFE_INTEGER + 1),
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("Number.MAX_SAFE_INTEGER"), "{err}");
        assert!(load_key_state(&host).await.unwrap().is_none());

        // The bound itself is written and loads again.
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-2-bbbb", 0x22, 1_705_314_600),
                previous: Some(make_key("k-1-aaaa", 0x11, 1_705_300_000)),
                grace_period_expires_at_ms: Some(grace_expiry::MAX_SAFE_INTEGER),
            },
        )
        .await
        .unwrap();
        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(
            loaded.grace_period_expires_at_ms,
            Some(grace_expiry::MAX_SAFE_INTEGER)
        );
    }

    #[tokio::test]
    async fn load_drops_expired_previous_key() {
        let host = TestHost::new();
        let expires_at = (time::now_millis().saturating_sub(1)) as u64; // already elapsed
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-2-bbbb", 0x22, 1_705_314_600),
                previous: Some(make_key("k-1-aaaa", 0x11, 1_705_300_000)),
                grace_period_expires_at_ms: Some(expires_at),
            },
        )
        .await
        .unwrap();

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert!(loaded.previous.is_none());
        assert!(loaded.grace_period_expires_at_ms.is_none());
    }

    // -------------------------------------------------------------------
    // Encryption / permissions
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn state_file_is_encrypted_not_plaintext() {
        let host = TestHost::new();
        let current = make_key("k-secret-id", 0x33, 1_705_314_600);
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: current.clone(),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        let raw = host
            .read_file(&host.config_dir().join(KEY_STATE_FILE))
            .await
            .unwrap();
        let raw = String::from_utf8(raw).unwrap();
        assert!(!raw.contains("k-secret-id"));
        assert!(!raw.contains(&Base64::encode_string(&current.key)));
        assert_eq!(raw.split(':').count(), 3);
    }

    #[tokio::test]
    async fn state_and_wrap_files_written_owner_only() {
        let host = TestHost::new();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        // `write_file(path, content, mode)` is called with 0o600 for both
        // files; the in-memory TestHost doesn't model mode bits, so this is
        // asserted end-to-end against the real NativeHostPlatform in
        // crates/vaultkeeper-cli's integration tests instead. Here we assert
        // only that both files were actually written.
        assert!(
            host.file_exists(&host.config_dir().join(KEY_STATE_FILE))
                .await
                .unwrap()
        );
        assert!(
            host.file_exists(&host.config_dir().join(KEY_WRAP_FILE))
                .await
                .unwrap()
        );
    }

    // -------------------------------------------------------------------
    // AC6 — negative tests: corrupt envelope, missing wrap file, truncated
    // store must degrade to typed results, never panic.
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn corrupt_envelope_degrades_to_no_state() {
        let host = TestHost::new();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        tamper_stored_envelope(&host).await;

        assert!(load_key_state(&host).await.unwrap().is_none());
    }

    /// An existing but unusable `keys.enc` fails closed on initialization, and
    /// the error says how to recover rather than only that loading failed.
    #[tokio::test]
    async fn initializing_over_an_unusable_state_names_the_recovery() {
        let host = TestHost::new();
        open_key_for_write(
            &host,
            &host.config_dir().join(KEY_WRAP_FILE),
            None,
            Publication::Ordinary,
        )
        .await
        .unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.write_file(&state_path, b"not-an-envelope", 0o600)
            .await
            .unwrap();

        let err = initialize_key_state(
            &host,
            KeyStateSnapshot {
                current: make_key("k-new-bbbb", 0x22, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, path }
                if message.contains("will not replace it")
                    && message.contains("together with the signing/ identities")
                    && message.contains("from the same backup")
                    && message.contains("delete keys.enc to start a fresh key state")
                    && *path == state_path.display().to_string()),
            "{err:?}"
        );
        assert_eq!(
            host.read_file(&state_path).await.unwrap(),
            b"not-an-envelope"
        );
    }

    #[tokio::test]
    async fn truncated_store_degrades_to_no_state() {
        let host = TestHost::new();
        open_key_for_write(
            &host,
            &host.config_dir().join(KEY_WRAP_FILE),
            None,
            Publication::Ordinary,
        )
        .await
        .unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.write_file(&state_path, b"not-an-envelope", 0o600)
            .await
            .unwrap();

        assert!(load_key_state(&host).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn missing_wrap_file_is_never_recreated() {
        let host = TestHost::new();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        // Delete the wrap key; keys.enc is now unrecoverable (encrypted under
        // a key we no longer have), matching a lost/rotated wrap key.
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.delete_file(&wrap_path).await.unwrap();

        assert!(matches!(
            load_key_state(&host).await,
            Err(VaultError::Decryption { .. })
        ));
        assert!(!host.file_exists(&wrap_path).await.unwrap());

        let fresh = make_key("k-new-bbbb", 0x22, 1_705_314_600);
        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: fresh.clone(),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, VaultError::Decryption { .. }));

        // Recovery requires explicit operator action: once the unrecoverable
        // `keys.enc` is removed (matching the documented recovery guidance),
        // the store is genuinely absent and a save proceeds normally.
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.delete_file(&state_path).await.unwrap();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: fresh.clone(),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();
        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.current.id, "k-new-bbbb");
    }

    #[tokio::test]
    async fn wrong_length_wrap_key_is_never_replaced() {
        let host = TestHost::new();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-old-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();

        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.write_file(&wrap_path, &[0xab; 7], 0o600)
            .await
            .unwrap();

        assert!(matches!(
            load_key_state(&host).await,
            Err(VaultError::Decryption { .. })
        ));
        assert_eq!(host.read_file(&wrap_path).await.unwrap(), [0xab; 7]);

        let fresh = make_key("k-new-bbbb", 0x22, 1_705_314_600);
        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: fresh,
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, VaultError::Decryption { .. }));
    }

    /// Enrolled signing keys are sealed under the same `.keys.wrap`, so a first
    /// token-state write must not repair a malformed wrap key underneath them.
    /// A signing-directory entry that is not an envelope cannot be sealed
    /// under any key, so it does not block creating `.keys.wrap`.
    #[tokio::test]
    async fn first_state_write_ignores_signing_entries_that_are_not_envelopes() {
        let host = TestHost::new();
        host.write_file(
            &host.config_dir().join("signing").join("garbage.enc"),
            b"not an envelope",
            0o600,
        )
        .await
        .unwrap();
        save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-new-eeee", 0x55, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();
    }

    /// A well-formed envelope sealed under a key no test holds. A directory
    /// entry that is not an envelope cannot be sealed under any key, so it
    /// would not count as a record.
    fn sealed_envelope() -> String {
        let mut lost = [0u8; 32];
        getrandom::fill(&mut lost).unwrap();
        encrypt_gcm(&lost, "sealed").unwrap()
    }

    #[tokio::test]
    async fn first_state_write_refuses_to_replace_a_wrap_key_sealing_signing_keys() {
        let host = TestHost::new();
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.write_file(&wrap_path, &[0xab; 7], 0o600)
            .await
            .unwrap();
        host.write_file(
            &host.config_dir().join("signing").join("enrolled.enc"),
            sealed_envelope().as_bytes(),
            0o600,
        )
        .await
        .unwrap();

        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-new-bbbb", 0x22, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("sealed records depend on it")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&wrap_path).await.unwrap(), [0xab; 7]);
        assert!(
            !host
                .file_exists(&host.config_dir().join(KEY_STATE_FILE))
                .await
                .unwrap()
        );
    }

    /// `keys.enc` is itself sealed under `.keys.wrap` (parity with the TS
    /// writer). A `keys.enc` that appears after the initializer's first read
    /// must stop it from creating a fresh wrapping key underneath it.
    #[tokio::test]
    async fn first_state_write_refuses_to_create_a_wrap_key_under_an_existing_keys_enc() {
        let host = TestHost::new();
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        *host.arrives_with_wrap_check.lock().unwrap() =
            Some((state_path.clone(), b"sealed".to_vec()));

        let err = initialize_key_state(
            &host,
            KeyStateSnapshot {
                current: make_key("k-new-dddd", 0x44, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("Refusing to create a new key")
                    && message.contains(&state_path.display().to_string())
                    && message.contains("to abandon them, delete the records sealed under it")
                    && message.contains(&host.config_dir().join("signing").join("*.enc").display().to_string())),
            "{err:?}"
        );
        assert!(!host.file_exists(&wrap_path).await.unwrap());
        assert_eq!(host.read_file(&state_path).await.unwrap(), b"sealed");
    }

    /// A missing `.keys.wrap` is not recreated under enrolled signing keys.
    #[tokio::test]
    /// Identities enrolled at the signing-only `.sig` name count too.
    async fn first_state_write_refuses_to_recreate_a_missing_wrap_key_sealing_signing_keys() {
        for enrolled in ["enrolled.enc", "enrolled.sig"] {
            let host = TestHost::new();
            let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
            host.write_file(
                &host.config_dir().join("signing").join(enrolled),
                sealed_envelope().as_bytes(),
                0o600,
            )
            .await
            .unwrap();

            let err = save_key_state(
                &host,
                &KeyStateSnapshot {
                    current: make_key("k-new-cccc", 0x33, 1_705_314_600),
                    previous: None,
                    grace_period_expires_at_ms: None,
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, VaultError::Decryption { message, .. }
                    if message.contains("Refusing to create a new key")),
                "{enrolled}: {err:?}"
            );
            assert!(!host.file_exists(&wrap_path).await.unwrap());
        }
    }

    /// AC4: a genuine read failure (not "missing") on an existing wrap key
    /// must propagate as the host's typed `VaultError::Filesystem`, not be
    /// swallowed or panic.
    #[tokio::test]
    async fn wrap_key_permission_failure_surfaces_as_typed_filesystem_error() {
        let host = TestHost::new();
        // Seed a valid-looking wrap key, then deny reads to it.
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.write_file(&wrap_path, &[0u8; GCM_KEY_BYTES], 0o600)
            .await
            .unwrap();
        host.deny_read.lock().unwrap().insert(wrap_path.clone());

        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();

        match err {
            VaultError::Filesystem {
                path, permission, ..
            } => {
                assert_eq!(path, wrap_path.display().to_string());
                assert_eq!(permission, "read");
            }
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
    }

    #[test]
    fn deserialize_key_rejects_wrong_length_key_bytes() {
        let raw = RawKeyMaterial {
            id: "k-1".to_string(),
            key: Zeroizing::new(vec![0u8; 7]),
            created_at: "2024-01-15T10:30:00.000Z".to_string(),
        };
        assert!(deserialize_key(raw).is_none());
    }

    #[test]
    fn deserialize_key_rejects_empty_id() {
        let raw = RawKeyMaterial {
            id: String::new(),
            key: Zeroizing::new(vec![0u8; GCM_KEY_BYTES]),
            created_at: "2024-01-15T10:30:00.000Z".to_string(),
        };
        assert!(deserialize_key(raw).is_none());
    }

    // -------------------------------------------------------------------
    // AC2 — cross-implementation compatibility fixture.
    //
    // These bytes were produced by the TS implementation
    // (`packages/vaultkeeper/src/keys/storage.ts`) calling `saveKeyState`
    // with the exact `KeyMaterial` asserted below (id
    // `k-fixture-1705314600000-abcd`, key bytes `0x10..=0x2f`, createdAt
    // `2024-01-15T10:30:00.000Z`). To regenerate after a deliberate format
    // change, run a script that imports `saveKeyState` from that module with
    // the same fixed `KeyMaterial` and overwrite the two files under
    // `crates/vaultkeeper-core/tests/fixtures/ts-written-keystate/`.
    // -------------------------------------------------------------------

    const TS_FIXTURE_KEYS_ENC: &[u8] =
        include_bytes!("../../tests/fixtures/ts-written-keystate/keys.enc");
    const TS_FIXTURE_KEYS_WRAP: &[u8] =
        include_bytes!("../../tests/fixtures/ts-written-keystate/.keys.wrap");

    #[tokio::test]
    async fn ac2_hydrates_a_ts_written_fixture() {
        let host = TestHost::new();
        host.files.lock().unwrap().insert(
            host.config_dir().join(KEY_STATE_FILE),
            TS_FIXTURE_KEYS_ENC.to_vec(),
        );
        host.files.lock().unwrap().insert(
            host.config_dir().join(KEY_WRAP_FILE),
            TS_FIXTURE_KEYS_WRAP.to_vec(),
        );

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.current.id, "k-fixture-1705314600000-abcd");
        assert_eq!(loaded.current.key, (0x10u8..=0x2f).collect::<Vec<u8>>());
        assert_eq!(loaded.current.created_at, 1_705_314_600);
        assert!(loaded.previous.is_none());
    }

    // -------------------------------------------------------------------
    // Issue #298 — lease revocation store.
    // -------------------------------------------------------------------

    // -------------------------------------------------------------------
    // Issue #476: unusable key state parity with the TS library (PR #413)
    // -------------------------------------------------------------------

    /// Seal `json` as `keys.enc` under the host's established `.keys.wrap`.
    async fn write_sealed_state(host: &TestHost, json: &str) {
        let wrap = host
            .read_file(&host.config_dir().join(KEY_WRAP_FILE))
            .await
            .unwrap();
        let envelope = encrypt_gcm(&wrap, json).unwrap();
        host.write_file(
            &host.config_dir().join(KEY_STATE_FILE),
            envelope.as_bytes(),
            0o600,
        )
        .await
        .unwrap();
    }

    fn raw_key_json(id: &str, byte: u8) -> String {
        format!(
            r#"{{"id":"{id}","key":"{}","createdAt":"2024-01-15T10:30:00.000Z"}}"#,
            Base64::encode_string(&[byte; GCM_KEY_BYTES])
        )
    }

    /// A far-future grace expiry, so the grace period is running.
    const FUTURE_MS: u64 = 4_102_444_800_000;

    fn assert_unusable(err: &VaultError, reason: &str, state_path: &Path) {
        assert!(
            matches!(err, VaultError::Decryption { message, path }
                if message.starts_with(reason)
                    && message.contains("will not replace it")
                    && message.contains("delete keys.enc to start a fresh key state")
                    && *path == state_path.display().to_string()),
            "{err:?}"
        );
    }

    /// Every path that opens or updates the store refuses it with `reason`,
    /// and none of them rewrites it.
    async fn assert_store_refused(host: &TestHost, reason: &str) {
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        assert!(load_key_state(host).await.unwrap().is_none());
        let err = initialize_key_state(
            host,
            KeyStateSnapshot {
                current: make_key("k-new-bbbb", 0x22, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert_unusable(&err, reason, &state_path);

        let err = match mutate_key_state(host, |_| Ok(())).await {
            Ok(_) => panic!("an unusable store must not be updated"),
            Err(err) => err,
        };
        assert_unusable(&err, reason, &state_path);

        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn invalid_previous_key_in_grace_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        // A previous key of the wrong length, still in its grace period.
        let json = format!(
            r#"{{"version":1,"current":{},"previous":{{"id":"k-0-prev","key":"AQID","createdAt":"2024-01-15T10:30:00.000Z"}},"gracePeriodExpiresAt":{FUTURE_MS}}}"#,
            raw_key_json("k-1-aaaa", 0x11)
        );
        write_sealed_state(&host, &json).await;

        assert_store_refused(&host, "Invalid previous token key").await;

        // Lease revocation never touches key material, so it still works over
        // the unusable previous key and writes it back verbatim.
        let revoked = mutate_revocation_state(&host, |state| {
            state.jti.push(JtiEntry {
                jti: "lease-1".into(),
                exp: u64::MAX,
            });
        })
        .await
        .unwrap();
        assert_eq!(revoked.jti.len(), 1);
        let wrap = host
            .read_file(&host.config_dir().join(KEY_WRAP_FILE))
            .await
            .unwrap();
        let envelope = host
            .read_file(&host.config_dir().join(KEY_STATE_FILE))
            .await
            .unwrap();
        let plaintext = decrypt_gcm(&wrap, std::str::from_utf8(&envelope).unwrap()).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(
            value["previous"],
            serde_json::json!({
                "id": "k-0-prev",
                "key": "AQID",
                "createdAt": "2024-01-15T10:30:00.000Z",
            })
        );
        assert_eq!(value["gracePeriodExpiresAt"], serde_json::json!(FUTURE_MS));
        assert_eq!(value["jti"][0]["jti"], "lease-1");
        // ...and the store is still refused for token-key use.
        assert_store_refused(&host, "Invalid previous token key").await;
    }

    /// An explicit `null` previous key is invalid state, as the TS reader
    /// treats it, not an absent one.
    #[test]
    fn previous_reader_refuses_null() {
        fn parse(previous: Option<&str>) -> Option<Option<String>> {
            let current = raw_key_json("k-1-aaaa", 0x11);
            let json = match previous {
                Some(value) => format!(r#"{{"version":1,"current":{current},"previous":{value}}}"#),
                None => format!(r#"{{"version":1,"current":{current}}}"#),
            };
            serde_json::from_str::<RawKeyState>(&json)
                .ok()
                .map(|state| state.previous.map(|key| key.id))
        }
        assert_eq!(parse(None), Some(None));
        assert_eq!(
            parse(Some(&raw_key_json("k-0-prev", 0x22))),
            Some(Some("k-0-prev".into()))
        );
        assert_eq!(parse(Some("null")), None);
        assert_eq!(parse(Some(r#""k-0-prev""#)), None);
        assert_eq!(parse(Some("{}")), None);
    }

    #[tokio::test]
    async fn null_previous_key_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"previous":null}}"#,
            raw_key_json("k-1-aaaa", 0x11)
        );
        write_sealed_state(&host, &json).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        assert!(load_key_state(&host).await.unwrap().is_none());
        let err = match mutate_key_state(&host, |_| Ok(())).await {
            Ok(_) => panic!("a store with a null previous key must not be updated"),
            Err(err) => err,
        };
        assert!(
            matches!(&err, VaultError::Decryption { message, .. } if message.contains("failed to authenticate or parse")),
            "{err:?}"
        );
        assert!(mutate_revocation_state(&host, |_| {}).await.is_err());
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn invalid_previous_key_after_grace_is_dropped() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"previous":{{"id":"k-0-prev","key":"AQID","createdAt":"bad"}},"gracePeriodExpiresAt":1000}}"#,
            raw_key_json("k-1-aaaa", 0x11)
        );
        write_sealed_state(&host, &json).await;

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.current.id, "k-1-aaaa");
        assert!(loaded.previous.is_none());
        assert!(loaded.grace_period_expires_at_ms.is_none());
    }

    #[tokio::test]
    async fn previous_key_without_grace_expiry_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"previous":{}}}"#,
            raw_key_json("k-1-aaaa", 0x11),
            raw_key_json("k-0-prev", 0x22)
        );
        write_sealed_state(&host, &json).await;

        assert_store_refused(
            &host,
            "Invalid key state: previous and gracePeriodExpiresAt must appear together",
        )
        .await;
    }

    #[tokio::test]
    async fn grace_expiry_without_previous_key_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"gracePeriodExpiresAt":{FUTURE_MS}}}"#,
            raw_key_json("k-1-aaaa", 0x11)
        );
        write_sealed_state(&host, &json).await;

        assert_store_refused(
            &host,
            "Invalid key state: previous and gracePeriodExpiresAt must appear together",
        )
        .await;
    }

    /// Older TS versions wrote `Date.now() + graceMs` unrounded.
    #[tokio::test]
    async fn fractional_grace_expiry_is_rounded_up() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"previous":{},"gracePeriodExpiresAt":{FUTURE_MS}.25}}"#,
            raw_key_json("k-1-aaaa", 0x11),
            raw_key_json("k-0-prev", 0x22)
        );
        write_sealed_state(&host, &json).await;

        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.previous.as_ref().unwrap().id, "k-0-prev");
        assert_eq!(loaded.grace_period_expires_at_ms, Some(FUTURE_MS + 1));

        // An update rewrites it as an integer that the TS reader accepts.
        let (_, released) = mutate_key_state(&host, |_| Ok(())).await.unwrap();
        released.unwrap();
        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.grace_period_expires_at_ms, Some(FUTURE_MS + 1));
    }

    #[test]
    fn grace_expiry_reader_accepts_only_finite_non_negative_numbers() {
        fn parse(value: &str) -> Option<Option<u64>> {
            #[derive(Deserialize)]
            struct Probe {
                #[serde(default, deserialize_with = "grace_expiry::deserialize")]
                g: Option<u64>,
            }
            serde_json::from_str::<Probe>(&format!(r#"{{"g":{value}}}"#))
                .ok()
                .map(|probe| probe.g)
        }
        assert_eq!(parse("0"), Some(Some(0)));
        assert_eq!(parse("1700000000000"), Some(Some(1_700_000_000_000)));
        assert_eq!(parse("1700000000000.25"), Some(Some(1_700_000_000_001)));
        assert_eq!(parse("0.5"), Some(Some(1)));
        assert_eq!(parse("1.5e3"), Some(Some(1500)));
        assert_eq!(parse("-1"), None);
        assert_eq!(parse("-0.5"), None);
        assert_eq!(parse("1e400"), None);
        assert_eq!(parse("1e30"), None);
        // Bounded to Number.MAX_SAFE_INTEGER (spec 001 L8: a JSON-safe integer).
        assert_eq!(parse("9007199254740991"), Some(Some(9_007_199_254_740_991)));
        assert_eq!(parse("9007199254740992"), None);
        assert_eq!(parse("9007199254740992.0"), None);
        assert_eq!(parse("10000000000000000000"), None);
        assert_eq!(parse("1e19"), None);
        assert_eq!(parse("18446744073709551615"), None);
        assert_eq!(parse("null"), None);
        assert_eq!(parse(r#""1700000000000""#), None);
        assert_eq!(parse("true"), None);

        assert_eq!(grace_expiry::from_f64(f64::NAN), None);
        assert_eq!(grace_expiry::from_f64(f64::INFINITY), None);
        assert_eq!(grace_expiry::from_f64(f64::NEG_INFINITY), None);
        assert_eq!(grace_expiry::from_f64(-0.0), Some(0));
        assert_eq!(
            grace_expiry::from_f64(9_007_199_254_740_991.0),
            Some(9_007_199_254_740_991)
        );
        assert_eq!(grace_expiry::from_f64(9_007_199_254_740_992.0), None);
        assert_eq!(grace_expiry::from_f64(1e19), None);
    }

    #[tokio::test]
    async fn negative_grace_expiry_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let json = format!(
            r#"{{"version":1,"current":{},"previous":{},"gracePeriodExpiresAt":-5}}"#,
            raw_key_json("k-1-aaaa", 0x11),
            raw_key_json("k-0-prev", 0x22)
        );
        write_sealed_state(&host, &json).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);

        assert!(load_key_state(&host).await.unwrap().is_none());
        let err = match mutate_key_state(&host, |_| Ok(())).await {
            Ok(_) => panic!("an unparseable store must not be updated"),
            Err(err) => err,
        };
        assert!(matches!(err, VaultError::Decryption { .. }), "{err:?}");
        let err = initialize_key_state(
            &host,
            KeyStateSnapshot {
                current: make_key("k-new-bbbb", 0x22, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. } if message.contains("will not replace it")),
            "{err:?}"
        );
        assert!(host.read_file(&state_path).await.is_ok());
    }

    #[tokio::test]
    async fn directory_at_state_file_is_reported_with_recovery_steps() {
        let host = TestHost::new();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.directories.lock().unwrap().insert(state_path.clone());

        let expected = |err: &VaultError| {
            matches!(err, VaultError::Decryption { message, path }
                if message.contains("is not a regular file, so vaultkeeper will not read or replace it")
                    && message.contains("from the same backup")
                    && *path == state_path.display().to_string())
        };
        let err = load_key_state(&host).await.unwrap_err();
        assert!(expected(&err), "{err:?}");
        let err = initialize_key_state(
            &host,
            KeyStateSnapshot {
                current: make_key("k-new-bbbb", 0x22, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();
        assert!(expected(&err), "{err:?}");
        // No wrapping key is created beside it.
        assert!(
            !host
                .file_exists(&host.config_dir().join(KEY_WRAP_FILE))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn directory_at_wrap_file_is_reported_with_recovery_steps() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.files.lock().unwrap().remove(&wrap_path);
        host.directories.lock().unwrap().insert(wrap_path.clone());
        let state_path = host.config_dir().join(KEY_STATE_FILE);

        let err = load_key_state(&host).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, path }
                if message.starts_with(&format!(
                    "Refusing to use wrapping key file at {}: it is not a regular file",
                    wrap_path.display()
                ))
                    && message.contains("will not replace it")
                    && *path == state_path.display().to_string()),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn missing_wrap_file_is_reported_with_recovery_steps() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        host.delete_file(&wrap_path).await.unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);

        let err = load_key_state(&host).await.unwrap_err();
        assert_unusable(
            &err,
            &format!("Missing key material at {}", wrap_path.display()),
            &state_path,
        );
    }

    async fn seed_key_state(host: &TestHost) {
        save_key_state(
            host,
            &KeyStateSnapshot {
                current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap();
    }

    /// AC4: jti entries past their own `exp` are swept on write, while
    /// `key_generations` survives the sweep untouched.
    #[tokio::test]
    async fn ac4_sweep_drops_expired_jti_but_keeps_key_generations() {
        let host = TestHost::new();
        seed_key_state(&host).await;

        mutate_revocation_state(&host, |state| {
            state.revoke_jti("expired-jti", 1_000); // already in the past
            state.revoke_jti("live-jti", 9_999_999_999);
            state.revoke_key("release-signer");
        })
        .await
        .unwrap();

        mutate_revocation_state(&host, |state| {
            let removed = state.sweep_expired(2_000);
            assert_eq!(removed, 1, "only the expired entry should be swept");
        })
        .await
        .unwrap();

        let state = load_revocation_for_validation(&host, 0).await.unwrap();
        assert!(!state.is_jti_revoked("expired-jti"));
        assert!(state.is_jti_revoked("live-jti"));
        assert_eq!(state.min_generation_for("release-signer"), 1);
    }

    /// AC6 (modification): a byte-edited `keys.enc` (broken GCM tag) fails
    /// closed with a typed `TokenRevoked` error, not silently treated as "no
    /// revocations".
    #[tokio::test]
    async fn ac6_tampered_envelope_fails_closed_for_lease_validation() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("some-jti", 9_999_999_999);
        })
        .await
        .unwrap();

        tamper_stored_envelope(&host).await;

        let err = load_revocation_for_validation(&host, 0).await.unwrap_err();
        match err {
            VaultError::TokenRevoked { message } => {
                assert!(
                    message.contains("authenticate") || message.contains("parse"),
                    "expected a modification-specific message, got: {message}"
                );
            }
            other => panic!("expected VaultError::TokenRevoked, got {other:?}"),
        }
    }

    /// AC7 (rollback): restoring an earlier, validly-sealed copy of the store
    /// (lower `revStateGen`) fails closed rather than silently un-revoking.
    #[tokio::test]
    async fn ac7_rollback_to_earlier_valid_envelope_fails_closed() {
        let host = TestHost::new();
        seed_key_state(&host).await;

        mutate_revocation_state(&host, |state| {
            state.revoke_jti("first-revocation", 9_999_999_999);
        })
        .await
        .unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let earlier_envelope = host.read_file(&state_path).await.unwrap();
        let earlier_gen = load_revocation_for_validation(&host, 0)
            .await
            .unwrap()
            .rev_state_gen;

        mutate_revocation_state(&host, |state| {
            state.revoke_jti("second-revocation", 9_999_999_999);
        })
        .await
        .unwrap();
        let later_gen = load_revocation_for_validation(&host, earlier_gen)
            .await
            .unwrap()
            .rev_state_gen;
        assert!(later_gen > earlier_gen);

        // Attacker (or a stale backup restore) rolls the file back to the
        // earlier, validly-sealed envelope.
        host.write_file(&state_path, &earlier_envelope, 0o600)
            .await
            .unwrap();

        let err = load_revocation_for_validation(&host, later_gen)
            .await
            .unwrap_err();
        match err {
            VaultError::TokenRevoked { message } => {
                assert!(
                    message.contains("rollback"),
                    "expected a rollback-specific message, got: {message}"
                );
            }
            other => panic!("expected VaultError::TokenRevoked, got {other:?}"),
        }
    }

    /// AC8 (deletion): a missing `keys.enc` fails closed for lease
    /// validation with a message naming the absence, distinct from a
    /// tampered/rolled-back store.
    #[tokio::test]
    async fn ac8_missing_store_fails_closed_with_a_distinct_message() {
        let host = TestHost::new();
        // No `seed_key_state` call — the store was never persisted.
        let err = load_revocation_for_validation(&host, 0).await.unwrap_err();
        match err {
            VaultError::TokenRevoked { message } => {
                assert!(
                    message.contains("missing"),
                    "expected a missing-store-specific message, got: {message}"
                );
            }
            other => panic!("expected VaultError::TokenRevoked, got {other:?}"),
        }
    }

    /// Companion to [`ac6_tampered_envelope_fails_closed_for_lease_validation`]:
    /// a truncated/malformed (not merely byte-flipped) `keys.enc` must fail
    /// closed the same way — the same [`RawLoad::Corrupt`] path covers both
    /// "authentication failed" and "didn't even parse as an envelope".
    #[tokio::test]
    async fn truncated_store_fails_closed_for_lease_validation() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("some-jti", 9_999_999_999);
        })
        .await
        .unwrap();

        // Truncate mid-envelope: keep only the IV segment, dropping the
        // authTag and ciphertext entirely.
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let envelope = String::from_utf8(host.read_file(&state_path).await.unwrap()).unwrap();
        let iv_only = envelope.split(':').next().unwrap().to_string();
        host.write_file(&state_path, iv_only.as_bytes(), 0o600)
            .await
            .unwrap();

        let err = load_revocation_for_validation(&host, 0).await.unwrap_err();
        match err {
            VaultError::TokenRevoked { message } => {
                assert!(
                    message.contains("authenticate") || message.contains("parse"),
                    "expected a modification/corruption-specific message, got: {message}"
                );
            }
            other => panic!("expected VaultError::TokenRevoked, got {other:?}"),
        }
    }

    /// AC9/AC10 groundwork: `save_key_state` (the path `rotateKey`/
    /// `revokeKey` use) must never reset revocation state to empty, and
    /// `mutate_revocation_state` must never disturb key material.
    #[tokio::test]
    async fn revocation_state_survives_a_key_rotation() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let revoked = mutate_revocation_state(&host, |state| {
            state.revoke_jti("survives-rotation", 9_999_999_999);
            state.revoke_key("release-signer");
        })
        .await
        .unwrap();

        let (rotated, released) = mutate_key_state(&host, |manager| manager.rotate_key(60_000))
            .await
            .unwrap();
        released.unwrap();
        let rotated_id = rotated.get_current_key().unwrap().id.clone();

        let state = load_revocation_for_validation(&host, revoked.rev_state_gen)
            .await
            .unwrap();
        assert!(state.is_jti_revoked("survives-rotation"));
        assert_eq!(state.min_generation_for("release-signer"), 1);

        // And the reverse: a revocation mutation must not disturb the
        // rotated key material.
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("another-jti", 9_999_999_999);
        })
        .await
        .unwrap();
        let loaded = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(loaded.current.id, rotated_id);
        assert_eq!(
            loaded.previous.as_ref().map(|k| k.id.as_str()),
            Some("k-1-aaaa")
        );
    }

    /// Issue #382: a snapshot taken before another writer revoked the key
    /// cannot be written back over the newer store.
    #[tokio::test]
    async fn save_key_state_never_replaces_an_existing_store() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_key_state(&host, KeyManager::revoke_key)
            .await
            .unwrap()
            .1
            .unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        let stale = KeyStateSnapshot {
            current: make_key("k-1-aaaa", 0x11, 1_705_314_600),
            previous: None,
            grace_period_expires_at_ms: None,
        };
        let err = save_key_state(&host, &stale).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EEXIST"),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
        assert_ne!(
            load_key_state(&host).await.unwrap().unwrap().current.id,
            "k-1-aaaa"
        );
    }

    /// Issue #382: rotation starts from the key on disk, not the caller's
    /// copy, so a key revoked by another writer never comes back as the
    /// grace-period `previous` key. Token-key writes also advance
    /// `rev_state_gen`, so a validator that saw the new state rejects a
    /// restored pre-revocation copy.
    #[tokio::test]
    async fn key_mutations_start_from_disk_and_advance_the_revocation_generation() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let pre_revoke = host.read_file(&state_path).await.unwrap();

        let (revoked, released) = mutate_key_state(&host, KeyManager::revoke_key)
            .await
            .unwrap();
        released.unwrap();
        let replacement = revoked.get_current_key().unwrap().id.clone();
        assert_ne!(replacement, "k-1-aaaa");
        let after_revoke = load_revocation_for_validation(&host, 0).await.unwrap();
        assert_eq!(after_revoke.rev_state_gen, 1);

        let (rotated, released) = mutate_key_state(&host, |manager| manager.rotate_key(60_000))
            .await
            .unwrap();
        released.unwrap();
        let persisted = load_key_state(&host).await.unwrap().unwrap();
        assert_eq!(persisted.current.id, rotated.get_current_key().unwrap().id);
        assert_eq!(persisted.previous.unwrap().id, replacement);
        assert_eq!(
            load_revocation_for_validation(&host, 0)
                .await
                .unwrap()
                .rev_state_gen,
            2
        );

        host.write_file(&state_path, &pre_revoke, 0o600)
            .await
            .unwrap();
        let err = load_revocation_for_validation(&host, after_revoke.rev_state_gen)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::TokenRevoked { .. }), "{err:?}");
    }

    /// A rotation another writer already made is seen under the lock: the
    /// second rotation fails with `RotationInProgress` and writes nothing.
    #[tokio::test]
    async fn a_second_rotation_sees_the_first_on_disk() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_key_state(&host, |manager| manager.rotate_key(60_000))
            .await
            .unwrap()
            .1
            .unwrap();
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();
        let Err(err) = mutate_key_state(&host, |manager| manager.rotate_key(60_000)).await else {
            panic!("a second rotation inside the grace period must fail");
        };
        assert!(
            matches!(err, VaultError::RotationInProgress { .. }),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
    }

    /// A writer cancelled while its host I/O is still pending (the future is
    /// dropped mid-rename) leaves its lock in place, so no other writer can
    /// interleave with I/O that may still land. The store is not wedged: the
    /// lock is reclaimed once its marker is older than `LOCK_STALE_AFTER_MS`
    /// (simulated by back-dating the marker).
    #[tokio::test]
    async fn cancelled_writer_keeps_excluding_until_its_lock_is_stale() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);

        host.hang_rename
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            mutate_key_state(&host, |manager| manager.rotate_key(60_000)),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the hung rename must keep the write pending"
        );
        host.hang_rename
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(host.file_exists(&lock_path).await.unwrap());

        let err = acquire_lock_within(&host, LockWait::start(30))
            .await
            .err()
            .expect("a fresh lock from a cancelled writer must still exclude");
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EEXIST"),
            "{err:?}"
        );

        host.write_file(&lock_path, b"0", 0o600).await.unwrap();
        mutate_key_state(&host, |manager| manager.rotate_key(60_000))
            .await
            .unwrap()
            .1
            .unwrap();
        assert!(!host.file_exists(&lock_path).await.unwrap());
    }

    /// A holder that stalled past the stale threshold and lost its lock to
    /// another writer must not delete that writer's lock when it releases.
    #[tokio::test]
    async fn release_leaves_a_lock_taken_over_by_another_writer() {
        let host = TestHost::new();
        let guard = acquire_lock(&host).await.unwrap();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        host.write_file(&lock_path, b"99999999999999", 0o600)
            .await
            .unwrap();
        guard.release().await.unwrap();
        assert_eq!(host.read_file(&lock_path).await.unwrap(), b"99999999999999");
    }

    /// A release that fails after a successful update is reported, and says
    /// the update itself was saved.
    #[tokio::test]
    async fn failed_release_after_a_saved_update_is_reported() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        host.fail_lock_delete
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = mutate_revocation_state(&host, |state| {
            state.revoke_jti("saved-jti", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { permission, message, .. }
                if permission == "lock" && message.contains("was saved")),
            "{err:?}"
        );
        let state = load_revocation_for_validation(&host, 0).await.unwrap();
        assert!(state.is_jti_revoked("saved-jti"));
    }

    #[tokio::test]
    async fn mutate_revocation_state_refuses_when_no_key_state_persisted_yet() {
        let host = TestHost::new();
        let err = mutate_revocation_state(&host, |state| {
            state.revoke_jti("jti", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(matches!(err, VaultError::Other(_)));
    }

    // -------------------------------------------------------------------
    // Regression: `save_key_state` must refuse to write over a corrupt
    // store rather than silently defaulting the revocation portion to
    // empty (a single flipped bit in `keys.enc` followed by a routine
    // rotate/revoke would otherwise silently un-revoke every outstanding
    // lease).
    // -------------------------------------------------------------------

    /// Simulates `rotate_key`'s `persist_key_state` call against a corrupt
    /// store: it must refuse with a typed error, and must not touch the
    /// on-disk file at all.
    #[tokio::test]
    async fn save_key_state_refuses_on_corrupt_store_simulating_rotate() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("pre-corruption-jti", 9_999_999_999);
        })
        .await
        .unwrap();

        tamper_stored_envelope(&host).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        // A rotation would supply fresh current/previous key material, with
        // no knowledge of (and no intent to touch) revocation state.
        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-2-bbbb", 0x22, 1_705_314_600),
                previous: Some(make_key("k-1-aaaa", 0x11, 1_705_300_000)),
                grace_period_expires_at_ms: Some((time::now_millis() + 60_000) as u64),
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, VaultError::Decryption { .. }),
            "expected VaultError::Decryption, got {err:?}"
        );
        let after = host.read_file(&state_path).await.unwrap();
        assert_eq!(before, after, "corrupt store must be left byte-identical");
    }

    /// Same as above but simulating `revoke_key`'s `persist_key_state` call
    /// (only `current` supplied, no `previous`/grace period).
    #[tokio::test]
    async fn save_key_state_refuses_on_corrupt_store_simulating_revoke() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("pre-corruption-jti-2", 9_999_999_999);
        })
        .await
        .unwrap();

        tamper_stored_envelope(&host).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        let err = save_key_state(
            &host,
            &KeyStateSnapshot {
                current: make_key("k-revoked-cccc", 0x33, 1_705_314_600),
                previous: None,
                grace_period_expires_at_ms: None,
            },
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, VaultError::Decryption { .. }),
            "expected VaultError::Decryption, got {err:?}"
        );
        let after = host.read_file(&state_path).await.unwrap();
        assert_eq!(before, after, "corrupt store must be left byte-identical");
    }

    // -------------------------------------------------------------------
    // Regression: a read failure on a `keys.enc` that exists (permission
    // denied, transient I/O error) must not be classified the same as
    // "the file was never created" — `try_load_raw` now propagates it as a
    // typed error instead of collapsing to `RawLoad::Absent`.
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn unreadable_existing_state_file_surfaces_as_typed_error_not_absent() {
        let host = TestHost::new();
        seed_key_state(&host).await;

        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.deny_read.lock().unwrap().insert(state_path.clone());

        let err = load_key_state(&host).await.unwrap_err();
        match err {
            VaultError::Filesystem {
                path, permission, ..
            } => {
                assert_eq!(path, state_path.display().to_string());
                assert_eq!(permission, "read");
            }
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
    }

    /// Same classification bug, exercised through the lease-revocation
    /// loader: an unreadable-but-present store must not resolve to "no
    /// revocations" (which `RawLoad::Absent` would trigger via a distinct,
    /// misleading "keys.enc is missing" message).
    #[tokio::test]
    async fn unreadable_existing_state_file_surfaces_as_typed_error_for_lease_validation() {
        let host = TestHost::new();
        seed_key_state(&host).await;

        let state_path = host.config_dir().join(KEY_STATE_FILE);
        host.deny_read.lock().unwrap().insert(state_path.clone());

        let err = load_revocation_for_validation(&host, 0).await.unwrap_err();
        assert!(
            matches!(err, VaultError::Filesystem { .. }),
            "expected VaultError::Filesystem (not a TokenRevoked \"missing\" collapse), got {err:?}"
        );
    }

    // -------------------------------------------------------------------
    // Issue #322 — cross-process revocation-state lock.
    // -------------------------------------------------------------------

    /// A host that implements no `HostPlatform` capability beyond the bare
    /// minimum required by the trait — every optional method (including
    /// `try_create_lock_file`) is left at its default. Stands in for the
    /// WASM/JS bridge's documented fallback (`JsHostPlatform` does not
    /// override `try_create_lock_file` either — see that struct's doc
    /// comment in `crates/vaultkeeper-wasm/src/wasm_impl.rs`), without
    /// pulling in a wasm32 target to exercise it.
    struct DefaultLockHost {
        config_dir: PathBuf,
    }

    #[async_trait::async_trait]
    impl HostPlatform for DefaultLockHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            unimplemented!("not exercised by this test")
        }
        /// This double has no links or special files to refuse.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn read_file(&self, _path: &Path) -> Result<Vec<u8>, VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn write_file(
            &self,
            _path: &Path,
            _content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn file_exists(&self, _path: &Path) -> Result<bool, VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn delete_file(&self, _path: &Path) -> Result<(), VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn list_dir(&self, _path: &Path) -> Result<Vec<String>, VaultError> {
            unimplemented!("not exercised by this test")
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    /// The wasm/JS bridge contract (issue #322): a host that doesn't
    /// override `try_create_lock_file` — every `HostPlatform` implementation
    /// as of this change other than `NativeHostPlatform`, including
    /// `JsHostPlatform` — gets the trait's fail-closed default: a typed
    /// error, never a silent `Ok(())`. A silently-permissive default would
    /// let two overlapping writers both believe they hold an exclusive lock,
    /// which is the exact bug this issue exists to fix, one layer up.
    #[tokio::test]
    async fn default_try_create_lock_file_fails_closed_not_permissively() {
        let host = DefaultLockHost {
            config_dir: PathBuf::from("/test/config"),
        };
        let err = host
            .try_create_lock_file(Path::new("/test/config/keys.enc.lock"), b"123")
            .await
            .unwrap_err();
        assert!(
            matches!(err, VaultError::LockingNotSupported { .. }),
            "expected the fail-closed default (VaultError::LockingNotSupported), got {err:?}"
        );
    }

    /// Regression test for issue #322 review feedback: `acquire_lock` must
    /// only treat the dedicated `VaultError::LockingNotSupported` sentinel as
    /// "this host doesn't support locking" — a genuine `VaultError::Other`
    /// failure from a real host's `try_create_lock_file` (e.g. some
    /// unrelated I/O error the host chose to report generically) must
    /// propagate as a hard error instead of being silently downgraded to
    /// "proceed unlocked". Before the fix, `acquire_lock` matched on
    /// `Err(VaultError::Other(_))`, which could not distinguish "locking
    /// unsupported" from any other `Other`-shaped failure.
    #[tokio::test]
    async fn acquire_lock_propagates_a_genuine_other_error_instead_of_downgrading_it() {
        struct OtherErrorHost {
            config_dir: PathBuf,
        }

        #[async_trait::async_trait]
        impl HostPlatform for OtherErrorHost {
            fn key_unlock(&self) -> crate::backend::KeyUnlock {
                crate::backend::KeyUnlock::development_plain_key()
            }
            async fn exec(
                &self,
                _cmd: &str,
                _args: &[&str],
                _options: ExecOptions<'_>,
            ) -> Result<ExecOutput, VaultError> {
                unimplemented!("not exercised by this test")
            }
            /// This double has no links or special files to refuse.
            async fn read_regular_file(
                &self,
                path: &Path,
                _max_len: u64,
            ) -> Result<Vec<u8>, VaultError> {
                self.read_file(path).await
            }
            async fn read_file(&self, _path: &Path) -> Result<Vec<u8>, VaultError> {
                unimplemented!("not exercised by this test")
            }
            async fn write_file(
                &self,
                _path: &Path,
                _content: &[u8],
                _mode: u32,
            ) -> Result<(), VaultError> {
                unimplemented!("not exercised by this test")
            }
            async fn file_exists(&self, _path: &Path) -> Result<bool, VaultError> {
                unimplemented!("not exercised by this test")
            }
            async fn delete_file(&self, _path: &Path) -> Result<(), VaultError> {
                unimplemented!("not exercised by this test")
            }
            async fn list_dir(&self, _path: &Path) -> Result<Vec<String>, VaultError> {
                unimplemented!("not exercised by this test")
            }
            async fn try_create_lock_file(
                &self,
                _path: &Path,
                _content: &[u8],
            ) -> Result<(), VaultError> {
                Err(VaultError::Other(
                    "some unrelated failure this host chose to report generically".into(),
                ))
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

        let host = OtherErrorHost {
            config_dir: PathBuf::from("/test/config"),
        };
        // `LockGuard` (the `Ok` type) intentionally doesn't implement
        // `Debug` (see its struct doc comment — it deliberately isn't
        // meant to be inspected/printed), so `unwrap_err()` isn't available
        // here; match instead.
        let result = acquire_lock(&host).await;
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("expected acquire_lock to propagate the genuine Other failure"),
        };
        assert!(
            matches!(err, VaultError::Other(_)),
            "a genuine Other failure must propagate, not be downgraded to unlocked; got {err:?}"
        );
    }

    /// A live lock that remains busy indefinitely or releases after a prescribed
    /// number of collisions, independently of wall-clock and executor timing.
    struct ContendedFreshHost {
        config_dir: PathBuf,
        remaining_collisions: Mutex<Option<usize>>,
        /// The marker of the acquisition that finally succeeded, which the
        /// acquirer reads back to confirm it holds the lock.
        held: Mutex<Option<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl HostPlatform for ContendedFreshHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            unimplemented!("not exercised by this test")
        }
        /// This double has no links or special files to refuse.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.read_file(path).await
        }
        async fn read_file(&self, _path: &Path) -> Result<Vec<u8>, VaultError> {
            if let Some(held) = self.held.lock().unwrap().clone() {
                return Ok(held);
            }
            // Always "just created" — never stale, so `take_over_if_stale`
            // never fires and the retry loop must run to genuine
            // exhaustion rather than resolving via takeover.
            Ok(time::now_millis().to_string().into_bytes())
        }
        async fn write_file(
            &self,
            _path: &Path,
            _content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn file_exists(&self, _path: &Path) -> Result<bool, VaultError> {
            unimplemented!("not exercised by this test")
        }
        async fn delete_file(&self, _path: &Path) -> Result<(), VaultError> {
            // Release removes the acquired lock (moved aside first); a
            // takeover never decides the marker is stale here.
            self.held.lock().unwrap().take();
            Ok(())
        }
        async fn rename_file(&self, _from: &Path, _to: &Path) -> Result<(), VaultError> {
            // Release moves the held lock aside before deleting it.
            Ok(())
        }
        async fn list_dir(&self, _path: &Path) -> Result<Vec<String>, VaultError> {
            // The aside sweep after acquisition finds nothing to remove.
            Ok(Vec::new())
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            if let Some(remaining) = self.remaining_collisions.lock().unwrap().as_mut() {
                if *remaining == 0 {
                    *self.held.lock().unwrap() = Some(content.to_vec());
                    return Ok(());
                }
                *remaining -= 1;
            }
            Err(VaultError::Filesystem {
                message: format!("Lock contention: {} is already held", path.display()),
                path: path.display().to_string(),
                permission: "lock".to_string(),
                code: Some("EEXIST".to_string()),
            })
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

    /// A live owner may keep colliding with a native acquirer for well over a
    /// fixed 50-attempt window before releasing the lock.
    #[tokio::test]
    async fn acquire_lock_survives_sustained_native_contention() {
        let host = ContendedFreshHost {
            config_dir: PathBuf::from("/test/config"),
            remaining_collisions: Mutex::new(Some(50)),
            held: Mutex::new(None),
        };

        let guard = acquire_lock(&host)
            .await
            .expect("live owner released the lock");
        guard.release().await.unwrap();
    }

    /// Regression test for a coverage gap in `acquire_lock`'s bounded-retry
    /// loop: the timeout branch (never resolving via a successful retry or a
    /// stale-lock takeover) had zero test coverage. Uses
    /// [`ContendedFreshHost`], whose lock is both permanently contended
    /// and permanently "fresh", so every attempt hits contention until the
    /// wait budget runs out.
    ///
    /// Uses a short injected budget rather than the production
    /// `LOCK_WAIT_BUDGET_MS`, so the test stays fast, and checks that the
    /// timeout is driven by elapsed time: it fires no earlier than the budget
    /// and not long after it.
    #[tokio::test]
    async fn acquire_lock_times_out_when_contention_never_clears() {
        const BUDGET_MS: u64 = 150;
        let host = ContendedFreshHost {
            config_dir: PathBuf::from("/test/config"),
            remaining_collisions: Mutex::new(None),
            held: Mutex::new(None),
        };

        let start = std::time::Instant::now();
        let result = acquire_lock_within(&host, LockWait::start(BUDGET_MS)).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(BUDGET_MS),
            "timed out after {elapsed:?}, before the {BUDGET_MS}ms budget"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(BUDGET_MS + 2_000),
            "timed out after {elapsed:?}, far past the {BUDGET_MS}ms budget"
        );
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("expected acquire_lock to time out, not succeed"),
        };
        assert!(
            matches!(
                err,
                VaultError::Filesystem {
                    ref permission,
                    ref code,
                    ..
                } if permission == "lock" && code.as_deref() == Some("EEXIST")
            ),
            "expected the timeout arm's Filesystem/lock/EEXIST shape, got {err:?}"
        );
        if let VaultError::Filesystem { ref message, .. } = err {
            assert!(
                message.contains("Timed out waiting") && message.contains("attempts over"),
                "expected the timeout message with attempts and elapsed time, got {message:?}"
            );
        }
    }

    /// Issue #382: a host that cannot create the lock file exclusively (the
    /// trait's `LockingNotSupported` default) refuses key-state writes rather
    /// than proceeding unlocked, where a concurrent writer's revocation could
    /// be lost. The store is left untouched.
    #[tokio::test]
    async fn non_locking_host_refuses_key_state_writes() {
        struct NoLockHost(TestHost);

        #[async_trait::async_trait]
        impl HostPlatform for NoLockHost {
            fn key_unlock(&self) -> crate::backend::KeyUnlock {
                crate::backend::KeyUnlock::development_plain_key()
            }
            async fn exec(
                &self,
                cmd: &str,
                args: &[&str],
                options: ExecOptions<'_>,
            ) -> Result<ExecOutput, VaultError> {
                self.0.exec(cmd, args, options).await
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
                self.0.read_file(path).await
            }
            async fn write_file(
                &self,
                path: &Path,
                content: &[u8],
                mode: u32,
            ) -> Result<(), VaultError> {
                self.0.write_file(path, content, mode).await
            }
            async fn publish_file_if_absent(
                &self,
                path: &Path,
                content: &[u8],
            ) -> Result<bool, VaultError> {
                self.0.publish_file_if_absent(path, content).await
            }
            async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
                self.0.file_exists(path).await
            }
            async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
                self.0.delete_file(path).await
            }
            async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
                self.0.rename_file(from, to).await
            }
            async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
                self.0.list_dir(path).await
            }
            fn platform(&self) -> Platform {
                self.0.platform()
            }
            fn config_dir(&self) -> &Path {
                self.0.config_dir()
            }
        }

        let host = NoLockHost(TestHost::new());
        seed_key_state(&host.0).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        let err = mutate_revocation_state(&host, |state| {
            state.revoke_jti("never-applied-jti", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, VaultError::LockingNotSupported { .. }),
            "{err:?}"
        );

        let Err(err) = mutate_key_state(&host, |manager| manager.rotate_key(60_000)).await else {
            panic!("rotation must not succeed without a lock");
        };
        assert!(
            matches!(err, VaultError::LockingNotSupported { .. }),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
    }

    /// Issue #322 AC: the lock is released promptly on the error/early-return
    /// path, not just on success — a corrupt store makes
    /// `mutate_revocation_state` fail closed (see
    /// `ac6_tampered_envelope_fails_closed_for_lease_validation`), and that
    /// failure must not leave the lock file behind for the next caller to
    /// wait out a full stale-lock timeout on.
    #[tokio::test]
    async fn lock_is_released_immediately_when_the_critical_section_errors() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        tamper_stored_envelope(&host).await;

        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);

        let err = mutate_revocation_state(&host, |state| {
            state.revoke_jti("never-applied-jti", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(matches!(err, VaultError::Decryption { .. }));

        assert!(
            !host.file_exists(&lock_path).await.unwrap(),
            "the lock file must not survive a failed critical section"
        );

        // Proves the release was real, not merely "the file happens to be
        // absent": a fresh acquisition succeeds immediately (no contention),
        // which would fail/hang were the lock still held.
        let guard = acquire_lock(&host).await.unwrap();
        guard.release().await.unwrap();
    }

    /// Issue #322 AC: stale-lock takeover. A lock file left behind with an
    /// acquisition timestamp far enough in the past to be considered
    /// abandoned (standing in for a holder that crashed or panicked before
    /// reaching `LockGuard::release`) does not permanently wedge
    /// acquisition — see `LockGuard`'s doc comment for why recovering a
    /// panic-abandoned lock is this takeover's job, not `Drop`'s.
    #[tokio::test]
    async fn stale_lock_left_by_a_panicked_holder_is_taken_over() {
        let host = TestHost::new();
        seed_key_state(&host).await;

        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        // "0" epoch milliseconds — always older than `LOCK_STALE_AFTER_MS`.
        host.write_file(&lock_path, b"0", 0o600).await.unwrap();

        let result = mutate_revocation_state(&host, |state| {
            state.revoke_jti("post-takeover-jti", 9_999_999_999);
        })
        .await
        .unwrap();
        assert!(result.is_jti_revoked("post-takeover-jti"));
    }

    /// A panic inside `with_revocation_lock`'s critical section is the one
    /// path that reaches `LockGuard::drop` without `release()` having run
    /// (see that struct's doc comment). This test drives a real panic
    /// through a real (spawned) unwind — rather than asserting on `Drop`'s
    /// internals directly — and confirms two things: the lock left behind
    /// is recovered by the ordinary stale-lock takeover path (not by
    /// `Drop` itself), and `Drop`'s `debug_assert` safety net does not fire
    /// on this path. That assert only skips when
    /// `std::thread::panicking()` is true; if it fired anyway it would be a
    /// panic raised while already unwinding from another panic, which
    /// aborts the process outright — so this test completing at all (rather
    /// than the whole binary aborting) is itself proof the guard's `Drop`
    /// stayed silent here, as designed.
    ///
    /// `with_revocation_lock` is async, so a synchronous
    /// `std::panic::catch_unwind` around it doesn't cleanly apply across
    /// `.await` points; a spawned task's `JoinHandle` gives the same
    /// "did it panic" signal without fighting the executor.
    #[tokio::test]
    async fn panicking_critical_section_is_recovered_by_stale_lock_takeover() {
        let host = Arc::new(TestHost::new());
        seed_key_state(&host).await;

        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);

        let task_host = Arc::clone(&host);
        let join_result = tokio::spawn(async move {
            with_revocation_lock::<(), _, _>(&*task_host, |_fence| async {
                panic!("simulated panic inside the revocation-state critical section");
            })
            .await
        })
        .await;

        let join_err = join_result.expect_err("expected the spawned task to have panicked");
        assert!(
            join_err.is_panic(),
            "expected a panic-flavored JoinError, got {join_err:?}"
        );

        // The panic pre-empted `LockGuard::release`, so the lock file is
        // left behind — abandoned, not released — exactly as a real
        // crashed process would leave it.
        assert!(
            host.file_exists(&lock_path).await.unwrap(),
            "the panicked holder's lock file must still be present, not released"
        );

        // Simulate the passage of time past `LOCK_STALE_AFTER_MS`, the same
        // synthetic-stale-marker technique
        // `stale_lock_left_by_a_panicked_holder_is_taken_over` uses above.
        host.write_file(&lock_path, b"0", 0o600).await.unwrap();

        let result = mutate_revocation_state(&*host, |state| {
            state.revoke_jti("post-panic-takeover-jti", 9_999_999_999);
        })
        .await
        .unwrap();
        assert!(result.is_jti_revoked("post-panic-takeover-jti"));
    }

    /// A lock file whose marker is empty or not a timestamp is left by a
    /// writer killed between creating the file and writing its marker. It
    /// is not taken over while the file is fresh (its creator may still be
    /// writing the marker), and is taken over once the file itself is older
    /// than the stale threshold, so it cannot block key updates forever.
    #[tokio::test]
    async fn unrecognised_lock_marker_is_reclaimed_once_the_file_is_stale() {
        for marker in [&b""[..], b"not-a-timestamp"] {
            let host = TestHost::new();
            let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
            host.write_file(&lock_path, marker, 0o600).await.unwrap();

            take_over_if_stale(&host, &lock_path).await;
            assert!(
                host.file_exists(&lock_path).await.unwrap(),
                "a fresh lock file must be left in place"
            );

            host.set_modified(&lock_path, now_ms() - 31_000);
            take_over_if_stale(&host, &lock_path).await;
            assert!(
                !host.file_exists(&lock_path).await.unwrap(),
                "a stale lock file with marker {marker:?} must be taken over"
            );
        }
    }

    /// An empty lock left by a crashed writer does not block rotation and
    /// revocation: the next writer takes it over once it is stale.
    #[tokio::test]
    async fn key_updates_proceed_past_an_abandoned_empty_lock() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        host.write_file(&lock_path, b"", 0o600).await.unwrap();
        host.set_modified(&lock_path, now_ms() - 60_000);

        let (_, released) = mutate_key_state(&host, KeyManager::revoke_key)
            .await
            .unwrap();
        released.unwrap();
        assert!(!host.file_exists(&lock_path).await.unwrap());
    }

    /// Without a modification time from the host, an unrecognised marker is
    /// never taken over: there is nothing to judge its age by.
    #[test]
    fn unrecognised_lock_marker_without_a_modification_time_is_kept() {
        assert!(!lock_is_stale(b"", None, time::now_millis()));
        assert!(!lock_is_stale(b"garbage", None, time::now_millis()));
    }

    /// A marker dated in the future (the clock was stepped back after the
    /// lock was written) is stale once it is more than the threshold ahead,
    /// rather than for as long as the clock step.
    #[test]
    fn future_dated_lock_marker_is_capped_at_the_stale_threshold() {
        let now = 10_000_000_u128;
        let ahead = |ms: u128| (now + ms).to_string().into_bytes();
        assert!(!lock_is_stale(&ahead(1_000), None, now));
        assert!(!lock_is_stale(&ahead(LOCK_STALE_AFTER_MS), None, now));
        assert!(lock_is_stale(&ahead(LOCK_STALE_AFTER_MS + 1), None, now));
        assert!(lock_is_stale(&ahead(3_600_000), None, now));
        // A future-dated modification time is capped the same way.
        let future = u64::try_from(now + 3_600_000).unwrap();
        assert!(lock_is_stale(b"", Some(future), now));
    }

    /// A host wrapper that simulates a *second* contender taking over the
    /// same stale lock in the gap between `take_over_if_stale`'s two reads
    /// of the marker — used by
    /// [`take_over_if_stale_never_deletes_a_lock_recreated_between_its_reads`]
    /// to deterministically reproduce the exact interleaving issue #322
    /// review flagged, rather than relying on real thread-scheduling timing
    /// (which could pass or fail depending on luck).
    struct RaceDuringTakeoverHost {
        inner: TestHost,
        /// Number of `read_file` calls observed for the lock path so far.
        lock_reads: std::sync::atomic::AtomicUsize,
        /// The marker the second contender's fresh lock holds.
        recreated: &'static [u8],
    }

    #[async_trait::async_trait]
    impl HostPlatform for RaceDuringTakeoverHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            cmd: &str,
            args: &[&str],
            options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            self.inner.exec(cmd, args, options).await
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
            if path == self.inner.config_dir().join(REVOCATION_LOCK_FILE) {
                let call = self
                    .lock_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if call == 1 {
                    // This is `take_over_if_stale`'s confirmation read — the
                    // second time it reads the lock marker, immediately
                    // before it would otherwise delete it. Simulate a
                    // second contender winning the takeover race first: it
                    // deleted the stale marker and created its own fresh,
                    // valid lock, right in this gap.
                    self.inner
                        .write_file(path, self.recreated, 0o600)
                        .await
                        .unwrap();
                }
            }
            self.inner.read_file(path).await
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            mode: u32,
        ) -> Result<(), VaultError> {
            self.inner.write_file(path, content, mode).await
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            self.inner.file_exists(path).await
        }
        async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
            self.inner.file_modified_ms(path).await
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            self.inner.delete_file(path).await
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            self.inner.rename_file(from, to).await
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            self.inner.list_dir(path).await
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            self.inner.try_create_lock_file(path, content).await
        }
        fn supports_atomic_rename(&self) -> bool {
            true
        }
        fn platform(&self) -> Platform {
            self.inner.platform()
        }
        fn config_dir(&self) -> &Path {
            self.inner.config_dir()
        }
    }

    /// Regression test for issue #322 review feedback: `take_over_if_stale`
    /// must not delete a lock file that a concurrent contender has already
    /// taken over and recreated in the window between this function's
    /// staleness read and its delete call. Before the fix, an unconditional
    /// delete at that point would tear down the *new* holder's valid lock
    /// (not the stale one this function decided to reap), letting a third
    /// party acquire the now-vacant path too — two simultaneous holders,
    /// exactly the bug this whole mechanism exists to prevent.
    #[tokio::test]
    async fn take_over_if_stale_never_deletes_a_lock_recreated_between_its_reads() {
        let inner = TestHost::new();
        let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
        // "0" epoch milliseconds — always older than `LOCK_STALE_AFTER_MS`,
        // so the first read correctly judges this stale.
        inner.write_file(&lock_path, b"0", 0o600).await.unwrap();

        let host = RaceDuringTakeoverHost {
            inner,
            lock_reads: std::sync::atomic::AtomicUsize::new(0),
            recreated: b"fresh-holders-marker",
        };

        take_over_if_stale(&host, &lock_path).await;

        assert_eq!(
            host.inner.read_file(&lock_path).await.unwrap(),
            b"fresh-holders-marker",
            "the concurrent contender's freshly recreated lock must survive \
             take_over_if_stale untouched"
        );
    }

    /// The same re-read guard for an empty marker: two empty lock files have
    /// identical contents, so the guard tells them apart by modification
    /// time and leaves a freshly recreated (still empty) lock alone.
    #[tokio::test]
    async fn take_over_if_stale_never_deletes_a_recreated_empty_lock() {
        let inner = TestHost::new();
        let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
        inner.write_file(&lock_path, b"", 0o600).await.unwrap();
        inner.set_modified(&lock_path, now_ms() - 60_000);

        let host = RaceDuringTakeoverHost {
            inner,
            lock_reads: std::sync::atomic::AtomicUsize::new(0),
            recreated: b"",
        };

        take_over_if_stale(&host, &lock_path).await;

        assert!(
            host.inner.file_exists(&lock_path).await.unwrap(),
            "a lock recreated between the two reads must survive"
        );
    }

    /// Which host call [`InterleaveHost`] is about to make.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LockOp {
        Read,
        Modified,
        Rename,
        Delete,
        Create,
    }

    /// [`TestHost`] with a hook that runs just before every call on the lock
    /// path (`Rename` is matched on its source), so a test can inject another
    /// writer's action at an exact point of an acquire, takeover or release.
    /// The hook receives the operation and how many calls of that operation
    /// on the lock path came before it.
    struct InterleaveHost {
        inner: TestHost,
        counts: Mutex<HashMap<&'static str, usize>>,
        #[allow(clippy::type_complexity)]
        hook: Box<dyn Fn(&TestHost, LockOp, usize) + Send + Sync>,
    }

    impl InterleaveHost {
        fn new(hook: impl Fn(&TestHost, LockOp, usize) + Send + Sync + 'static) -> Self {
            Self {
                inner: TestHost::new(),
                counts: Mutex::new(HashMap::new()),
                hook: Box::new(hook),
            }
        }

        fn before(&self, path: &Path, op: LockOp) {
            if path != self.inner.config_dir().join(REVOCATION_LOCK_FILE) {
                return;
            }
            let key = match op {
                LockOp::Read => "read",
                LockOp::Modified => "modified",
                LockOp::Rename => "rename",
                LockOp::Delete => "delete",
                LockOp::Create => "create",
            };
            let index = {
                let mut counts = self.counts.lock().unwrap();
                let count = counts.entry(key).or_insert(0);
                *count += 1;
                *count - 1
            };
            (self.hook)(&self.inner, op, index);
        }
    }

    /// Replace the lock file's bytes without changing its modification
    /// time: another writer's lock appearing between two calls.
    fn put_lock(host: &TestHost, marker: &[u8]) {
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        host.files
            .lock()
            .unwrap()
            .insert(lock_path.clone(), marker.to_vec());
        host.touch(&lock_path);
    }

    #[async_trait::async_trait]
    impl HostPlatform for InterleaveHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            cmd: &str,
            args: &[&str],
            options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            self.inner.exec(cmd, args, options).await
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            self.before(path, LockOp::Read);
            self.inner.read_file(path).await
        }
        async fn read_regular_file(
            &self,
            path: &Path,
            max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            self.before(path, LockOp::Read);
            self.inner.read_regular_file(path, max_len).await
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            mode: u32,
        ) -> Result<(), VaultError> {
            self.inner.write_file(path, content, mode).await
        }
        async fn publish_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<bool, VaultError> {
            self.inner.publish_file_if_absent(path, content).await
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            self.inner.file_exists(path).await
        }
        async fn file_modified_ms(&self, path: &Path) -> Result<Option<u64>, VaultError> {
            self.before(path, LockOp::Modified);
            self.inner.file_modified_ms(path).await
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            self.before(path, LockOp::Delete);
            self.inner.delete_file(path).await
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            self.before(from, LockOp::Rename);
            self.inner.rename_file(from, to).await
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            self.inner.list_dir(path).await
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            self.before(path, LockOp::Create);
            self.inner.try_create_lock_file(path, content).await
        }
        fn supports_atomic_rename(&self) -> bool {
            true
        }
        fn platform(&self) -> Platform {
            self.inner.platform()
        }
        fn config_dir(&self) -> &Path {
            self.inner.config_dir()
        }
    }

    /// Issue #459: the interleaving the confirmation read cannot close. Two
    /// waiters judge the same lock stale; the other one takes it over and a
    /// new writer creates a fresh lock **after** this waiter's confirmation
    /// read but before it acts. Deleting by path at that point (the old
    /// behaviour) removed the new writer's live lock, so a third writer could
    /// acquire too. Takeover now renames the lock aside, sees that what it
    /// moved is fresh, and puts it back.
    #[tokio::test]
    async fn take_over_never_deletes_a_lock_recreated_after_its_confirmation_read() {
        let fresh = new_lock_marker().unwrap();
        let injected = fresh.clone();
        let host = InterleaveHost::new(move |inner, op, index| {
            // Just before the confirmation read's modification-time call
            // (the confirmation already read "0"), the other waiter takes
            // over and a new writer creates its lock. The swap keeps the
            // stale modification time, so the confirmation still matches.
            if op == LockOp::Modified && index == 1 {
                let inner_lock = inner.config_dir().join(REVOCATION_LOCK_FILE);
                let stale_modified = inner.modified.lock().unwrap().get(&inner_lock).copied();
                put_lock(inner, &injected);
                if let Some(ms) = stale_modified {
                    inner.set_modified(&inner_lock, ms);
                }
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        host.inner
            .write_file(&lock_path, b"0", 0o600)
            .await
            .unwrap();
        host.inner.set_modified(&lock_path, now_ms() - 60_000);

        take_over_if_stale(&host, &lock_path).await;

        assert_eq!(
            host.inner.read_file(&lock_path).await.unwrap(),
            fresh,
            "the new writer's lock must survive the takeover"
        );
        assert_no_aside_files(&host.inner).await;
    }

    /// Issue #459: a lock this writer just created can be moved aside by a
    /// taker that misjudged it, and another writer can create the lock in
    /// the moment the path is empty. Creation succeeding is then not enough:
    /// the acquirer reads its marker back and treats another writer's marker
    /// as contention, leaving that lock alone.
    #[tokio::test]
    async fn acquire_treats_a_lock_replaced_right_after_creation_as_contention() {
        let other = new_lock_marker().unwrap();
        let injected = other.clone();
        let host = InterleaveHost::new(move |inner, op, index| {
            // The read right after the first successful create.
            if op == LockOp::Read && index == 0 {
                put_lock(inner, &injected);
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);

        let Err(err) = acquire_lock_within(&host, LockWait::start(30)).await else {
            panic!("a writer whose lock was replaced must not believe it holds it");
        };
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EEXIST"),
            "{err:?}"
        );
        assert_eq!(host.inner.read_file(&lock_path).await.unwrap(), other);
    }

    /// A lock this writer just created that a mistaken taker moved aside
    /// (and has not yet put back) is re-created with the same marker, so the
    /// writer holds it and the taker's later restore finds the path taken.
    #[tokio::test]
    async fn acquire_recreates_its_own_lock_moved_aside_by_a_mistaken_taker() {
        let host = InterleaveHost::new(move |inner, op, index| {
            if op == LockOp::Read && index == 0 {
                let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
                inner.files.lock().unwrap().remove(&lock_path);
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let Ok(guard) = acquire_lock_within(&host, LockWait::start(1_000)).await else {
            panic!("the writer must hold its re-created lock");
        };
        assert_eq!(
            host.inner.read_file(&lock_path).await.unwrap(),
            guard.marker
        );
        guard.release().await.unwrap();
        assert!(!host.inner.file_exists(&lock_path).await.unwrap());
    }

    /// Issue #473: a holder that stalls inside release for longer than the
    /// stale threshold can find its lock taken over by the time it acts.
    /// Release used to read the marker and then delete the path, so a
    /// takeover landing between those calls lost its lock. Release now
    /// renames whatever is at the path aside and puts back a lock that is
    /// not its own.
    #[tokio::test]
    async fn release_never_removes_a_lock_taken_over_while_it_stalled() {
        let other = new_lock_marker().unwrap();
        let injected = other.clone();
        let releasing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let armed = Arc::clone(&releasing);
        let host = InterleaveHost::new(move |inner, op, _| {
            // The takeover lands just before release acts on the lock path:
            // after the old protocol's marker check, before its delete; and
            // before the new protocol's rename.
            if armed.load(std::sync::atomic::Ordering::SeqCst)
                && matches!(op, LockOp::Delete | LockOp::Rename)
            {
                armed.store(false, std::sync::atomic::Ordering::SeqCst);
                put_lock(inner, &injected);
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let Ok(guard) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };
        releasing.store(true, std::sync::atomic::Ordering::SeqCst);
        guard.release().await.unwrap();
        assert_eq!(host.inner.read_file(&lock_path).await.unwrap(), other);
        assert_no_aside_files(&host.inner).await;
    }

    /// Review of #480: a holder that was taken over (it stalled past the
    /// stale threshold) releases while its successor holds the lock. Release
    /// used to rename whatever was at the lock path aside before reading it,
    /// so the successor's live lock was moved (and only later put back): its
    /// fence failed in that gap, and a third writer could create the lock.
    /// Release now reads first and leaves another writer's lock untouched.
    #[tokio::test]
    async fn taken_over_releaser_never_moves_its_successors_lock() {
        let touched = Arc::new(Mutex::new(Vec::new()));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (log, gate) = (Arc::clone(&touched), Arc::clone(&armed));
        let host = InterleaveHost::new(move |_, op, _| {
            if gate.load(std::sync::atomic::Ordering::SeqCst)
                && matches!(op, LockOp::Rename | LockOp::Delete | LockOp::Create)
            {
                log.lock().unwrap().push(op);
            }
        });
        seed_key_state(&host.inner).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let Ok(stalled) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };

        // The successor took the lock over while the first holder stalled.
        let successor = new_lock_marker().unwrap();
        put_lock(&host.inner, &successor);
        let successor_fence = LockFence {
            lock_path: lock_path.clone(),
            marker: successor.clone(),
        };

        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        stalled.release().await.unwrap();
        armed.store(false, std::sync::atomic::Ordering::SeqCst);

        assert_eq!(
            *touched.lock().unwrap(),
            Vec::<LockOp>::new(),
            "release must not move, delete or recreate another writer's lock"
        );
        assert_eq!(host.inner.read_file(&lock_path).await.unwrap(), successor);
        let envelope = host.inner.read_file(&state_path).await.unwrap();
        successor_fence.confirm(&host, &envelope).await.unwrap();
        assert_no_aside_files(&host.inner).await;
    }

    /// Review of #480 (phantom lock): a mistaken taker can put back a lock
    /// this acquirer created and already gave up as contention. Nobody else
    /// owns it, so the acquirer adopts it instead of waiting for it to go
    /// stale.
    #[tokio::test]
    async fn acquire_adopts_its_own_earlier_lock_put_back_by_a_mistaken_taker() {
        let first = Arc::new(Mutex::new(None::<Vec<u8>>));
        let seen = Arc::clone(&first);
        let other = new_lock_marker().unwrap();
        let host = InterleaveHost::new(move |inner, op, index| {
            let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
            match (op, index) {
                // Right after our first create: a taker moves our lock
                // aside and another writer creates the lock.
                (LockOp::Read, 0) => {
                    let ours = inner.files.lock().unwrap().get(&lock_path).cloned();
                    *seen.lock().unwrap() = ours;
                    put_lock(inner, &other);
                }
                // Before our next create: that writer releases, and the
                // taker's restore of our first lock lands.
                (LockOp::Create, 1) => {
                    let ours = seen.lock().unwrap().clone().unwrap();
                    put_lock(inner, &ours);
                }
                _ => {}
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let Ok(guard) = acquire_lock_within(&host, LockWait::start(300)).await else {
            panic!("the writer must adopt its own restored lock, not wait for it to go stale");
        };
        let restored = first.lock().unwrap().clone().unwrap();
        assert_eq!(guard.marker, restored);
        guard.release().await.unwrap();
        assert!(!host.inner.file_exists(&lock_path).await.unwrap());
        assert_no_aside_files(&host.inner).await;
    }

    /// Review of #480 (second round): confirmation can find an earlier
    /// marker of ours, put back by a mistaken taker, in place of the one
    /// just created. The writer adopts it, and the marker it just created
    /// (moved aside by another taker, which may put it back later) is
    /// tombstoned, so a late put-back of it is reclaimed at once instead of
    /// blocking writers until it goes stale.
    #[tokio::test]
    async fn adopting_an_earlier_marker_tombstones_the_one_just_created() {
        let first = Arc::new(Mutex::new(None::<Vec<u8>>));
        let second = Arc::new(Mutex::new(None::<Vec<u8>>));
        let (seen_first, seen_second) = (Arc::clone(&first), Arc::clone(&second));
        let other = new_lock_marker().unwrap();
        let host = InterleaveHost::new(move |inner, op, index| {
            let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
            let current = || inner.files.lock().unwrap().get(&lock_path).cloned();
            match (op, index) {
                // Right after our first create: a taker moves it aside and
                // another writer creates the lock.
                (LockOp::Read, 0) => {
                    *seen_first.lock().unwrap() = current();
                    put_lock(inner, &other);
                }
                // That writer releases before our second create.
                (LockOp::Create, 1) => {
                    inner.files.lock().unwrap().remove(&lock_path);
                }
                // Right after our second create: a second taker moves it
                // aside, and the first taker's restore of our first lock
                // lands.
                (LockOp::Read, 1) => {
                    *seen_second.lock().unwrap() = current();
                    let restored = seen_first.lock().unwrap().clone().unwrap();
                    put_lock(inner, &restored);
                }
                _ => {}
            }
        });
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let Ok(guard) = acquire_lock_within(&host, LockWait::start(300)).await else {
            panic!("the writer must adopt its own restored lock");
        };
        let (first, second) = (
            first.lock().unwrap().clone().unwrap(),
            second.lock().unwrap().clone().unwrap(),
        );
        assert_eq!(guard.marker, first);
        assert!(guard.interfered, "an adopted lock was interfered with");
        assert!(
            marker_abandoned(&host.inner, &lock_path, &second).await,
            "the marker just created must be tombstoned"
        );
        guard.release().await.unwrap();

        // The second taker's late put-back of the marker just created.
        put_lock(&host.inner, &second);
        let Ok(next) = acquire_lock_within(&host.inner, LockWait::start(300)).await else {
            panic!("a late put-back of a tombstoned marker must be reclaimed at once");
        };
        next.release().await.unwrap();
    }

    /// Review of #480 (phantom lock): a restore can land after the holder
    /// of that lock has given it up. The holder leaves a tombstone for its
    /// marker, and the next waiter reclaims such a lock at once instead of
    /// waiting for it to go stale.
    #[tokio::test]
    async fn phantom_lock_with_a_tombstone_is_reclaimed_at_once() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let phantom = new_lock_marker().unwrap();
        host.write_file(&lock_path, &phantom, 0o600).await.unwrap();
        abandon_marker(&host, &lock_path, &phantom).await;

        let Ok(guard) = acquire_lock_within(&host, LockWait::start(300)).await else {
            panic!("a tombstoned phantom lock must not block writers until it is stale");
        };
        assert_ne!(guard.marker, phantom);
        guard.release().await.unwrap();
        assert!(!host.file_exists(&lock_path).await.unwrap());
        assert_no_aside_files(&host).await;
    }

    /// Review of #480 (second round): a tombstone only reclaims the lock
    /// whose marker it names. A live lock without one is never taken over,
    /// whatever other tombstones lie beside it.
    #[tokio::test]
    async fn live_lock_is_not_taken_over_because_of_other_tombstones() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let live = new_lock_marker().unwrap();
        host.write_file(&lock_path, &live, 0o600).await.unwrap();
        for _ in 0..3 {
            abandon_marker(&host, &lock_path, &new_lock_marker().unwrap()).await;
        }

        let Err(err) = acquire_lock_within(&host, LockWait::start(100)).await else {
            panic!("a live lock without a tombstone must not be taken over");
        };
        assert!(
            matches!(&err, VaultError::Filesystem { code: Some(code), .. } if code == "EEXIST"),
            "{err:?}"
        );
        assert_eq!(host.read_file(&lock_path).await.unwrap(), live);
        assert!(!marker_abandoned(&host, &lock_path, &live).await);
    }

    /// A holder whose lock was interfered with (or that lost it) leaves a
    /// tombstone at release; an undisturbed holder leaves nothing.
    #[tokio::test]
    async fn release_tombstones_only_after_interference() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let tombstones = |host: &TestHost| {
            host.files
                .lock()
                .unwrap()
                .keys()
                .filter(|path| path.extension().is_some_and(|ext| ext == "gone"))
                .count()
        };

        let Ok(guard) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };
        guard.release().await.unwrap();
        assert_eq!(tombstones(&host), 0);

        let Ok(guard) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };
        let marker = guard.marker.clone();
        host.files.lock().unwrap().remove(&lock_path);
        guard.release().await.unwrap();
        assert!(marker_abandoned(&host, &lock_path, &marker).await);
        assert_eq!(tombstones(&host), 1);
    }

    /// Review of #480: an empty lock is one being created right now (an
    /// exclusive create whose marker is not written yet, such as a taker
    /// restoring our lock on a host without hard links). Confirmation reads
    /// again instead of treating it as contention.
    #[tokio::test]
    async fn confirmation_waits_out_an_empty_lock_being_written() {
        let held = Arc::new(Mutex::new(None::<Vec<u8>>));
        let seen = Arc::clone(&held);
        let host = InterleaveHost::new(move |inner, op, index| {
            let lock_path = inner.config_dir().join(REVOCATION_LOCK_FILE);
            match (op, index) {
                (LockOp::Read, 0) => {
                    let ours = inner.files.lock().unwrap().get(&lock_path).cloned();
                    *seen.lock().unwrap() = ours;
                    put_lock(inner, b"");
                }
                (LockOp::Read, 1) => {
                    let ours = seen.lock().unwrap().clone().unwrap();
                    put_lock(inner, &ours);
                }
                _ => {}
            }
        });
        let Ok(guard) = acquire_lock_within(&host, LockWait::start(1_000)).await else {
            panic!("an empty lock being written must not count as contention");
        };
        assert_eq!(
            *host.counts.lock().unwrap().get("create").unwrap(),
            1,
            "the first attempt must succeed"
        );
        assert_eq!(Some(guard.marker.clone()), *held.lock().unwrap());
        guard.release().await.unwrap();
    }

    /// Review of #480: a moved-aside entry that cannot be read is never
    /// moved back by rename (a check-then-rename would replace a lock created
    /// in between); it stays aside and the error is returned.
    #[tokio::test]
    async fn unreadable_aside_is_left_aside_not_renamed_back() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let aside = aside_path(&lock_path, "stale", &random_token());
        host.write_file(&aside, b"0", 0o600).await.unwrap();
        host.deny_read.lock().unwrap().insert(aside.clone());

        let result = claim_aside(&host, &lock_path, &aside, |_, _| true).await;

        assert!(result.is_err());
        assert!(!host.file_exists(&lock_path).await.unwrap());
        assert!(host.file_exists(&aside).await.unwrap());
    }

    /// Review of #480: putting back a lock moved by mistake can fail for a
    /// reason other than contention. That is returned, and the aside copy is
    /// kept rather than deleted.
    #[tokio::test]
    async fn failed_put_back_is_reported_and_keeps_the_aside_copy() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let aside = aside_path(&lock_path, "stale", &random_token());
        let live = new_lock_marker().unwrap();
        host.write_file(&aside, &live, 0o600).await.unwrap();
        host.fail_lock_create
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let result = claim_aside(&host, &lock_path, &aside, |_, _| false).await;

        assert!(
            matches!(&result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "EIO"),
            "{result:?}"
        );
        assert_eq!(host.read_file(&aside).await.unwrap(), live);
    }

    /// Review of #480: a host that inherits the default, non-atomic
    /// `rename_file` cannot run the lock protocol safely (two writers could
    /// both "move" the same lock), so key-state writes fail closed.
    #[tokio::test]
    async fn host_without_atomic_rename_refuses_key_state_writes() {
        struct CopyRenameHost(TestHost);

        #[async_trait::async_trait]
        impl HostPlatform for CopyRenameHost {
            fn key_unlock(&self) -> crate::backend::KeyUnlock {
                crate::backend::KeyUnlock::development_plain_key()
            }
            async fn exec(
                &self,
                cmd: &str,
                args: &[&str],
                options: ExecOptions<'_>,
            ) -> Result<ExecOutput, VaultError> {
                self.0.exec(cmd, args, options).await
            }
            async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
                self.0.read_file(path).await
            }
            async fn read_regular_file(
                &self,
                path: &Path,
                max_len: u64,
            ) -> Result<Vec<u8>, VaultError> {
                self.0.read_regular_file(path, max_len).await
            }
            async fn write_file(
                &self,
                path: &Path,
                content: &[u8],
                mode: u32,
            ) -> Result<(), VaultError> {
                self.0.write_file(path, content, mode).await
            }
            async fn publish_file_if_absent(
                &self,
                path: &Path,
                content: &[u8],
            ) -> Result<bool, VaultError> {
                self.0.publish_file_if_absent(path, content).await
            }
            async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
                self.0.file_exists(path).await
            }
            async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
                self.0.delete_file(path).await
            }
            async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
                self.0.list_dir(path).await
            }
            async fn try_create_lock_file(
                &self,
                path: &Path,
                content: &[u8],
            ) -> Result<(), VaultError> {
                self.0.try_create_lock_file(path, content).await
            }
            fn platform(&self) -> Platform {
                self.0.platform()
            }
            fn config_dir(&self) -> &Path {
                self.0.config_dir()
            }
        }

        let host = CopyRenameHost(TestHost::new());
        seed_key_state(&host.0).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let before = host.read_file(&state_path).await.unwrap();
        let err = mutate_revocation_state(&host, |state| {
            state.revoke_jti("never-applied-jti", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::LockingNotSupported { message } if message.contains("rename")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
        assert!(
            !host
                .file_exists(&host.config_dir().join(REVOCATION_LOCK_FILE))
                .await
                .unwrap()
        );
    }

    /// Review of #480: aside files left by a writer that crashed while it
    /// held one are swept once stale. Fresh aside files (possibly being
    /// inspected right now) and names outside the aside pattern are kept.
    #[tokio::test]
    async fn acquire_sweeps_stale_aside_files_only() {
        let host = TestHost::new();
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let dir = host.config_dir().to_path_buf();
        let old = now_ms() - 120_000;
        let stale_taker = aside_path(&lock_path, "stale", &random_token());
        let stale_releaser = aside_path(&lock_path, "rel", &"ab".repeat(16));
        let fresh = aside_path(&lock_path, "stale", &random_token());
        let unrelated = dir.join("keys.enc.lock.backup");
        let wrong_kind = dir.join(format!("keys.enc.lock.{}.tmp2", random_token()));
        for (path, marker) in [
            (&stale_taker, b"1".to_vec()),
            (&stale_releaser, b"2".to_vec()),
            (&unrelated, b"3".to_vec()),
            (&wrong_kind, b"4".to_vec()),
        ] {
            host.write_file(path, &marker, 0o600).await.unwrap();
            host.set_modified(path, old);
        }
        host.write_file(&fresh, &new_lock_marker().unwrap(), 0o600)
            .await
            .unwrap();

        let Ok(guard) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };
        guard.release().await.unwrap();

        assert!(!host.file_exists(&stale_taker).await.unwrap());
        assert!(!host.file_exists(&stale_releaser).await.unwrap());
        assert!(host.file_exists(&fresh).await.unwrap());
        assert!(host.file_exists(&unrelated).await.unwrap());
        assert!(host.file_exists(&wrong_kind).await.unwrap());
    }

    /// Review of #480 (second round): a lock-creation staging file left by
    /// a creator killed before it linked the lock into place is swept once
    /// stale; a fresh one (a creation in progress) and near-miss names are
    /// kept.
    #[tokio::test]
    async fn acquire_sweeps_stale_lock_staging_files_only() {
        let host = TestHost::new();
        let dir = host.config_dir().to_path_buf();
        let old = now_ms() - 120_000;
        let stale = dir.join("keys.enc.lock.0123456789abcdef.tmp");
        let stale_empty = dir.join("keys.enc.lock.fedcba9876543210.tmp");
        let fresh = dir.join("keys.enc.lock.00112233445566ff.tmp");
        let near_misses = [
            dir.join("keys.enc.lock.0123456789ABCDEF.tmp"),
            dir.join("keys.enc.lock.0123456789abcdef0.tmp"),
            dir.join("keys.enc.lock.0123456789abcdef.tmpx"),
        ];
        host.write_file(&stale, b"1", 0o600).await.unwrap();
        host.set_modified(&stale, old);
        host.write_file(&stale_empty, b"", 0o600).await.unwrap();
        host.set_modified(&stale_empty, old);
        host.write_file(&fresh, &new_lock_marker().unwrap(), 0o600)
            .await
            .unwrap();
        for path in &near_misses {
            host.write_file(path, b"1", 0o600).await.unwrap();
            host.set_modified(path, old);
        }

        let Ok(guard) = acquire_lock(&host).await else {
            panic!("an uncontended lock must be acquired");
        };
        guard.release().await.unwrap();

        assert!(!host.file_exists(&stale).await.unwrap());
        assert!(!host.file_exists(&stale_empty).await.unwrap());
        assert!(host.file_exists(&fresh).await.unwrap());
        for path in &near_misses {
            assert!(host.file_exists(path).await.unwrap(), "{}", path.display());
        }
    }

    #[test]
    fn aside_names_match_only_the_aside_pattern() {
        let hex16 = "0123456789abcdef";
        let hex32 = "0123456789abcdef0123456789abcdef";
        for name in [
            format!("keys.enc.lock.{hex16}.stale"),
            format!("keys.enc.lock.{hex32}.rel"),
        ] {
            assert!(is_aside_name(&name, REVOCATION_LOCK_FILE), "{name}");
        }
        for name in [
            "keys.enc.lock".to_string(),
            format!("keys.enc.lock.{hex16}.tmp"),
            format!("keys.enc.lock.{}.stale", hex16.to_uppercase()),
            format!("keys.enc.lock.{hex16}0.stale"),
            format!("keys.enc.lock.{hex16}.stale.x"),
            format!("keys.enc.lockx{hex16}.stale"),
            format!("keys.enc.{hex16}.stale"),
        ] {
            assert!(!is_aside_name(&name, REVOCATION_LOCK_FILE), "{name}");
        }
    }

    /// Lock markers carry a per-holder nonce (issue #472), so two holders
    /// created in the same millisecond are still told apart, and staleness
    /// is still judged by the timestamp in front of it.
    #[test]
    fn lock_markers_are_unique_and_carry_their_creation_time() {
        let first = new_lock_marker().unwrap();
        let second = new_lock_marker().unwrap();
        assert_ne!(first, second);
        let now = time::now_millis();
        let created = marker_created_ms(&first).expect("a new marker carries its time");
        assert!(now.abs_diff(created) < 5_000);
        assert!(!lock_is_stale(&first, None, now));
        assert!(lock_is_stale(
            &first,
            None,
            now + LOCK_STALE_AFTER_MS + 5_000
        ));

        // Older releases wrote a bare decimal timestamp; still accepted.
        assert_eq!(marker_created_ms(b"1700000000000"), Some(1_700_000_000_000));
        let nonce = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            marker_created_ms(format!("1700000000000-{nonce}").as_bytes()),
            Some(1_700_000_000_000)
        );
        // Anything else is malformed and judged by modification time.
        for malformed in [
            "".to_string(),
            "-".to_string(),
            format!("-{nonce}"),
            "1700000000000-".to_string(),
            "1700000000000-xyz".to_string(),
            format!("1700000000000-{}", nonce.to_uppercase()),
            format!("1700000000000-{nonce}0"),
            format!("1700000000000-{nonce}-1"),
        ] {
            assert_eq!(
                marker_created_ms(malformed.as_bytes()),
                None,
                "{malformed:?}"
            );
        }
    }

    /// No `.stale`/`.rel` aside file is left. Tombstones (`.gone`, see
    /// [`abandon_marker`]) are expected after interference and swept later.
    async fn assert_no_aside_files(host: &TestHost) {
        let names = host.list_dir(host.config_dir()).await.unwrap();
        assert!(
            !names
                .iter()
                .any(|name| name.starts_with("keys.enc.lock.") && !name.ends_with(".gone")),
            "aside files left behind: {names:?}"
        );
    }

    /// Fencing: a writer whose lock was taken over while it was inside its
    /// critical section writes nothing, and leaves no temp file behind.
    #[tokio::test]
    async fn writer_whose_lock_was_taken_over_mid_section_writes_nothing() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let lock_path = host.config_dir().join(REVOCATION_LOCK_FILE);
        let before = host.read_file(&state_path).await.unwrap();

        let err = mutate_key_state(&host, |manager| {
            // Another writer reclaims the lock as stale and holds it now.
            host.files
                .lock()
                .unwrap()
                .insert(lock_path.clone(), b"other-holder".to_vec());
            manager.revoke_key()
        })
        .await
        .err()
        .expect("a writer that lost its lock must not publish");
        assert!(
            matches!(&err, VaultError::Filesystem { permission, message, .. }
                if permission == "lock" && message.contains("taken over")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
        assert_eq!(host.read_file(&lock_path).await.unwrap(), b"other-holder");
        assert_no_temp_files(&host).await;

        // The same for a lease revocation, once that holder has released.
        host.delete_file(&lock_path).await.unwrap();
        let err = mutate_revocation_state(&host, |state| {
            host.files
                .lock()
                .unwrap()
                .insert(lock_path.clone(), b"other-holder".to_vec());
            state.revoke_jti("lost", 9_999_999_999);
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&err, VaultError::Filesystem { permission, .. } if permission == "lock"),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), before);
    }

    /// Fencing: if `keys.enc` changed after this writer read it under the
    /// lock (a second holder admitted by the takeover race published first),
    /// the writer does not overwrite that update.
    #[tokio::test]
    async fn writer_does_not_overwrite_keys_enc_changed_mid_section() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        let state_path = host.config_dir().join(KEY_STATE_FILE);
        let (_, released) = mutate_key_state(&host, KeyManager::revoke_key)
            .await
            .unwrap();
        released.unwrap();
        let other = host.read_file(&state_path).await.unwrap();
        mutate_revocation_state(&host, |state| state.revoke_jti("x", 9_999_999_999))
            .await
            .unwrap();
        let read_under_lock = host.read_file(&state_path).await.unwrap();
        assert_ne!(other, read_under_lock);

        let err = mutate_key_state(&host, |manager| {
            host.files
                .lock()
                .unwrap()
                .insert(state_path.clone(), other.clone());
            manager.revoke_key()
        })
        .await
        .err()
        .expect("a writer must not overwrite a concurrent update");
        assert!(
            matches!(&err, VaultError::Filesystem { permission, message, .. }
                if permission == "lock" && message.contains("changed")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&state_path).await.unwrap(), other);
        assert_no_temp_files(&host).await;
    }

    /// A failed rename removes the sealed temp file it was publishing.
    #[tokio::test]
    async fn failed_rename_removes_the_temp_file() {
        let host = TestHost::new();
        seed_key_state(&host).await;
        host.fail_rename
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = mutate_key_state(&host, KeyManager::revoke_key)
            .await
            .err()
            .expect("the rename failure must surface");
        assert!(
            matches!(&err, VaultError::Filesystem { message, .. } if message.contains("rename")),
            "{err:?}"
        );
        assert_no_temp_files(&host).await;
    }

    async fn assert_no_temp_files(host: &TestHost) {
        let names = host.list_dir(host.config_dir()).await.unwrap();
        assert!(
            !names.iter().any(|name| name.ends_with(".tmp")),
            "temp files left behind: {names:?}"
        );
    }

    /// Regression test for issue #322 review feedback: `pause_before_retry`
    /// must not block the OS thread it is polled on — a blocking
    /// `std::thread::sleep` there would stall every other task sharing that
    /// thread (all of them, on a single-threaded runtime) for the pause's
    /// duration, not just this lock's own contention loop.
    ///
    /// Checked by counting how often a sibling task on the same
    /// single-threaded runtime gets polled while a pause is in progress,
    /// rather than by comparing elapsed times: a blocking sleep would starve
    /// the sibling entirely, while timing thresholds on millisecond pauses
    /// flake under a loaded test runner. A blocking sleep completes inside
    /// the first poll, so the sibling sees `done` before its first yield and
    /// counts 0; a non-blocking pause returns `Pending` first, so the sibling
    /// always completes at least one yield, however the threads are
    /// scheduled.
    #[tokio::test(flavor = "current_thread")]
    async fn pause_before_retry_does_not_block_the_polling_thread() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let done = AtomicBool::new(false);
        let ((), sibling_polls) = tokio::join!(
            async {
                // A late attempt: the pause is at least RETRY_PAUSE_MAX_MS / 2.
                pause_before_retry(16).await;
                done.store(true, Ordering::SeqCst);
            },
            async {
                let mut polls = 0u32;
                while !done.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                    polls += 1;
                }
                polls
            }
        );
        assert!(
            sibling_polls > 0,
            "a sibling task was polled only {sibling_polls} times during a pause, suggesting \
             the pause blocked the polling thread"
        );
    }

    /// The retry pause ceiling backs off exponentially from `RETRY_PAUSE_MS`
    /// and stays at `RETRY_PAUSE_MAX_MS`, including for attempt numbers that
    /// would overflow an unclamped shift; the jittered pause always falls in
    /// `[ceiling / 2, ceiling]`, so jitter never collapses a pause to zero.
    #[test]
    fn retry_pause_uses_equal_jitter_under_an_exponential_ceiling() {
        let ceilings: Vec<u64> = (0..8)
            .map(|a| (RETRY_PAUSE_MS << a).min(RETRY_PAUSE_MAX_MS))
            .collect();
        assert_eq!(ceilings, vec![2, 4, 8, 16, 16, 16, 16, 16]);

        for attempt in [0u32, 1, 2, 3, 4, 5, 16, 63, 64, u32::MAX] {
            let ceiling = (RETRY_PAUSE_MS << attempt.min(16)).min(RETRY_PAUSE_MAX_MS);
            let mut seen_floor = false;
            let mut seen_ceiling = false;
            for random in 0..64u64 {
                let pause = retry_pause_ms(attempt, random);
                assert!(
                    (ceiling / 2..=ceiling).contains(&pause),
                    "attempt {attempt}: pause {pause}ms outside [{}, {ceiling}]",
                    ceiling / 2
                );
                seen_floor |= pause == ceiling / 2;
                seen_ceiling |= pause == ceiling;
            }
            assert!(
                seen_floor && seen_ceiling,
                "attempt {attempt}: jitter range not covered"
            );
        }
        assert_eq!(retry_pause_ms(0, 0), RETRY_PAUSE_MS / 2);
        assert_eq!(retry_pause_ms(u32::MAX, 0), RETRY_PAUSE_MAX_MS / 2);
        assert_eq!(
            retry_pause_ms(u32::MAX, RETRY_PAUSE_MAX_MS / 2),
            RETRY_PAUSE_MAX_MS
        );
    }

    /// The flake this budget fixes was driven by slow critical sections, not
    /// by the number of writers: 24 writers that each hold the lock for
    /// ~40ms (a slow filesystem or loaded CI runner) need ~1s of serialized
    /// lock time, more than either the original ~100ms budget or a
    /// 50-attempt back-off schedule (~0.6s of pauses) could cover. Every writer must get the lock, and no two may ever
    /// hold it at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn many_writers_with_slow_critical_sections_all_acquire_the_lock() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const N: usize = 24;
        const HOLD_MS: u64 = 40;

        let host = Arc::new(TestHost::new());
        let holders = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::with_capacity(N);
        for _ in 0..N {
            let host = Arc::clone(&host);
            let holders = Arc::clone(&holders);
            let completed = Arc::clone(&completed);
            tasks.push(tokio::spawn(async move {
                with_revocation_lock(host.as_ref(), |_fence| async {
                    let concurrent = holders.fetch_add(1, Ordering::SeqCst) + 1;
                    assert_eq!(concurrent, 1, "two writers held the lock at once");
                    tokio::time::sleep(std::time::Duration::from_millis(HOLD_MS)).await;
                    holders.fetch_sub(1, Ordering::SeqCst);
                    completed.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .expect("every writer must acquire the lock within the wait budget");
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(completed.load(Ordering::SeqCst), N);
    }

    /// Issue #322 AC: two genuinely overlapping mutators — real OS threads,
    /// no barrier forcing serialization — racing `mutate_revocation_state`
    /// against the same in-memory host lose no mutation. Complements the
    /// real-filesystem version of this test in
    /// `crates/vaultkeeper-cli/src/host.rs` (`ac10_many_genuinely_concurrent_revokers_lose_no_mutation`);
    /// this one is fast and deterministic enough to also double as a tight
    /// regression guard, since `TestHost::try_create_lock_file` provides
    /// real mutual exclusion via a shared `Mutex` (see that impl's doc
    /// comment), not an approximation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn ac10_genuinely_concurrent_revokers_against_in_memory_host_lose_no_mutation() {
        const N: usize = 32;

        let host = Arc::new(TestHost::new());
        seed_key_state(&host).await;

        let mut tasks = Vec::with_capacity(N);
        for i in 0..N {
            let task_host = Arc::clone(&host);
            tasks.push(tokio::spawn(async move {
                mutate_revocation_state(task_host.as_ref(), move |state| {
                    state.revoke_jti(format!("jti-{i}"), 9_999_999_999);
                })
                .await
                .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        let revocation = load_revocation_for_validation(host.as_ref(), 0)
            .await
            .unwrap();
        for i in 0..N {
            assert!(
                revocation.is_jti_revoked(&format!("jti-{i}")),
                "revocation of jti-{i} was lost to a concurrent writer"
            );
        }
    }

    // -------------------------------------------------------------------
    // OS-level lock around the marker protocol (issue #459 residual).
    // -------------------------------------------------------------------

    /// A host with an OS-level lock holds it from before it creates
    /// `keys.enc.lock` until after it has released it, so the critical
    /// section, the fence and the publication all run under it.
    #[tokio::test]
    async fn os_lock_is_held_around_the_marker_lock_and_the_critical_section() {
        let (host, held) = TestHost::with_os_lock();
        seed_key_state(&host).await;
        let lock_path = host.config_dir.join(REVOCATION_LOCK_FILE);

        let observed = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&observed);
        let seen_held = Arc::clone(&held);
        let marker_present = host.files.lock().unwrap().contains_key(&lock_path);
        assert!(!marker_present);
        mutate_revocation_state(&host, move |state| {
            *seen.lock().unwrap() = Some(seen_held.load(std::sync::atomic::Ordering::SeqCst));
            state.revoke_jti("os-locked-jti", 9_999_999_999);
        })
        .await
        .unwrap();

        assert_eq!(*observed.lock().unwrap(), Some(true));
        assert!(!held.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!host.files.lock().unwrap().contains_key(&lock_path));
        // Release moved the marker lock aside while the OS lock was held.
        let moves = host.os_lock_held_at_lock_moves.lock().unwrap().clone();
        assert!(!moves.is_empty());
        assert!(moves.iter().all(|held| *held), "{moves:?}");
        let revocation = load_revocation_for_validation(&host, 0).await.unwrap();
        assert!(revocation.is_jti_revoked("os-locked-jti"));
    }

    /// The residual window of issue #459, among writers with an OS lock: a
    /// holder's `keys.enc.lock` was moved aside by mistake (here: it is
    /// simply missing) while that holder is between its fence and its
    /// publication. Another writer on such a host must still wait, because
    /// the holder keeps the OS lock until it has released, and must not
    /// read or write `keys.enc` meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn os_lock_excludes_a_writer_even_when_the_marker_lock_is_gone() {
        let (host, held) = TestHost::with_os_lock();
        seed_key_state(&host).await;
        let host = Arc::new(host);
        let before = host
            .files
            .lock()
            .unwrap()
            .get(&host.config_dir.join(KEY_STATE_FILE))
            .cloned();

        // The "holder": owns the OS lock, has no marker on disk.
        let holder = host
            .try_lock_exclusive(&host.config_dir.join(OS_LOCK_FILE))
            .await
            .unwrap()
            .expect("OS lock is free");
        assert!(held.load(std::sync::atomic::Ordering::SeqCst));

        let task_host = Arc::clone(&host);
        let writer = tokio::spawn(async move {
            mutate_revocation_state(task_host.as_ref(), |state| {
                state.revoke_jti("waiting-jti", 9_999_999_999);
            })
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !writer.is_finished(),
            "a writer ran while another held the OS lock"
        );
        let during = host
            .files
            .lock()
            .unwrap()
            .get(&host.config_dir.join(KEY_STATE_FILE))
            .cloned();
        assert_eq!(
            during, before,
            "keys.enc changed under another holder's OS lock"
        );
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&host.config_dir.join(REVOCATION_LOCK_FILE)),
            "the waiter created keys.enc.lock while another holder had the OS lock"
        );

        drop(holder);
        writer.await.unwrap().unwrap();
        let revocation = load_revocation_for_validation(host.as_ref(), 0)
            .await
            .unwrap();
        assert!(revocation.is_jti_revoked("waiting-jti"));
    }

    /// A waiter that cannot get the OS lock within its budget reports a
    /// lock timeout (`permission: "lock"`) naming the OS lock file.
    #[tokio::test]
    async fn os_lock_wait_is_bounded_by_the_lock_budget() {
        let (host, _held) = TestHost::with_os_lock();
        let os_lock_path = host.config_dir.join(OS_LOCK_FILE);
        let _holder = host
            .try_lock_exclusive(&os_lock_path)
            .await
            .unwrap()
            .unwrap();

        let mut wait = LockWait::start(50);
        match acquire_os_lock(&host, &mut wait).await {
            Err(VaultError::Filesystem {
                permission, path, ..
            }) => {
                assert_eq!(permission, "lock");
                assert_eq!(path, os_lock_path.display().to_string());
            }
            Err(other) => panic!("expected a lock timeout, got {other:?}"),
            Ok(_) => panic!("expected a lock timeout, got the lock"),
        }
        assert!(wait.attempts >= 1);
    }

    /// A host without an OS-level lock (the default, like the WASM bridge)
    /// runs the marker protocol alone, as before.
    #[tokio::test]
    async fn host_without_os_lock_uses_the_marker_lock_alone() {
        let host = TestHost::new();
        let mut wait = LockWait::start(LOCK_WAIT_BUDGET_MS);
        assert!(acquire_os_lock(&host, &mut wait).await.unwrap().is_none());

        seed_key_state(&host).await;
        mutate_revocation_state(&host, |state| {
            state.revoke_jti("marker-only-jti", 9_999_999_999);
        })
        .await
        .unwrap();
        let revocation = load_revocation_for_validation(&host, 0).await.unwrap();
        assert!(revocation.is_jti_revoked("marker-only-jti"));
    }

    /// A genuine OS-lock failure (not "unsupported") fails the write
    /// closed: no marker lock is created and `keys.enc` is untouched.
    #[tokio::test]
    async fn os_lock_failure_fails_the_write_closed() {
        let (host, _held) = TestHost::with_os_lock();
        seed_key_state(&host).await;
        let state_path = host.config_dir.join(KEY_STATE_FILE);
        let before = host.files.lock().unwrap().get(&state_path).cloned();
        host.fail_os_lock
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let result = mutate_revocation_state(&host, |state| {
            state.revoke_jti("never-written", 9_999_999_999);
        })
        .await;
        assert!(
            matches!(&result, Err(VaultError::Filesystem { message, .. }) if message.contains("simulated OS lock failure")),
            "{result:?}"
        );
        assert_eq!(host.files.lock().unwrap().get(&state_path).cloned(), before);
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&host.config_dir.join(REVOCATION_LOCK_FILE))
        );
    }
}
