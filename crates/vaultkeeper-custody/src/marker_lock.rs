//! Recoverable filesystem marker lock shared by key state and the file store.
//!
//! The marker identifies a holder, and abandoned markers can be reclaimed.
//! Long transactions need an outer process-lifetime guard: marker age alone
//! cannot distinguish a dead process from a live holder paused past the
//! recovery threshold.

use crate::backend::HostPlatform;
use crate::errors::VaultError;
use std::path::{Path, PathBuf};

/// Cross-runtime wall time for interpreting on-disk timestamps.
fn now_millis() -> u128 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    }
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as u128
    }
}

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
pub const LOCK_STALE_AFTER_MS: u128 = 30_000;

/// A process guard owns recovery of these markers, independent of their age.
const GUARDED_MARKER: &[u8] = b"guarded:";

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
pub const LOCK_WAIT_BUDGET_MS: u64 = 10_000;

// Keep the wait budget well below the stale-lock threshold, so a waiter
// queued behind a crashed holder times out (and reports it) rather than
// spending most of its wait on a lock that only becomes eligible for
// takeover much later.
const _: () = assert!((LOCK_WAIT_BUDGET_MS as u128) < LOCK_STALE_AFTER_MS);

/// Ownership of a marker lock, returned by [`acquire_lock_at`].
///
/// Release the lock via the explicit async [`LockGuard::release`] — every
/// caller in this module goes through an explicit release after the protected operation, which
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
pub struct LockGuard<'a> {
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
    /// An independently held process guard serializes marker access.
    process_guarded: bool,
}

impl LockGuard<'_> {
    /// A copy of the path and exact marker for a late ownership check.
    pub fn proof(&self) -> (PathBuf, Vec<u8>) {
        (self.lock_path.clone(), self.marker.clone())
    }

    /// Whether a competing acquisition may still hold a copy of this marker.
    pub fn was_interfered_with(&self) -> bool {
        self.interfered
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
    pub async fn release(self) -> Result<(), VaultError> {
        if self.process_guarded {
            // The process guard excludes a successor through deletion. No
            // aside name is required, including at the directory's path limit.
            return self.host.delete_file(&self.lock_path).await;
        }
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
                    "Could not release the marker lock at {}",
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
pub fn new_lock_marker() -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; LOCK_NONCE_HEX_LEN / 2];
    getrandom::fill(&mut nonce).map_err(|e| {
        VaultError::Other(format!("Failed to generate a key-state lock nonce: {e}"))
    })?;
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{}-{nonce_hex}", now_millis()).into_bytes())
}

/// The creation time a lock marker carries: a bare decimal epoch-ms
/// timestamp (written by older releases) or [`new_lock_marker`]'s
/// `<epoch ms>-<nonce>`. `None` for an empty or malformed marker.
pub fn marker_created_ms(marker: &[u8]) -> Option<u128> {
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
pub fn random_token() -> String {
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
pub fn aside_path(lock_path: &Path, kind: &str, token: &str) -> std::path::PathBuf {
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
pub fn lock_is_stale(marker: &[u8], modified_ms: Option<u64>, now_ms: u128) -> bool {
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
/// holds the lock: its fence (a marker ownership check) fails before it
/// publishes, unless it already passed its fence (see `keys.enc`'s
/// residual window).
///
/// Errors leave the aside file where it is, never deleted and never moved
/// back by rename (a rename replaces, so "move back if the path is free"
/// would be a check-then-act race that could overwrite a lock created in
/// between). That covers a moved entry that cannot be read (nothing tells
/// whose lock it is) and a put-back that fails for a reason other than
/// contention. [`sweep_stale_asides`] removes such a file once it is stale.
pub async fn claim_aside(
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
pub async fn abandon_marker(host: &dyn HostPlatform, lock_path: &Path, marker: &[u8]) {
    if let Some(nonce) = holder_nonce(marker) {
        let _ = host
            .write_file(&aside_path(lock_path, "gone", &nonce), b"", 0o600)
            .await;
    }
}

/// Whether the holder of `marker` has left a tombstone for it (see
/// [`abandon_marker`]). Only a well-formed `<epoch ms>-<nonce>` marker can.
pub async fn marker_abandoned(host: &dyn HostPlatform, lock_path: &Path, marker: &[u8]) -> bool {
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
pub fn is_aside_name(name: &str, lock_name: &str) -> bool {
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
        let now = now_millis();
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
/// documented on `keys.enc`). See
/// `take_over_if_stale_never_deletes_a_lock_recreated_between_its_reads` and
/// `take_over_never_deletes_a_lock_recreated_after_its_confirmation_read`.
pub async fn take_over_if_stale(host: &dyn HostPlatform, lock_path: &Path) -> bool {
    reclaim_marker(host, lock_path, false)
        .await
        .unwrap_or(false)
}

/// A process guard proves an earlier guarded holder has already left, so only
/// a `guarded:` marker is removed without the move-and-judge fence.
async fn reclaim_marker(
    host: &dyn HostPlatform,
    lock_path: &Path,
    process_guarded: bool,
) -> Result<bool, VaultError> {
    let Ok(existing) = host.read_file(lock_path).await else {
        return Ok(false);
    };
    if existing.starts_with(GUARDED_MARKER) {
        if process_guarded {
            host.delete_file(lock_path).await?;
        }
        return Ok(process_guarded);
    }
    let modified = host.file_modified_ms(lock_path).await.ok().flatten();
    let abandoned = marker_abandoned(host, lock_path, &existing).await;
    if !abandoned && !lock_is_stale(&existing, modified, now_millis()) {
        return Ok(false);
    }
    // An unmarked holder is not covered by the process guard (another host
    // sharing this store may lack one), so it is fenced like any other.
    // Re-verify before acting — see the doc comment above.
    let Ok(current) = host.read_file(lock_path).await else {
        // Already gone: a concurrent takeover or a normal release beat us
        // to it.
        return Ok(false);
    };
    let current_modified = host.file_modified_ms(lock_path).await.ok().flatten();
    if current != existing || current_modified != modified {
        // The lock changed since we decided it was stale, so it is no
        // longer the lock we observed.
        return Ok(false);
    }

    let aside = aside_path(lock_path, "stale", &random_token());
    if host.rename_file(lock_path, &aside).await.is_err() {
        // Another waiter moved it first, or a holder released it.
        return Ok(false);
    }
    // An unreadable moved entry was put back (or left aside); either way
    // there is nothing more a waiter can do about it here.
    Ok(
        claim_aside(host, lock_path, &aside, |captured, captured_modified| {
            (abandoned && captured == existing.as_slice())
                || (!captured.starts_with(GUARDED_MARKER)
                    && lock_is_stale(captured, captured_modified, now_millis()))
        })
        .await
        .unwrap_or(false),
    )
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
pub const RETRY_PAUSE_MS: u64 = 2;

/// Upper bound on a single [`pause_before_retry`] delay.
///
/// Kept small because the critical sections this lock guards are a handful
/// of small file I/O calls: a long pause mostly leaves the lock idle while
/// every waiter sleeps. The total wait is bounded separately, by elapsed
/// time ([`LOCK_WAIT_BUDGET_MS`]), so this cap only trades wake-ups against
/// idle lock time and does not shrink how long a waiter is willing to wait.
pub const RETRY_PAUSE_MAX_MS: u64 = 16;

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
pub fn retry_pause_ms(attempt: u32, random: u64) -> u64 {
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
            now_millis(),
            std::time::Instant::now(),
            std::thread::current().id(),
        ))
    }
    #[cfg(target_arch = "wasm32")]
    {
        state.hash_one(now_millis())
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
pub async fn pause_before_retry(attempt: u32) {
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
pub async fn pause_before_retry(attempt: u32) {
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

/// Tracks how long [`acquire_lock_at`] has been waiting, in elapsed
/// time: a monotonic clock on native hosts, and the JS wall clock
/// (`Date.now()`) on wasm32, which has no monotonic clock in this crate's
/// dependency set. A backward wall-clock step on wasm32 can only lengthen the
/// wait, never skip it.
pub struct LockWait {
    #[cfg(not(target_arch = "wasm32"))]
    started: std::time::Instant,
    #[cfg(target_arch = "wasm32")]
    started_ms: u128,
    budget_ms: Option<u64>,
    pub attempts: u32,
}

impl LockWait {
    /// Begin a bounded acquisition. Zero is a single uncontended attempt
    /// plus recovery of an abandoned marker if one is present.
    pub fn start(budget_ms: u64) -> Self {
        Self::with_budget(Some(budget_ms))
    }

    /// Wait for contention to clear, including the full abandonment interval.
    pub fn unbounded() -> Self {
        Self::with_budget(None)
    }

    fn with_budget(budget_ms: Option<u64>) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started: std::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            started_ms: now_millis(),
            budget_ms,
            attempts: 0,
        }
    }

    pub fn record_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    pub fn elapsed_ms(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started.elapsed().as_millis()
        }
        #[cfg(target_arch = "wasm32")]
        {
            now_millis().saturating_sub(self.started_ms)
        }
    }

    pub fn exhausted(&self) -> bool {
        self.budget_ms
            .is_some_and(|budget| self.elapsed_ms() >= u128::from(budget))
    }

    pub fn describe(&self) -> String {
        format!("{} attempts over {}ms", self.attempts, self.elapsed_ms())
    }
}

/// Acquire a marker lock at the supplied path, with retry and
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
pub async fn acquire_lock_at(
    host: &dyn HostPlatform,
    lock_path: PathBuf,
    mut wait: LockWait,
    process_guarded: bool,
) -> Result<LockGuard<'_>, VaultError> {
    if !process_guarded && !host.supports_atomic_rename() {
        return Err(VaultError::LockingNotSupported {
            message: format!(
                "Cannot update key state in {}: the marker lock requires an atomic \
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
        let marker = if process_guarded {
            [GUARDED_MARKER, &marker].concat()
        } else {
            marker
        };
        ours.push(marker.clone());
        match host.try_create_lock_file(&lock_path, &marker).await {
            Ok(()) => {
                if process_guarded {
                    return Ok(LockGuard {
                        host,
                        lock_path,
                        marker,
                        interfered: false,
                        process_guarded,
                    });
                }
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
                if reclaim_marker(host, &lock_path, process_guarded).await?
                    && wait.budget_ms == Some(0)
                {
                    continue;
                }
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
        process_guarded: false,
    }
}

/// [`abandon_marker`] for each of `markers`.
async fn abandon_markers(host: &dyn HostPlatform, lock_path: &Path, markers: &[Vec<u8>]) {
    for marker in markers {
        abandon_marker(host, lock_path, marker).await;
    }
}

/// The error for a waiter that ran out of [`LOCK_WAIT_BUDGET_MS`].
pub fn lock_timeout(lock_path: &Path, wait: &LockWait) -> VaultError {
    if lock_path.file_name().is_some_and(|name| name == ".vkm") {
        return VaultError::Filesystem {
            message: format!(
                "Timed out waiting for the file store lock at {} after {}. If no vaultkeeper process is using the store, the abandoned lock can be deleted",
                lock_path.display(),
                wait.describe()
            ),
            path: lock_path.display().to_string(),
            permission: "lock".into(),
            code: Some("EEXIST".into()),
        };
    }
    VaultError::Filesystem {
        message: format!(
            "Timed out waiting for the marker lock at {} after {}. Another \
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
