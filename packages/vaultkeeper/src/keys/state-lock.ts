/**
 * Cross-process lock for updates to an existing `keys.enc` (issues #322, #382).
 *
 * @remarks
 * The lock is the file `keys.enc.lock`, created exclusively beside `keys.enc`
 * and holding a marker `<epoch ms>-<32 hex digit nonce>` that is unique to
 * each holder (see {@link markerCreatedMs}). Where hard links work, the marker
 * is written to a temp sibling and linked into place (`link` fails with
 * `EEXIST` while the lock is held), so the lock never exists without its
 * marker; otherwise it is created with `O_CREAT | O_EXCL`. The
 * native CLI (`with_revocation_lock` in
 * `crates/vaultkeeper-core/src/keys/storage.rs`) and the WASM SDK's Node host
 * create the same file the same way, so writers in all three runtimes exclude
 * each other. The protocol matches the Rust core:
 *
 * - waiters retry with jittered back-off for at most
 *   {@link LOCK_WAIT_BUDGET_MS} of elapsed time;
 * - a lock whose marker is more than {@link LOCK_STALE_AFTER_MS} away from
 *   now (in either direction, so a clock stepped back cannot pin it), or
 *   whose marker is empty or malformed and whose file was last modified that
 *   long ago, was left by a writer that crashed or was cancelled; so is a
 *   lock whose holder left a tombstone `keys.enc.lock.<nonce>.gone` for its
 *   marker (see {@link abandonMarker}). The next waiter takes it over
 *   atomically (issues #459, #472): it renames the lock to a name only it
 *   uses (only one renamer can move a given file), deletes what it moved only
 *   if that file is itself abandoned, and otherwise puts it back with an
 *   exclusive create;
 * - holding the lock means the lock file holds the holder's own marker. After
 *   creating the lock, a writer reads it back, treats another writer's marker
 *   as contention, waits out an empty (still being written) lock, and adopts
 *   a lock holding a marker it wrote earlier in the same acquisition;
 * - before publishing, the holder confirms the lock still holds its marker
 *   and `keys.enc` is unchanged (fencing), so a writer that lost its lock
 *   before that check writes nothing;
 * - release reads the lock first and never touches another writer's lock;
 *   its own lock it renames aside the same way and deletes only if what it
 *   moved holds its marker, so a writer that stalled past the stale threshold
 *   never removes the lock of the writer that took over from it (issue #473);
 * - stale aside files and tombstones are swept after each acquisition.
 *
 * Issue #459 is closed among native CLI writers and narrowed for everyone
 * else. The fence check and the rename of `keys.enc` are two filesystem
 * calls, and a lost update needs no long stall: ordinary preemption in that
 * gap is enough if it coincides with a mistaken move-aside of the holder's
 * lock that lets a second writer acquire (for example, a lock recreated
 * between a taker's confirmation read and its rename, with a crashed holder
 * and three or more waiters, where the put-back loses to a new creator). The
 * native CLI also holds an OS lock (`flock`/`LockFileEx` on
 * `keys.enc.oslock`) around this whole protocol, so native writers never
 * overlap one another and cannot lose updates to each other. This library
 * cannot take an OS lock from Node.js, so it runs this protocol alone: the
 * window remains between TypeScript writers, and between a TypeScript writer
 * and a native one. Closing it there needs an OS lock in this runtime or a
 * compare-and-publish primitive. A put-back that lands after its holder left,
 * when that holder's tombstone could not be written, blocks writers until it
 * is stale (30 seconds). The guarantees hold only while every writer sharing
 * the directory runs this protocol.
 *
 * @internal
 */

import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { FilesystemError, VaultError, toFilesystemError } from '../errors.js'
import { LOCK_WAIT_BUDGET_MS, retryPauseMs } from '../util/publication-lock.js'
import { hasErrorCode, makeOwnerOnlyDir } from '../util/publish-file.js'

/**
 * Name of the lock file, beside `keys.enc`.
 *
 * @internal
 */
export const KEY_STATE_LOCK_FILE = 'keys.enc.lock'

/**
 * Age after which a lock is treated as abandoned. Matches
 * `LOCK_STALE_AFTER_MS` in the Rust core.
 *
 * @internal
 */
export const LOCK_STALE_AFTER_MS = 30_000

export { LOCK_WAIT_BUDGET_MS }

async function readMarker(lockPath: string): Promise<string | undefined> {
  try {
    return await fs.readFile(lockPath, 'utf8')
  } catch (err) {
    if (hasErrorCode(err, 'ENOENT')) return undefined
    throw toFilesystemError(err, 'key-state lock', lockPath, 'read')
  }
}

async function modifiedMs(lockPath: string): Promise<number | undefined> {
  try {
    return (await fs.stat(lockPath)).mtimeMs
  } catch {
    return undefined
  }
}

async function entryExists(entryPath: string): Promise<boolean> {
  try {
    await fs.lstat(entryPath)
    return true
  } catch (err) {
    if (hasErrorCode(err, 'ENOENT')) return false
    throw err
  }
}

/** Hex digits in a marker's per-holder nonce. Matches the Rust core. */
const NONCE_HEX_LENGTH = 32

/**
 * How many times a writer re-checks a lock it just created, or retries moving
 * its lock aside on release, before giving up. Matches the Rust core.
 */
const CONFIRM_ATTEMPTS = 4

/** A marker whose owner also holds the file store's process-lifetime guard.
 * Only the next holder of that guard can reclaim it. */
const GUARDED_MARKER = 'guarded:'

/**
 * A fresh, holder-unique marker: `<epoch ms>-<32 lowercase hex digits>`. The
 * nonce tells holders apart even when two were created in the same
 * millisecond (issue #472). Released readers judge a marker that is not purely
 * decimal by the lock file's modification time, which for these markers is
 * the creation time, so they still reclaim it when stale.
 */
function newMarker(): string {
  return `${String(Date.now())}-${randomBytes(NONCE_HEX_LENGTH / 2).toString('hex')}`
}

/**
 * The creation time a lock marker carries: a bare decimal epoch-ms timestamp
 * (written by older releases) or `<epoch ms>-<32 lowercase hex digits>`.
 * `undefined` for an empty or malformed marker. Matches `marker_created_ms`
 * in the Rust core.
 * @internal
 */
export function markerCreatedMs(marker: string): number | undefined {
  const match = /^(\d+)(?:-[0-9a-f]{32})?$/.exec(marker.trim())
  return match?.[1] === undefined ? undefined : Number(match[1])
}

/**
 * Whether a lock holding `marker`, last modified at `mtimeMs`, is abandoned at
 * `now`. Matches `lock_is_stale` in the Rust core: a marker carrying a
 * creation time (see {@link markerCreatedMs}) is judged by it, an empty or
 * malformed one (a writer killed between creating the file and writing its
 * marker) by the file's modification time, and either is stale once it is
 * more than {@link LOCK_STALE_AFTER_MS} away from `now` in either direction.
 * Without a modification time a malformed marker is never stale.
 * @internal
 */
export function isStaleLock(marker: string, mtimeMs: number | undefined, now: number): boolean {
  const created = markerCreatedMs(marker) ?? mtimeMs
  return created !== undefined && Math.abs(now - created) > LOCK_STALE_AFTER_MS
}

/** The aside name a taker or releaser moves the lock to while inspecting it. */
function asidePath(lockPath: string, kind: string, token: string): string {
  return `${lockPath}.${token}.${kind}`
}

/** The nonce of one of our own markers, unique per holder; otherwise random. */
function markerNonce(marker: string): string {
  const nonce = marker.trim().split('-')[1]
  return nonce?.length === NONCE_HEX_LENGTH ? nonce : randomBytes(8).toString('hex')
}

/**
 * Inspect a lock file this writer atomically moved from `lockPath` to
 * `aside`, which no other writer touches. Delete it if `discard` says it is
 * the file this writer meant to remove; otherwise it is another writer's live
 * lock moved by mistake, so put it back with an exclusive create (never
 * replacing a lock created meanwhile) and delete the aside copy. Resolves
 * whether it was discarded.
 *
 * If putting it back loses to a new creator, the displaced holder's fence
 * fails before it publishes (unless it is already past its fence; see the
 * module remarks). Errors leave the aside file in place, never deleted and
 * never renamed back (a rename replaces, so "move back if the path is free"
 * would be a check-then-act race): an unreadable moved entry, and a put-back
 * that fails for a reason other than contention. {@link sweepStaleAsides}
 * removes such a file once it is stale.
 * @internal
 */
export async function claimAside(
  lockPath: string,
  aside: string,
  discard: (captured: Buffer, mtimeMs: number | undefined) => boolean,
): Promise<boolean> {
  let captured: Buffer
  try {
    captured = await fs.readFile(aside)
  } catch (err) {
    throw toFilesystemError(err, 'key-state lock', aside, 'read')
  }
  const discarded = discard(captured, await modifiedMs(aside))
  // `tryCreate` resolves false on contention and rejects on any other error.
  if (!discarded) await tryCreate(lockPath, captured)
  await fs.unlink(aside).catch(() => undefined)
  return discarded
}

/** The tombstone path recording that the holder of `nonce` gave its lock up. */
function tombstonePath(lockPath: string, nonce: string): string {
  return asidePath(lockPath, 'gone', nonce)
}

/** The nonce of a well-formed `<epoch ms>-<nonce>` marker; otherwise `undefined`. */
function holderNonce(marker: string): string | undefined {
  return /^\d+-([0-9a-f]{32})$/.exec(marker.trim())?.[1]
}

/**
 * Record that the holder of `marker` stopped using it, with an empty tombstone
 * `keys.enc.lock.<nonce>.gone`. A taker that moved a fresh lock aside by
 * mistake puts it back; if its holder has already given that lock up, the
 * restored lock is a phantom nobody releases. A waiter that finds a lock whose
 * marker has a tombstone takes it over at once (see {@link takeOverIfStale}).
 * Markers are never reused, so a tombstone only ever matches an abandoned
 * lock. Best effort: without it a phantom is still reclaimed once stale.
 * Matches `abandon_marker` in the Rust core.
 */
async function abandonMarker(lockPath: string, marker: string): Promise<void> {
  const nonce = holderNonce(marker)
  if (nonce === undefined) return
  await fs.writeFile(tombstonePath(lockPath, nonce), '', { mode: 0o600 }).catch(() => undefined)
}

async function abandonMarkers(lockPath: string, markers: readonly string[]): Promise<void> {
  for (const marker of markers) await abandonMarker(lockPath, marker)
}

async function markerAbandoned(lockPath: string, marker: string): Promise<boolean> {
  const nonce = holderNonce(marker)
  if (nonce === undefined) return false
  return entryExists(tombstonePath(lockPath, nonce)).catch(() => false)
}

/** `<lock>.<16 or 32 lowercase hex digits>.<stale|rel|gone>`. Matches `is_aside_name`. */
const ASIDE_NAME = /^\.(?:[0-9a-f]{16}|[0-9a-f]{32})\.(?:stale|rel|gone)$/
/**
 * The suffix of a staging file that lock creation writes the marker to before
 * linking it into place (see `tryLink`), left behind by a creator killed in
 * between. The native host and the Node.js WASM host use the same name.
 */
const STAGING_NAME = /^\.[0-9a-f]{16}\.tmp$/

/**
 * Delete aside files, tombstones and lock-creation staging files left beside
 * `lockPath` (by a writer that crashed or failed while it held one) once they
 * are stale. Only names that match those patterns exactly and are regular files (checked with `lstat`,
 * so a symbolic link is never followed) are considered, only when last
 * modified more than {@link LOCK_STALE_AFTER_MS} ago and, when readable,
 * holding a stale marker. Every failure is ignored. Matches
 * `sweep_stale_asides` in the Rust core.
 */
async function sweepStaleAsides(lockPath: string): Promise<void> {
  const dir = path.dirname(lockPath)
  const lockName = path.basename(lockPath)
  let names: string[]
  try {
    names = await fs.readdir(dir)
  } catch {
    return
  }
  for (const name of names) {
    if (!name.startsWith(lockName)) continue
    const suffix = name.slice(lockName.length)
    if (!ASIDE_NAME.test(suffix) && !STAGING_NAME.test(suffix)) continue
    const entry = path.join(dir, name)
    try {
      const stat = await fs.lstat(entry)
      const now = Date.now()
      if (!stat.isFile() || now - stat.mtimeMs <= LOCK_STALE_AFTER_MS) continue
      if (!isStaleLock(await fs.readFile(entry, 'utf8'), stat.mtimeMs, now)) continue
      await fs.unlink(entry)
    } catch {
      // Best effort: the sweep only reclaims disk space.
    }
  }
}

/**
 * Take over `lockPath` if it is abandoned: stale (see {@link isStaleLock}), or
 * holding a marker whose holder left a tombstone for it (see
 * {@link abandonMarker}). The marker and modification time are read twice,
 * and the lock is then renamed to a name unique to this waiter, so only one
 * waiter ever acts on a given lock file. What was moved is deleted only if it
 * is itself abandoned; a fresh lock recreated before the rename is put back
 * (see {@link claimAside}).
 */
async function takeOverIfStale(lockPath: string, processGuarded: boolean): Promise<boolean> {
  let observed: string | undefined
  try {
    observed = await readMarker(lockPath)
  } catch {
    return false
  }
  if (observed === undefined) return false
  if (observed.startsWith(GUARDED_MARKER)) {
    if (!processGuarded) return false
    await fs.unlink(lockPath)
    return true
  }
  const observedMtime = await modifiedMs(lockPath)
  const abandoned = await markerAbandoned(lockPath, observed)
  if (!abandoned && !isStaleLock(observed, observedMtime, Date.now())) return false
  // An unmarked holder is not covered by the process guard (another host
  // sharing this store may lack one), so it is fenced like any other.
  let current: string | undefined
  try {
    current = await readMarker(lockPath)
  } catch {
    return false
  }
  if (current !== observed || (await modifiedMs(lockPath)) !== observedMtime) return false
  const aside = asidePath(lockPath, 'stale', randomBytes(8).toString('hex'))
  try {
    await fs.rename(lockPath, aside)
  } catch {
    // Another waiter moved it first, or its holder released it.
    return false
  }
  const abandonedMarker = Buffer.from(observed)
  return claimAside(
    lockPath,
    aside,
    (captured, mtimeMs) =>
      (abandoned && captured.equals(abandonedMarker)) ||
      isStaleLock(captured.toString('utf8'), mtimeMs, Date.now()),
  ).catch(() => false)
}

/** What {@link confirmAcquired} found at the lock path. */
interface Confirmation {
  /** The marker of ours the lock holds, or `undefined` for contention. */
  readonly held: string | undefined
  /** Whether the lock was ever seen missing or empty while confirming. */
  readonly interfered: boolean
}

/**
 * After creating the lock with `marker`, confirm it still holds one of `ours`
 * (every marker this acquire call wrote) before treating it as held (issue
 * #459): a taker that misjudged the new lock may have moved it aside. Another
 * writer's marker means contention. A missing lock (moved aside and not yet
 * put back) is re-created with the same marker, which is safe whether or not
 * the taker's restore lands first. An empty lock is one being created right
 * now (an exclusive create whose marker is not yet written, such as a taker
 * restoring ours without hard links): read again, within `deadline`.
 */
async function confirmAcquired(
  lockPath: string,
  marker: string,
  ours: readonly string[],
  deadline: number,
): Promise<Confirmation> {
  let recreated = 0
  let interfered = false
  for (;;) {
    let current: string | undefined
    try {
      current = await readMarker(lockPath)
    } catch {
      current = undefined
    }
    if (current === '') {
      interfered = true
      if (performance.now() >= deadline) return { held: undefined, interfered }
    } else if (current !== undefined) {
      return { held: ours.includes(current) ? current : undefined, interfered }
    } else {
      interfered = true
      if (recreated === CONFIRM_ATTEMPTS) return { held: undefined, interfered }
      recreated++
      if (await tryCreate(lockPath, marker)) continue
    }
    await setTimeout(retryPauseMs(0))
  }
}

/**
 * A restrictive umask (for example 0o400) strips owner read from the
 * creation mode. Restore 0o600 so this writer can re-read its own marker
 * when it checks the lock is still held. Node's permission model can block
 * descriptor chmod; fall back to the path, which this writer just created.
 */
async function restoreOwnerAccess(file: fs.FileHandle, filePath: string): Promise<void> {
  if (process.platform === 'win32') return
  try {
    await file.chmod(0o600)
  } catch (err) {
    if (!hasErrorCode(err, 'ERR_ACCESS_DENIED')) throw err
    await fs.chmod(filePath, 0o600)
  }
}

/**
 * Publish the lock with its marker atomically: write a temp sibling, then
 * hard-link it to `lockPath`. Resolves `true` when published, `false` when the
 * lock is held, and `undefined` when hard links are unavailable here.
 */
async function tryLink(lockPath: string, marker: string | Buffer): Promise<boolean | undefined> {
  const staged = `${lockPath}.${randomBytes(8).toString('hex')}.tmp`
  try {
    const file = await fs.open(staged, 'wx', 0o600)
    try {
      await restoreOwnerAccess(file, staged)
      await file.writeFile(marker)
    } finally {
      await file.close()
    }
    await fs.link(staged, lockPath)
    return true
  } catch (err) {
    return hasErrorCode(err, 'EEXIST') ? false : undefined
  } finally {
    await fs.unlink(staged).catch(() => undefined)
  }
}

async function tryCreate(lockPath: string, marker: string | Buffer): Promise<boolean> {
  const linked = await tryLink(lockPath, marker)
  if (linked !== undefined) return linked
  let lock: fs.FileHandle
  try {
    lock = await fs.open(lockPath, 'wx', 0o600)
  } catch (err) {
    if (hasErrorCode(err, 'EEXIST')) return false
    throw toFilesystemError(err, 'key-state lock', lockPath, 'create')
  }
  try {
    try {
      await restoreOwnerAccess(lock, lockPath)
      await lock.writeFile(marker)
    } finally {
      await lock.close()
    }
  } catch (err) {
    // Remove the failed acquisition rather than leave it to age out.
    await fs.unlink(lockPath).catch(() => undefined)
    throw toFilesystemError(err, 'key-state lock', lockPath, 'write')
  }
  return true
}

/** A lock this writer holds. */
interface HeldLock {
  readonly marker: string
  /**
   * Whether the lock was seen missing or empty while it was confirmed, or was
   * adopted after a taker put it back: a taker may then still hold a copy it
   * is about to put back, so release leaves a tombstone.
   */
  readonly interfered: boolean
}

/**
 * Acquire the lock. Every marker written is remembered: a taker that moved one
 * aside by mistake can put it back after this call already gave that attempt
 * up as contention, and nobody else owns it, so a lock holding one of our own
 * markers is adopted. Markers given up are tombstoned when this call ends (see
 * {@link abandonMarker}), so a restore that lands later is reclaimed by the
 * next waiter at once rather than blocking writers until it is stale.
 */
async function acquire(
  lockPath: string,
  waitBudgetMs: number,
  processGuarded: boolean,
): Promise<HeldLock> {
  const started = performance.now()
  const ours: string[] = []
  const givenUp: string[] = []
  const finish = async (held: string, interfered: boolean): Promise<HeldLock> => {
    await abandonMarkers(
      lockPath,
      givenUp.filter((marker) => marker !== held),
    )
    await sweepStaleAsides(lockPath)
    return { marker: held, interfered }
  }
  // The marker of the attempt in progress: if creating or confirming it
  // throws, it may already be at the lock path or in a taker's hands, so it is
  // tombstoned with the rest.
  let pending: string | undefined
  try {
    for (let attempt = 0; ; attempt++) {
      const marker = (processGuarded ? GUARDED_MARKER : '') + newMarker()
      ours.push(marker)
      pending = marker
      if (await tryCreate(lockPath, marker)) {
        if (processGuarded) return await finish(marker, false)
        const confirmed = await confirmAcquired(lockPath, marker, ours, started + waitBudgetMs)
        const held = confirmed.held
        if (held !== undefined) {
          pending = undefined
          // An earlier marker of ours, put back by a mistaken taker, replaced
          // the one just created: that one was moved aside, and its taker may
          // put it back after this writer has gone, so it is tombstoned. The
          // adopted lock was interfered with as well.
          if (held !== marker) givenUp.push(marker)
          return await finish(held, confirmed.interfered || held !== marker)
        }
        // Another writer's marker is there: plain contention, nothing of ours
        // to clean up beyond the tombstone this marker gets at the end.
        givenUp.push(marker)
        pending = undefined
      } else {
        pending = undefined
        let current: string | undefined
        try {
          current = await readMarker(lockPath)
        } catch {
          current = undefined
        }
        if (current !== undefined && ours.includes(current)) return await finish(current, true)
        if ((await takeOverIfStale(lockPath, processGuarded)) && waitBudgetMs === 0) continue
      }
      const waited = performance.now() - started
      if (waited >= waitBudgetMs) {
        const contention = Object.assign(new VaultError('Lock is held'), { code: 'EEXIST' })
        if (path.basename(lockPath) === '.vkm') {
          throw new FilesystemError(
            `Timed out waiting for the file store lock at ${lockPath}. ` +
              'If no vaultkeeper process is using the store, the abandoned lock can be deleted',
            lockPath,
            'lock',
            contention,
          )
        }
        throw new FilesystemError(
          `Timed out waiting for the key-state lock at ${lockPath} after ` +
            `${String(attempt + 1)} attempts over ${String(Math.round(waited))}ms. Another ` +
            'vaultkeeper process is updating key state; retry the operation. A lock left by a ' +
            `process that crashed is reclaimed automatically once it is more than ` +
            `${String(LOCK_STALE_AFTER_MS / 1000)}s old, so do not delete it by hand`,
          lockPath,
          'lock',
          contention,
        )
      }
      await setTimeout(retryPauseMs(attempt))
    }
  } catch (err) {
    if (pending !== undefined) givenUp.push(pending)
    await abandonMarkers(lockPath, givenUp)
    throw err
  }
}

/**
 * Remove the lock if it still holds this writer's marker. The marker is read
 * first, and a lock holding anything else (another writer took it over, or is
 * creating it right now) is never touched, not even moved aside for a moment
 * (moving it would fail that writer's fence and let a third writer in). Our
 * own lock is renamed aside and inspected there (see {@link claimAside}), so a
 * takeover landing between the read and the rename is put back (issue #473).
 * A lock missing at release is looked for again briefly, since a mistaken
 * taker may be about to put ours back. Unless release deleted its own lock and
 * nothing interfered with it, it leaves a tombstone (see
 * {@link abandonMarker}).
 */
async function release(lockPath: string, held: HeldLock): Promise<void> {
  let removedOwn = false
  try {
    removedOwn = await removeOwnLock(lockPath, held.marker)
  } finally {
    if (held.interfered || !removedOwn) await abandonMarker(lockPath, held.marker)
  }
}

async function removeOwnLock(lockPath: string, marker: string): Promise<boolean> {
  const aside = asidePath(lockPath, 'rel', markerNonce(marker))
  const ours = Buffer.from(marker)
  let failure: unknown
  for (let attempt = 0; attempt < CONFIRM_ATTEMPTS; attempt++) {
    if (attempt > 0) await setTimeout(retryPauseMs(0))
    let current: string | undefined
    try {
      current = await readMarker(lockPath)
    } catch (err) {
      failure = err
      continue
    }
    if (current === undefined) continue
    if (current !== marker) return false
    try {
      await fs.rename(lockPath, aside)
    } catch (err) {
      failure = err
      continue
    }
    return await claimAside(lockPath, aside, (captured) => captured.equals(ours))
  }
  let current: string | undefined
  try {
    current = await readMarker(lockPath)
  } catch (err) {
    throw toFilesystemError(err, 'key-state lock', lockPath, 'release')
  }
  if (current === marker) {
    throw toFilesystemError(failure, 'key-state lock', lockPath, 'release')
  }
  return false
}

/**
 * Confirms, immediately before a holder publishes, that it still holds the
 * lock; rejects with a {@link FilesystemError} (`permission: 'lock'`) if
 * another writer took it over.
 * @internal
 */
export type ConfirmLockHeld = () => Promise<void>

/**
 * Run `operation` while holding the key-state lock for `configDir`.
 *
 * `operation` receives a {@link ConfirmLockHeld} to call right before it
 * publishes. The lock is released whether `operation` resolves or rejects. If
 * the operation rejects, its error is rethrown. If it resolved but the
 * release fails, a {@link FilesystemError} reports that the update itself was
 * saved.
 *
 * @param waitBudgetMs - How long to wait for a held lock; tests shorten it.
 * @internal
 */
export async function withKeyStateLock<T>(
  configDir: string,
  operation: (confirmHeld: ConfirmLockHeld) => Promise<T>,
  waitBudgetMs: number = LOCK_WAIT_BUDGET_MS,
): Promise<T> {
  try {
    await makeOwnerOnlyDir(configDir)
  } catch (err) {
    throw toFilesystemError(err, 'config directory', configDir, 'create')
  }
  return withMarkerLock(path.join(configDir, KEY_STATE_LOCK_FILE), operation, waitBudgetMs)
}

/**
 * Reuse the key-state marker protocol at a caller-owned path. A zero budget
 * still permits reclaiming an abandoned marker before giving up.
 * @internal
 */
export async function withMarkerLock<T>(
  lockPath: string,
  operation: (confirmHeld: ConfirmLockHeld) => Promise<T>,
  waitBudgetMs: number,
  processGuarded = false,
): Promise<T> {
  const held = await acquire(lockPath, waitBudgetMs, processGuarded)
  // The outer owner serializes release and recovery, including at the path
  // limit where there may be no room for an aside filename.
  const releaseHeld = processGuarded ? () => fs.unlink(lockPath) : () => release(lockPath, held)
  const marker = held.marker
  let result: T
  try {
    result = await operation(async () => {
      let current: string | undefined
      try {
        current = await readMarker(lockPath)
      } catch {
        current = undefined
      }
      if (current !== marker) {
        throw new FilesystemError(
          `The key-state lock at ${lockPath} was taken over by another writer before this ` +
            'update was saved, so nothing was written. Retry the operation',
          lockPath,
          'lock',
        )
      }
    })
  } catch (err) {
    // The operation's own error is the one to report. A release that fails
    // here tombstones the lock, so the next writer reclaims it at once.
    await releaseHeld().catch(() => undefined)
    throw err
  }
  try {
    await releaseHeld()
  } catch (err) {
    throw new FilesystemError(
      `The key-state update was saved, but releasing the lock at ${lockPath} failed. The ` +
        'next writer normally reclaims the lock at once; if it cannot, the lock is reclaimed ' +
        `once it is more than ${String(LOCK_STALE_AFTER_MS / 1000)}s old, so do not delete it ` +
        'by hand. Reopen the vault to use the saved state',
      lockPath,
      'lock',
      err,
    )
  }
  return result
}
