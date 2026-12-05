/**
 * Cross-process lock for updates to an existing `keys.enc` (issues #322, #382).
 *
 * @remarks
 * The lock is the file `keys.enc.lock`, created exclusively (`O_CREAT |
 * O_EXCL`) beside `keys.enc` and holding an epoch-millisecond marker. The
 * native CLI (`with_revocation_lock` in
 * `crates/vaultkeeper-core/src/keys/storage.rs`) and the WASM SDK's Node host
 * create the same file the same way, so writers in all three runtimes exclude
 * each other. The protocol matches the Rust core:
 *
 * - waiters retry with jittered back-off for at most
 *   {@link LOCK_WAIT_BUDGET_MS} of elapsed time;
 * - a lock whose marker is more than {@link LOCK_STALE_AFTER_MS} old was left
 *   by a writer that crashed or was cancelled, and the next waiter takes it
 *   over (re-reading the marker first so it never deletes a fresh lock);
 * - release deletes the lock only while it still holds the releaser's own
 *   marker, so a writer that stalled past the stale threshold never deletes
 *   the lock of the writer that took over from it.
 *
 * @internal
 */

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { FilesystemError, VaultError, toFilesystemError } from '../errors.js'
import { LOCK_WAIT_BUDGET_MS, retryPauseMs } from '../util/publication-lock.js'
import { hasErrorCode, makeOwnerOnlyDir } from '../util/publish-file.js'

/** Name of the lock file, beside `keys.enc`. */
export const KEY_STATE_LOCK_FILE = 'keys.enc.lock'

/**
 * Age after which a lock is treated as abandoned. Matches
 * `LOCK_STALE_AFTER_MS` in the Rust core.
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

/**
 * Delete `lockPath` if its marker is older than {@link LOCK_STALE_AFTER_MS}.
 * A marker that is not a plain decimal timestamp is never taken over. The
 * marker is read again immediately before deleting, so a lock another waiter
 * recreated in between (which carries a fresh marker) is left alone.
 */
async function takeOverIfStale(lockPath: string): Promise<void> {
  let observed: string | undefined
  try {
    observed = await readMarker(lockPath)
  } catch {
    return
  }
  if (observed === undefined || !/^\d+$/.test(observed.trim())) return
  if (Date.now() - Number(observed.trim()) <= LOCK_STALE_AFTER_MS) return
  let current: string | undefined
  try {
    current = await readMarker(lockPath)
  } catch {
    return
  }
  if (current !== observed) return
  await fs.unlink(lockPath).catch(() => undefined)
}

async function tryCreate(lockPath: string, marker: string): Promise<boolean> {
  let lock: fs.FileHandle
  try {
    lock = await fs.open(lockPath, 'wx', 0o600)
  } catch (err) {
    if (hasErrorCode(err, 'EEXIST')) return false
    throw toFilesystemError(err, 'key-state lock', lockPath, 'create')
  }
  try {
    try {
      await lock.writeFile(marker)
    } finally {
      await lock.close()
    }
  } catch (err) {
    // A lock without its marker would never be recognised as stale.
    await fs.unlink(lockPath).catch(() => undefined)
    throw toFilesystemError(err, 'key-state lock', lockPath, 'write')
  }
  return true
}

async function acquire(lockPath: string, waitBudgetMs: number): Promise<string> {
  const started = performance.now()
  for (let attempt = 0; ; attempt++) {
    const marker = String(Date.now())
    if (await tryCreate(lockPath, marker)) return marker
    await takeOverIfStale(lockPath)
    const waited = performance.now() - started
    if (waited >= waitBudgetMs) {
      const contention = Object.assign(new VaultError('Lock is held'), { code: 'EEXIST' })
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
}

/** Delete the lock if it still holds `marker`; a lock taken over by another writer is left alone. */
async function release(lockPath: string, marker: string): Promise<void> {
  const current = await readMarker(lockPath)
  if (current !== marker) return
  try {
    await fs.unlink(lockPath)
  } catch (err) {
    if (!hasErrorCode(err, 'ENOENT')) throw err
  }
}

/**
 * Run `operation` while holding the key-state lock for `configDir`.
 *
 * The lock is released whether `operation` resolves or rejects. If the
 * operation rejects, its error is rethrown. If it resolved but the release
 * fails, a {@link FilesystemError} reports that the update itself was saved.
 *
 * @param waitBudgetMs - How long to wait for a held lock; tests shorten it.
 * @internal
 */
export async function withKeyStateLock<T>(
  configDir: string,
  operation: () => Promise<T>,
  waitBudgetMs: number = LOCK_WAIT_BUDGET_MS,
): Promise<T> {
  try {
    await makeOwnerOnlyDir(configDir)
  } catch (err) {
    throw toFilesystemError(err, 'config directory', configDir, 'create')
  }
  const lockPath = path.join(configDir, KEY_STATE_LOCK_FILE)
  const marker = await acquire(lockPath, waitBudgetMs)
  let result: T
  try {
    result = await operation()
  } catch (err) {
    // The operation's own error is the one to report; a release failure here
    // leaves the lock to be reclaimed as stale.
    await release(lockPath, marker).catch(() => undefined)
    throw err
  }
  try {
    await release(lockPath, marker)
  } catch (err) {
    throw new FilesystemError(
      `The key-state update was saved, but releasing the lock at ${lockPath} failed. Other ` +
        `writers wait until it is reclaimed as stale (${String(LOCK_STALE_AFTER_MS / 1000)}s); ` +
        'reopen the vault to use the saved state',
      lockPath,
      'lock',
      err,
    )
  }
  return result
}
