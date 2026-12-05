/**
 * Cross-process lock for updates to an existing `keys.enc` (issues #322, #382).
 *
 * @remarks
 * The lock is the file `keys.enc.lock`, created exclusively beside `keys.enc`
 * and holding an epoch-millisecond marker. Where hard links work, the marker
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
 *   whose marker is empty or not a timestamp and whose file was last
 *   modified that long ago, was left by a writer that crashed or was
 *   cancelled; the next waiter takes it over, re-reading the marker and
 *   modification time first so it never deletes a fresh lock;
 * - before publishing, the holder confirms the lock still holds its marker
 *   (fencing), so a writer that stalled past the stale threshold and was
 *   taken over writes nothing;
 * - release deletes the lock only while it still holds the releaser's own
 *   marker, so a writer that stalled past the stale threshold never deletes
 *   the lock of the writer that took over from it. Release reads the marker
 *   and then deletes; a takeover landing between those two calls would lose
 *   its lock, which needs this writer to stall for the whole stale threshold
 *   inside that gap.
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

async function modifiedMs(lockPath: string): Promise<number | undefined> {
  try {
    return (await fs.stat(lockPath)).mtimeMs
  } catch {
    return undefined
  }
}

/**
 * Whether a lock holding `marker`, last modified at `mtimeMs`, is abandoned at
 * `now`. Matches `lock_is_stale` in the Rust core: a decimal marker is judged
 * by its own timestamp, an empty or non-numeric one (a writer killed between
 * creating the file and writing its marker) by the file's modification time,
 * and either is stale once it is more than {@link LOCK_STALE_AFTER_MS} away
 * from `now` in either direction.
 * @internal
 */
export function isStaleLock(marker: string, mtimeMs: number | undefined, now: number): boolean {
  const text = marker.trim()
  const created = /^\d+$/.test(text) ? Number(text) : mtimeMs
  return created !== undefined && Math.abs(now - created) > LOCK_STALE_AFTER_MS
}

/**
 * Delete `lockPath` if it is abandoned (see {@link isStaleLock}). The marker
 * and modification time are read again immediately before deleting, so a lock
 * another waiter recreated in between (which carries a fresh marker, or for
 * an empty marker a fresh modification time) is left alone.
 */
async function takeOverIfStale(lockPath: string): Promise<void> {
  let observed: string | undefined
  try {
    observed = await readMarker(lockPath)
  } catch {
    return
  }
  if (observed === undefined) return
  const observedMtime = await modifiedMs(lockPath)
  if (!isStaleLock(observed, observedMtime, Date.now())) return
  let current: string | undefined
  try {
    current = await readMarker(lockPath)
  } catch {
    return
  }
  if (current !== observed || (await modifiedMs(lockPath)) !== observedMtime) return
  await fs.unlink(lockPath).catch(() => undefined)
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
async function tryLink(lockPath: string, marker: string): Promise<boolean | undefined> {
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

async function tryCreate(lockPath: string, marker: string): Promise<boolean> {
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
  const lockPath = path.join(configDir, KEY_STATE_LOCK_FILE)
  const marker = await acquire(lockPath, waitBudgetMs)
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
