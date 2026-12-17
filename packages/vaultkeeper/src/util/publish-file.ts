/** Publish complete owner-only files from a private stage in the same directory. */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import type { BigIntStats } from 'node:fs'
import * as fs from 'node:fs/promises'
import { platform } from 'node:os'
import * as path from 'node:path'
import { promisify } from 'node:util'
import { AclStagingError, FilesystemError, toFilesystemError } from '../errors.js'
import { PublicationLockTimeoutError, withPublicationLock } from './publication-lock.js'

/**
 * Reports whether a caught value is an `Error` carrying the given Node.js error `code`, such as `ENOENT`.
 *
 * @internal
 */
export function hasErrorCode(error: unknown, code: string): boolean {
  return error instanceof Error && 'code' in error && error.code === code
}

/**
 * `fs.mkdir(dir, { recursive: true, mode: 0o700 })`, then restore owner access
 * on the directories this call created. A restrictive umask (such as `0o400`)
 * strips owner bits from the requested mode, leaving a fresh directory its
 * owner cannot list, so the sealed-record scan would refuse the first write.
 * Restoring `0o700` only adds back owner bits the umask removed (never group
 * or world access). Directories that already existed keep their permissions,
 * so an existing unlistable directory still fails closed. Mirrors the native
 * CLI's `create_dir_all_secure`.
 *
 * @internal
 */
export async function makeOwnerOnlyDir(dir: string): Promise<void> {
  const first = await fs.mkdir(dir, { recursive: true, mode: 0o700 })
  if (first === undefined || platform() === 'win32') return
  const created = path.resolve(first)
  for (let current = dir; ; current = path.dirname(current)) {
    await fs.chmod(current, 0o700)
    if (path.resolve(current).length <= created.length) return
  }
}

/**
 * `name` in `dir` as the kernel resolves it. `path.join` would fold `hop/..`
 * lexically and, when `hop` is a symlink, name a different directory than the
 * destination's: a stage that cannot be linked into place, or a `.vkl` probe
 * that misses the lock {@link withPublicationLock} takes (via `realpath`).
 */
function entryIn(dir: string, name: string): string {
  return dir.endsWith('/') || dir.endsWith(path.sep) ? `${dir}${name}` : `${dir}${path.sep}${name}`
}

/** Keep inherited grants off a fresh key inode before it can be opened by another user. */
async function clearStagingAcl(
  directory: string,
  destination: string,
  dangerouslySkipAclCheck: boolean,
): Promise<void> {
  // Restore owner access even under a restrictive umask and verify the
  // staging directory's mode independently of the ACL bypass.
  const metadata = await fs.lstat(directory)
  if (metadata.isDirectory() && (metadata.mode & 0o777) !== 0o700) {
    await fs.chmod(directory, 0o700)
  }
  const verified = await fs.lstat(directory)
  if (!verified.isDirectory() || (verified.mode & 0o777) !== 0o700) {
    throw new FilesystemError(
      `Could not write ${destination} privately because its staging directory is not owner-only. ` +
        'Check the vault directory permissions or move the vault to a folder you own.',
      destination,
      'write',
    )
  }
  const operand = path.isAbsolute(directory) ? directory : `./${directory}`
  try {
    await promisify(execFile)('/bin/chmod', ['-h', '-N', operand])
  } catch {
    if (dangerouslySkipAclCheck) {
      console.warn(
        `Warning: Could not clear the staging ACL for ${destination}. A key written there may be readable by other users.`,
      )
      return
    }
    throw new AclStagingError(destination, path.dirname(destination))
  }
}

/** ACL policy for files containing or sealing persistent key material. */
interface KeyPublicationPolicy {
  readonly dangerouslySkipAclCheck: boolean
}

/** A compact stage also fits when .key or .enc is at the platform path limit. */
async function openStage(
  destination: string,
  keyPolicy: KeyPublicationPolicy | undefined,
): Promise<{ stage: string; file: fs.FileHandle; stageDir: string | undefined }> {
  const dir = path.dirname(destination)
  const destinationName = path.basename(destination).toLowerCase()
  const useStagingDirectory = keyPolicy !== undefined && platform() === 'darwin'
  let compact = false
  for (let attempt = 0; ; attempt++) {
    // On macOS the compact directory plus `/c` fits in four bytes.
    const name = compact
      ? randomBytes(useStagingDirectory ? 1 : 3).toString('base64url')
      : `.${randomBytes(9).toString('base64url')}`
    if (name.toLowerCase() === destinationName) continue
    const entry = entryIn(dir, name)
    let stageDir: string | undefined
    try {
      if (useStagingDirectory) {
        await fs.mkdir(entry, { mode: 0o700 })
        stageDir = entry
        await clearStagingAcl(entry, destination, keyPolicy.dangerouslySkipAclCheck)
      }
      const stage = stageDir === undefined ? entry : entryIn(stageDir, 'c')
      return { stage, file: await fs.open(stage, 'wx', 0o600), stageDir }
    } catch (error) {
      if (stageDir !== undefined) await fs.rmdir(stageDir).catch(() => undefined)
      if (!compact && hasErrorCode(error, 'ENAMETOOLONG')) {
        compact = true
      } else if (stageDir !== undefined || !hasErrorCode(error, 'EEXIST') || attempt >= 3) {
        throw error
      }
    }
  }
}

/**
 * Make staged bytes durable before a link or rename can publish them, so a
 * crash cannot leave the destination naming an empty or short file.
 * Filesystems that do not implement `fsync` (some FUSE and network mounts),
 * and Node's permission model, which disables `fsync` outright
 * (`ERR_ACCESS_DENIED`), still publish atomically, just not durably.
 * Mirrors the native CLI.
 *
 * On Windows, libuv implements `fsync` with `FlushFileBuffers` and its error
 * table (`uv_translate_sys_error` in `src/win/error.c`) maps
 * `ERROR_INVALID_FUNCTION`, which volumes without flush support return, to
 * `EISDIR`, and `ERROR_NOT_SUPPORTED` to `ENOTSUP`. The stage is a regular
 * file this writer just created, so `EISDIR` there can only mean the former.
 *
 * @internal
 */
export function fsyncUnsupported(error: unknown, onWindows = platform() === 'win32'): boolean {
  return (
    ['EINVAL', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'ERR_ACCESS_DENIED'].some((code) =>
      hasErrorCode(error, code),
    ) ||
    (onWindows && hasErrorCode(error, 'EISDIR'))
  )
}

async function syncStage(file: fs.FileHandle): Promise<void> {
  try {
    await file.sync()
  } catch (error) {
    if (!fsyncUnsupported(error)) {
      throw error
    }
  }
}

/** Whether ordinary storage can fall back to a guarded rename on this volume. */
function hardLinksUnavailable(error: unknown): boolean {
  return (
    ['ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EPERM'].some((code) => hasErrorCode(error, code)) ||
    (process.platform === 'win32' && hasErrorCode(error, 'EISDIR'))
  )
}

/**
 * Whether a writer may be inside the `.vkl`-guarded rename fallback. Only a
 * directory can be a lock; anything uninspectable is treated as one.
 */
async function renameFallbackMayBeActive(dir: string): Promise<boolean> {
  try {
    return (await fs.lstat(entryIn(dir, '.vkl'))).isDirectory()
  } catch (error) {
    return !hasErrorCode(error, 'ENOENT')
  }
}

/**
 * Whether `destination` is still the file this writer linked from `stage`. The
 * inode decides; a filesystem that reports no inode numbers compares bytes.
 * A destination that is gone is not this writer's: a peer that adopted the
 * linked file may already have consumed and removed it (a repair candidate),
 * and the caller's adopt path handles the missing file.
 */
async function stillHoldsStage(
  destination: string,
  stage: string,
  content: Buffer | string,
): Promise<boolean> {
  let current: BigIntStats
  try {
    current = await fs.lstat(destination, { bigint: true })
  } catch (error) {
    if (hasErrorCode(error, 'ENOENT')) return false
    throw error
  }
  const own = await fs.lstat(stage, { bigint: true })
  if (own.ino !== 0n) return current.dev === own.dev && current.ino === own.ino
  let bytes: Buffer
  try {
    bytes = await fs.readFile(destination)
  } catch (error) {
    if (hasErrorCode(error, 'ENOENT')) return false
    throw error
  }
  try {
    return bytes.equals(typeof content === 'string' ? Buffer.from(content) : content)
  } finally {
    bytes.fill(0)
  }
}

/**
 * Decide a link outcome once no rename-fallback writer can still change it.
 *
 * A linker takes no lock, but a writer on a volume without hard links (or one
 * that cannot link) may have checked the destination absent under `.vkl`
 * before the destination appeared and then rename over it, possibly releasing
 * the lock again before this check runs. So neither a successful link nor an
 * `EEXIST` decides the outcome by itself: a linker must still find its own
 * inode at the destination, and an adopter must not read a file that is about
 * to be replaced.
 *
 * Both are final once `.vkl` has been seen free after the link attempt. A
 * renamer that checked before the destination appeared held `.vkl`
 * continuously from its check to its release, so if `.vkl` is free now it has
 * already renamed; a renamer that checks later finds the destination present
 * and publishes nothing. While `.vkl` is held, wait for it and decide inside.
 */
async function afterRenameFallbackSettles<T>(dir: string, decide: () => Promise<T>): Promise<T> {
  if (!(await renameFallbackMayBeActive(dir))) return decide()
  return withPublicationLock(dir, decide)
}

/**
 * Confirm a value read from a file that was found already present, outside
 * {@link publishFile}. A linker's file can appear after a rename-fallback
 * writer found the destination absent under `.vkl`; that writer then renames
 * over it. So while `.vkl` is held, `first` may describe a file that is about
 * to be replaced. It is always discarded: once `.vkl` is seen free the file
 * is read again, and while `.vkl` is held the read happens inside the lock
 * (see {@link afterRenameFallbackSettles}).
 *
 * @internal
 */
export async function settleExistingFile<T>(
  destination: string,
  first: T,
  reread: () => Promise<T>,
  discard: (value: T) => void,
): Promise<T> {
  const dir = path.dirname(destination)
  // `first` was read before `.vkl` was checked, so a renamer may have replaced
  // the file and released the lock in between. Only a read made after `.vkl`
  // is seen free (or inside it) is final.
  discard(first)
  if (!(await renameFallbackMayBeActive(dir))) return reread()
  try {
    return await withPublicationLock(dir, reread)
  } catch (error) {
    if (error instanceof PublicationLockTimeoutError) {
      throw new FilesystemError(error.message, error.path, 'lock', error)
    }
    throw error
  }
}

/** How a completed stage may be installed at its destination. */
type PublicationMode = 'atomic' | 'ordinary' | 'replace'

/** Apply the key staging policy to both enrollment and replacement. @internal */
export function publishKeyFile(
  destination: string,
  content: Buffer | string,
  description: string,
  mode: PublicationMode,
  dangerouslySkipAclCheck = false,
): Promise<boolean> {
  return publishFile(destination, content, description, mode, { dangerouslySkipAclCheck })
}

/**
 * Publish a complete file. Replacement is reserved for updates to existing state.
 *
 * @internal
 */
export async function publishFile(
  destination: string,
  content: Buffer | string,
  description: string,
  mode: PublicationMode = 'atomic',
  keyPolicy?: KeyPublicationPolicy,
): Promise<boolean> {
  let stage: string | undefined
  let stageDir: string | undefined
  let errorPath = destination
  try {
    const opened = await openStage(destination, keyPolicy)
    stage = opened.stage
    stageDir = opened.stageDir
    errorPath = stage
    try {
      if (platform() !== 'win32') {
        // Restore owner access before writing key material. Node's permission
        // model disables descriptor-based chmod. Path-based chmod relies on the
        // vault directory's integrity, just like linking or renaming the stage.
        if (Object.hasOwn(process, 'permission')) {
          await fs.chmod(opened.stage, 0o600)
        } else {
          await opened.file.chmod(0o600)
        }
        if (keyPolicy !== undefined && ((await opened.file.stat()).mode & 0o777) !== 0o600) {
          throw new FilesystemError(
            `Could not write ${destination} privately because the filesystem did not apply the owner-only mode. ` +
              'Move the vault to a filesystem that supports owner-only permissions.',
            destination,
            'write',
          )
        }
      }
      await opened.file.writeFile(content)
      await syncStage(opened.file)
    } catch (error) {
      await opened.file.close().catch(() => undefined)
      throw error
    }
    await opened.file.close()
    errorPath = destination

    const privatePath = stage
    const replace = async (): Promise<boolean> => {
      await fs.rename(privatePath, destination)
      stage = undefined
      return true
    }
    if (mode === 'replace') return await replace()

    // A hard link is an atomic create-if-absent on its own, so it needs no lock.
    let linked = false
    try {
      await fs.link(privatePath, destination)
      linked = true
    } catch (error) {
      if (hasErrorCode(error, 'EEXIST')) {
        // The caller reads the existing file next; let a pending rename land first.
        return await afterRenameFallbackSettles(path.dirname(destination), () =>
          Promise.resolve(false),
        )
      }
      if (mode !== 'ordinary' || !hardLinksUnavailable(error)) throw error
    }
    if (linked) {
      return await afterRenameFallbackSettles(path.dirname(destination), () =>
        stillHoldsStage(destination, privatePath, content),
      )
    }
    // Without hard links, check-then-rename is only safe under the `.vkl` lock.
    return await withPublicationLock(path.dirname(destination), async () => {
      try {
        await fs.lstat(destination)
        return false
      } catch (error) {
        if (!hasErrorCode(error, 'ENOENT')) throw error
      }
      return replace()
    })
  } catch (error) {
    if (error instanceof PublicationLockTimeoutError) {
      throw new FilesystemError(error.message, error.path, 'lock', error)
    }
    if (error instanceof FilesystemError) throw error
    throw toFilesystemError(error, description, errorPath, 'write')
  } finally {
    if (stage !== undefined) await fs.unlink(stage).catch(() => undefined)
    if (stageDir !== undefined) await fs.rmdir(stageDir).catch(() => undefined)
  }
}
