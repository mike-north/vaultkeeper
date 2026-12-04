/** Publish complete owner-only files from a private stage in the same directory. */
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs/promises'
import { platform } from 'node:os'
import * as path from 'node:path'
import { FilesystemError, toFilesystemError } from '../errors.js'
import { PublicationLockTimeoutError, withPublicationLock } from './publication-lock.js'

export function hasErrorCode(error: unknown, code: string): boolean {
  return error instanceof Error && 'code' in error && error.code === code
}

/** A compact stage also fits when .key or .enc is at the platform path limit. */
async function openStage(destination: string): Promise<{ stage: string; file: fs.FileHandle }> {
  const dir = path.dirname(destination)
  let compact = false
  for (let attempt = 0; ; attempt++) {
    const name = compact
      ? randomBytes(3).toString('base64url')
      : `.${randomBytes(9).toString('base64url')}`
    const stage = path.join(dir, name)
    try {
      return { stage, file: await fs.open(stage, 'wx', 0o600) }
    } catch (error) {
      if (!compact && hasErrorCode(error, 'ENAMETOOLONG')) {
        compact = true
      } else if (!hasErrorCode(error, 'EEXIST') || attempt >= 3) {
        throw error
      }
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
    return (await fs.lstat(path.join(dir, '.vkl'))).isDirectory()
  } catch (error) {
    return !hasErrorCode(error, 'ENOENT')
  }
}

/**
 * A linker takes no lock, but a writer on a volume without hard links (or one
 * that cannot link) may have checked the destination absent under `.vkl`
 * before this link and then rename over it. Once any such writer has left the
 * lock, the destination is final: report a win only if it still holds this
 * candidate, so a displaced linker adopts the renamer's file.
 */
async function confirmLinkedWinner(
  destination: string,
  content: Buffer | string,
): Promise<boolean> {
  const dir = path.dirname(destination)
  if (!(await renameFallbackMayBeActive(dir))) return true
  return withPublicationLock(dir, async () => {
    const current = await fs.readFile(destination)
    try {
      return current.equals(typeof content === 'string' ? Buffer.from(content) : content)
    } finally {
      current.fill(0)
    }
  })
}

/** Publish a complete file. Replacement is reserved for updates to existing state. */
export async function publishFile(
  destination: string,
  content: Buffer | string,
  description: string,
  mode: 'atomic' | 'ordinary' | 'replace' = 'atomic',
): Promise<boolean> {
  let stage: string | undefined
  let errorPath = destination
  try {
    const opened = await openStage(destination)
    stage = opened.stage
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
      }
      await opened.file.writeFile(content)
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
      if (hasErrorCode(error, 'EEXIST')) return false
      if (mode !== 'ordinary' || !hardLinksUnavailable(error)) throw error
    }
    if (linked) return await confirmLinkedWinner(destination, content)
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
    throw toFilesystemError(error, description, errorPath, 'write')
  } finally {
    if (stage !== undefined) await fs.unlink(stage).catch(() => undefined)
  }
}
