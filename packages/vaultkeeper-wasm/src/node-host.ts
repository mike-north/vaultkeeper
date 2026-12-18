/**
 * Node.js implementation of WasmHostPlatform.
 *
 * Bridges Node.js file I/O and child_process to the WASM module's
 * expected host platform interface.
 */

import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { constants, realpathSync } from 'node:fs'
import {
  chmod,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rmdir,
  stat,
  unlink,
  writeFile,
} from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { homedir, platform as osPlatform } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path'
import { promisify } from 'node:util'
import { lockTrustManifest } from '../host/trust-lock.js'
import { appendKeeperAudit } from './node-audit.js'
import { LockingNotSupportedError, VaultError } from './errors.js'
import {
  PublicationLockTimeoutError,
  LOCK_WAIT_BUDGET_MS,
  acquirePublicationLock,
  withPublicationLock,
} from './publication-lock.js'
import type {
  ExecOptions,
  FileFingerprint,
  HttpFetchRequest,
  HttpFetchResponse,
  VaultKeeperOptions,
  WasmHostPlatform,
} from './types.js'

/**
 * The structured failure contract `readFile`/`writeFile`/`deleteFile`/
 * `fileExists` reject with.
 *
 * `JsHostPlatform` (crates/vaultkeeper-wasm/src/wasm_impl.rs,
 * `fs_rejection_to_vault_error`) reads `code`, `message`, and `path` back off
 * the rejected value via `Reflect::get` to build a typed
 * `VaultError::Filesystem` instead of collapsing every rejection into a
 * generic error — this class *is* that wire contract, not an incidental
 * detail of how Node happens to shape `fs` errors today. `code` mirrors
 * Node's `NodeJS.ErrnoException.code` (e.g. `'ENOENT'`, `'EACCES'`) when the
 * underlying failure exposed one; it is `undefined`, never fabricated,
 * otherwise. `path` is preferred over the path argument the Rust call was
 * made with: `writeFile`'s `mkdir` sub-step can fail on a different, more
 * precise directory path than the file path it was nominally about.
 */
class HostFilesystemError extends VaultError {
  readonly path: string
  readonly code: string | undefined

  constructor(message: string, path: string, code: string | undefined) {
    super(message)
    this.name = 'HostFilesystemError'
    this.path = path
    this.code = code
  }
}

function isErrnoException(err: unknown): err is NodeJS.ErrnoException {
  return err instanceof Error && 'code' in err
}

/** An exclusively owned sibling remains private until a publication primitive selects it. */
interface PublicationStage {
  readonly path: string
  readonly file: Awaited<ReturnType<typeof open>>
  /** The macOS directory holding `path`, removed with the stage. */
  readonly dir: string | undefined
}

/**
 * Open a private sibling that fits within the four-byte `.key` path budget.
 * `parent` is the destination's own parent spelling, including its trailing
 * separator, so symlinked or `..` segments resolve exactly as the destination
 * does.
 *
 * On macOS the stage is `c` inside a fresh directory stripped of inherited
 * ACLs (see {@link makeStagingDirPrivate}), so a key linked or renamed into
 * place carries no inherited read grant despite its owner-only mode. The
 * compact two-byte directory plus `/c` still fits the `.key` budget.
 */
async function openPublicationStage(
  destination: string,
  mode: number,
  dangerouslySkipAclCheck: boolean,
): Promise<PublicationStage> {
  const destinationName = basename(destination)
  const parent = destination.slice(0, destination.lastIndexOf(destinationName))
  const darwin = osPlatform() === 'darwin'
  let compact = false
  for (let attempt = 0; attempt < 16; attempt++) {
    // Compact names have no leading dot, so they cannot alias `.key`, `.k.r`,
    // or the `.vkl` lock entry.
    const name = compact
      ? randomBytes(darwin ? 1 : 3).toString('base64url')
      : `.vk-${randomBytes(9).toString('base64url')}`
    // A compact stage can share the destination's spelling on a
    // case-insensitive volume. Its name must never claim the destination.
    if (name.toLowerCase() === destinationName.toLowerCase()) continue
    const entry = `${parent}${name}`
    let dir: string | undefined
    try {
      if (darwin) {
        await mkdir(entry, { mode: 0o700 })
        dir = entry
        await makeStagingDirPrivate(entry, destination, dangerouslySkipAclCheck)
      }
      const stage = dir === undefined ? entry : `${dir}/c`
      return { path: stage, file: await open(stage, 'wx', mode), dir }
    } catch (err) {
      if (dir !== undefined) await rmdir(dir).catch(() => undefined)
      if (!compact && isErrnoException(err) && err.code === 'ENAMETOOLONG') {
        compact = true
      } else if (!(isErrnoException(err) && err.code === 'EEXIST' && dir === undefined)) {
        throw err
      }
    }
  }
  throw new HostFilesystemError('Publication staging namespace is exhausted', parent, 'EEXIST')
}

/**
 * Remove whatever of a stage publication did not consume. A stage renamed into
 * place is not unlinked again: outside a private directory its name may
 * already belong to another writer's stage.
 */
async function discardPublicationStage(stage: PublicationStage, renamed = false): Promise<void> {
  if (!renamed) await unlink(stage.path).catch(() => undefined)
  if (stage.dir !== undefined) await rmdir(stage.dir).catch(() => undefined)
}

/** Write borrowed bytes completely before closing their private stage. */
async function writePublicationStage(
  stage: PublicationStage,
  content: Uint8Array,
  mode: number,
): Promise<void> {
  try {
    if (osPlatform() !== 'win32') await applyStagingMode(stage.file, stage.path, mode)
    await stage.file.writeFile(content)
  } finally {
    await stage.file.close()
  }
}

/**
 * `mkdir(dir, { recursive: true, mode: 0o700 })`, then restore owner access on
 * the directories this call created. A restrictive umask (such as `0o400`)
 * strips owner bits from the requested mode, leaving a fresh directory its
 * owner cannot list, so the core's sealed-record scan would refuse the first
 * store. Restoring `0o700` only adds back owner bits the umask removed (never
 * group or world access). Directories that already existed keep their
 * permissions, so an existing unlistable directory still fails closed.
 * Mirrors the native CLI's `create_dir_all_secure`.
 */
async function makeOwnerOnlyDir(dir: string): Promise<void> {
  const first = await mkdir(dir, { recursive: true, mode: 0o700 })
  if (first === undefined || osPlatform() === 'win32') return
  const created = resolve(first)
  for (let current = dir; ; current = dirname(current)) {
    await chmod(current, 0o700)
    if (resolve(current).length <= created.length) return
  }
}

/** Wrap a caught `fs` failure into the {@link HostFilesystemError} contract. */
function toHostFilesystemError(err: unknown, path: string): HostFilesystemError {
  if (err instanceof HostFilesystemError) return err
  // A stuck `.vkl` names the lock, not the file that was being published.
  if (err instanceof PublicationLockTimeoutError) {
    return new HostFilesystemError(err.message, err.path, err.code)
  }
  const message = err instanceof Error ? err.message : String(err)
  const code = isErrnoException(err) && typeof err.code === 'string' ? err.code : undefined
  return new HostFilesystemError(message, path, code)
}

/**
 * Keys and token state whose initial publication may still be in progress
 * even when the first read saw a file with one name.
 */
const SETTLED_KEY_FILES: ReadonlySet<string> = new Set([
  '.key',
  '.k.r',
  '.keys.wrap',
  '.keys.wrap.r',
  // Initial token state is published the same way. A linker's provisional
  // `keys.enc` that a pending renamer replaces would otherwise be adopted,
  // and tokens issued under it would fail after reopening.
  'keys.enc',
])

/**
 * Whether a writer may still be committing a stage under `.vkl`. Only a
 * directory can be a lock; anything uninspectable is treated as one.
 */
async function publicationMayBeActive(dir: string): Promise<boolean> {
  // Concatenate rather than join: `join` folds `hop/..` lexically and, when
  // `hop` is a symlink, would probe a different `.vkl` than the one
  // `withPublicationLock` takes in the kernel-resolved directory.
  const lock = dir.endsWith('/') || dir.endsWith(sep) ? `${dir}.vkl` : `${dir}${sep}.vkl`
  try {
    return (await lstat(lock)).isDirectory()
  } catch (err) {
    return !(isErrnoException(err) && err.code === 'ENOENT')
  }
}

/**
 * Open flags that never follow a link at the final path component, never
 * block on a FIFO planted at the path, and never make a terminal device the
 * controlling terminal. Windows has none of these flags; there
 * {@link readRegularFileOnce} instead requires the opened handle to be the
 * file that `lstat` inspected.
 */
const NO_FOLLOW_READ_FLAGS =
  osPlatform() === 'win32'
    ? constants.O_RDONLY
    : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_NOCTTY

/** A link or special file in place of a file the core reads as a regular file. */
function notRegularFile(path: string): HostFilesystemError {
  return new HostFilesystemError(
    `Refusing to read ${path}: it is not a regular file (a link, directory, FIFO, socket or device)`,
    path,
    'ELOOP',
  )
}

/** A second name can expose or modify the same inode outside the vault. */
function hardLinkedFile(path: string): HostFilesystemError {
  const locate =
    osPlatform() === 'win32'
      ? 'run `fsutil hardlink list "<file>"` using the resolved file path.'
      : 'run `find "<mount-point>" -xdev -samefile "<file>" -print` using the filesystem mount point and the resolved file path.'
  return new HostFilesystemError(
    `Refusing to read ${path} because it has more than one hard link. ` +
      'A second name can expose secret material or let the file be changed from outside the store. ' +
      `Stop vaultkeeper writers. To find the other name, ${locate} ` +
      'Then remove the extra link if it is a verified staging file. Otherwise restore the original file from a trusted backup as an independent copy.',
    path,
    'EMLINK',
  )
}

/** A regular file larger than the core's cap for what it is reading. */
function fileTooLarge(path: string, maxBytes: number): HostFilesystemError {
  return new HostFilesystemError(
    `Refusing to read ${path}: it is larger than ${String(maxBytes)} bytes`,
    path,
    'EFBIG',
  )
}

/**
 * Whether an open failed on something other than a regular file: `O_NOFOLLOW`
 * reports a link at the final component as ELOOP (EMLINK on FreeBSD and
 * NetBSD), and a socket fails the open with ENXIO. Any other failure on a path
 * that `lstat` shows is not a regular file counts too.
 */
async function openFailedOnNonRegularFile(err: unknown, path: string): Promise<boolean> {
  if (!isErrnoException(err)) return false
  if (err.code === 'ELOOP' || err.code === 'EMLINK' || err.code === 'ENXIO') return true
  if (err.code === 'ENOENT') return false
  try {
    return !(await lstat(path)).isFile()
  } catch {
    return false
  }
}

/**
 * The part of a `FileHandle` that {@link readBounded} uses.
 * @internal
 */
export interface BoundedReadSource {
  read(
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: null,
  ): Promise<{ readonly bytesRead: number }>
}

/**
 * Read at most `maxBytes + 1` bytes into one buffer sized from `sizeHint`
 * (the handle's `fstat` size), so a file that grew past the cap is still
 * refused. A short read only advances the offset, so the bytes returned are
 * exactly the bytes read. The buffer grows, within the cap, only if the file
 * grew after `fstat`. The returned `Buffer` views the buffer that was read
 * into; every other buffer, and the read buffer on any failure, is zeroed.
 * @internal
 */
export async function readBounded(
  handle: BoundedReadSource,
  path: string,
  maxBytes: number,
  sizeHint: number,
): Promise<Uint8Array> {
  // One byte past the expected size detects a file that grew.
  let buffer = Buffer.alloc(Math.min(Math.max(sizeHint, 0), maxBytes) + 1)
  let total = 0
  let returned = false
  try {
    for (;;) {
      if (total === buffer.byteLength) {
        if (total > maxBytes) throw fileTooLarge(path, maxBytes)
        const grown = Buffer.alloc(Math.min(buffer.byteLength * 2, maxBytes + 1))
        buffer.copy(grown, 0, 0, total)
        buffer.fill(0)
        buffer = grown
      }
      const { bytesRead } = await handle.read(buffer, total, buffer.byteLength - total, null)
      if (bytesRead === 0) break
      total += bytesRead
    }
    if (total > maxBytes) throw fileTooLarge(path, maxBytes)
    returned = true
    return buffer.subarray(0, total)
  } finally {
    // The buffer may hold key bytes; on failure nothing else references it.
    if (!returned) buffer.fill(0)
  }
}

/**
 * Open `path` without blocking, following a final symlink only for legacy
 * key paths that permit it. Read through the opened handle only if it is a
 * regular file with at most one name and within any applicable size cap.
 * Mirrors the TypeScript library's `readFileThroughHandle` and the native
 * host's `read_regular_file` (issues #467, #471).
 */
async function readRegularFileOnce(
  path: string,
  maxBytes?: number,
  follow = false,
): Promise<Buffer> {
  // A zero-byte probe decides from leaf metadata alone. Deleting or replacing
  // ciphertext requires access to its directory, not access to read its payload.
  if (maxBytes === 0 && !follow) {
    const entry = await lstat(path, { bigint: true })
    if (!entry.isFile()) throw notRegularFile(path)
    if (entry.nlink > 1n) throw hardLinkedFile(path)
    if (entry.size > 0n) throw fileTooLarge(path, 0)
    return Buffer.alloc(0)
  }
  // Windows cannot open without following a link, so the regular file that
  // `lstat` inspected is pinned by identity and the opened handle must match.
  let inspected: { readonly dev: bigint; readonly ino: bigint } | undefined
  if (!follow && osPlatform() === 'win32') {
    const linkStat = await lstat(path, { bigint: true })
    if (!linkStat.isFile()) throw notRegularFile(path)
    inspected = { dev: linkStat.dev, ino: linkStat.ino }
  }
  let handle: FileHandle
  try {
    handle = await open(
      path,
      follow ? NO_FOLLOW_READ_FLAGS & ~constants.O_NOFOLLOW : NO_FOLLOW_READ_FLAGS,
    )
  } catch (err) {
    if (!follow && (await openFailedOnNonRegularFile(err, path))) throw notRegularFile(path)
    throw err
  }
  try {
    const opened = await handle.stat({ bigint: true })
    if (follow && opened.isDirectory()) {
      throw new HostFilesystemError(
        `Cannot read ${path} because it is a directory. Restore the original key file from a trusted backup.`,
        path,
        'EISDIR',
      )
    }
    if (!opened.isFile()) throw notRegularFile(path)
    // A link swapped in after `lstat` opens its target, which has another
    // identity. Without a file identity the swap cannot be ruled out: refuse.
    if (
      inspected !== undefined &&
      (inspected.ino === 0n || opened.ino !== inspected.ino || opened.dev !== inspected.dev)
    ) {
      throw notRegularFile(path)
    }
    // Refused from the handle's size before anything is read, so a planted
    // (for example sparse) oversized file is never buffered.
    if (opened.nlink > 1n) throw hardLinkedFile(path)
    if (maxBytes !== undefined && opened.size > BigInt(maxBytes)) throw fileTooLarge(path, maxBytes)
    const bytes =
      maxBytes === undefined
        ? await handle.readFile()
        : await readBounded(handle, path, maxBytes, Number(opened.size))
    try {
      if ((await handle.stat({ bigint: true })).nlink > 1n) throw hardLinkedFile(path)
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    } catch (err) {
      bytes.fill(0)
      throw err
    }
  } finally {
    await handle.close().catch(() => undefined)
  }
}

/** Reopen a provisional key or staged alias after the publication lock settles. */
async function readPublishedFile(path: string, read: () => Promise<Buffer>): Promise<Buffer> {
  try {
    const first = await read()
    if (!SETTLED_KEY_FILES.has(basename(path))) return first
    first.fill(0)
  } catch (err) {
    if (!(err instanceof HostFilesystemError && err.code === 'EMLINK')) throw err
  }
  return afterPublicationSettles(path, read)
}

/** Retry only once, without writing in a vault that has no active publisher. */
async function afterPublicationSettles<T>(path: string, read: () => Promise<T>): Promise<T> {
  const dir = dirname(path)
  return (await publicationMayBeActive(dir)) ? withPublicationLock(dir, read) : read()
}

/**
 * Remove inherited macOS ACLs from a new, empty staging directory before
 * creating the file. Clearing the file's ACL would leave a window for other
 * users to open it and retain a descriptor that could read later writes.
 */
async function makeStagingDirPrivate(
  directory: string,
  destination: string,
  dangerouslySkipAclCheck: boolean,
): Promise<void> {
  // Node has no macOS ACL API. Use the system utility and pass only the path.
  const operand = isAbsolute(directory) ? directory : `./${directory}`
  const metadata = await lstat(directory)
  // Mode checks still apply when ACL removal is explicitly bypassed. Restore
  // owner bits even when the process can only use filesystem permissions.
  if (metadata.isDirectory() && (metadata.mode & 0o777) !== 0o700) {
    await chmod(directory, 0o700)
  }
  const verified = await lstat(directory)
  if (!verified.isDirectory() || (verified.mode & 0o777) !== 0o700) {
    throw new HostFilesystemError(
      `Could not write ${destination} privately because its staging directory is not owner-only. ` +
        'Check the vault directory permissions or move the vault to a folder you own.',
      destination,
      undefined,
    )
  }
  try {
    await promisify(execFile)('/bin/chmod', ['-h', '-N', operand])
  } catch {
    if (dangerouslySkipAclCheck) {
      console.warn(
        `Warning: Could not clear the staging ACL for ${destination}. A key written there may be readable by other users.`,
      )
      return
    }
    throw new HostFilesystemError(
      `Could not write ${destination} privately. An inherited ACL on the vault folder ${dirname(destination)} ` +
        '(possibly added by a sharing change) could expose key files to other users. ' +
        'Remove it with chmod -N <dir>, move the vault to a folder you own, or allow the process ' +
        'to run /bin/chmod (for example, use --allow-child-process with Node --permission).',
      destination,
      undefined,
    )
  }
}

/** Establish the requested mode on the open staging inode before any bytes are written. */
async function applyStagingMode(file: FileHandle, staging: string, mode: number): Promise<void> {
  try {
    await file.chmod(mode)
  } catch (err) {
    if (!isErrnoException(err) || err.code !== 'ERR_ACCESS_DENIED') {
      throw err
    }
    // Node's permission model can disable descriptor chmod while granting
    // pathname chmod inside the vault. Only restore bits that umask removed.
    const opened = await file.stat({ bigint: true })
    if ((opened.mode & 0o777n) !== BigInt(mode & 0o777)) {
      // The vault owner controls parent mutations. Check the staging name
      // still refers to the open inode before a path-based permission change.
      const named = await lstat(staging, { bigint: true })
      if (!named.isFile() || named.dev !== opened.dev || named.ino !== opened.ino) {
        throw new HostFilesystemError(
          'Staging path no longer names the open file',
          staging,
          undefined,
        )
      }
      await chmod(staging, mode)
    }
  }
  if (((await file.stat()).mode & 0o777) !== (mode & 0o777)) {
    throw new HostFilesystemError('Requested permissions were not applied', staging, undefined)
  }
}

/**
 * fsync failures that mean the flush is unavailable rather than failed:
 * Node's permission model disables fsync, and some FUSE and network
 * filesystems reject it. The rename is still atomic there, just not durable
 * across a crash.
 */
const FSYNC_UNAVAILABLE = new Set([
  'ERR_ACCESS_DENIED',
  'EINVAL',
  'ENOSYS',
  'ENOTSUP',
  'EOPNOTSUPP',
])

/**
 * Make staged bytes durable before a rename can publish them, so a crash
 * cannot leave the destination naming an empty or short file.
 */
async function syncStagedFile(file: FileHandle): Promise<void> {
  try {
    await file.sync()
  } catch (err) {
    if (!isErrnoException(err) || err.code === undefined || !FSYNC_UNAVAILABLE.has(err.code)) {
      throw err
    }
  }
}

/**
 * Apply Linux's `fs.protected_symlinks` rule to a hop followed in user space,
 * since `rename` never follows the final link and so the kernel cannot. As in
 * the kernel, a link is trusted when the writer owns it or when it has the
 * same owner as its directory; this code also trusts links owned by root,
 * which only root can plant. Any other link is refused when it sits in a
 * sticky, world-writable directory such as `/tmp`, where another user could
 * have planted it to redirect the write.
 */
async function checkSymlinkHop(link: string, owner: number): Promise<void> {
  if (owner === 0 || owner === process.geteuid?.()) return
  const parent = await stat(dirname(link))
  if ((parent.mode & 0o1000) !== 0 && (parent.mode & 0o002) !== 0 && parent.uid !== owner) {
    throw new HostFilesystemError(
      `Refusing to follow symlink ${link} owned by another user in a sticky world-writable directory`,
      link,
      'EACCES',
    )
  }
}

/** Linux's `MAXSYMLINKS`: how many links one path resolution may follow. */
const MAX_SYMLINK_HOPS = 40

/**
 * Follow a destination symlink chain, as a plain open of the path would, so
 * the staged file is published beside the real target and the link survives.
 * Each hop is subject to {@link checkSymlinkHop}. A dangling final link names
 * the file to create.
 */
async function resolveWriteTarget(path: string): Promise<string> {
  let current = path
  // Match Linux's limit on symlink traversal: a chain of 40 links resolves, a
  // 41st fails with ELOOP. The final lookup after the 40th hop still runs.
  for (let hop = 0; hop <= MAX_SYMLINK_HOPS; hop++) {
    let metadata: Awaited<ReturnType<typeof lstat>>
    try {
      metadata = await lstat(current)
    } catch (err) {
      if (isErrnoException(err) && err.code === 'ENOENT') return current
      throw err
    }
    if (!metadata.isSymbolicLink()) return current
    if (hop === MAX_SYMLINK_HOPS) break
    await checkSymlinkHop(current, metadata.uid)
    const target = await readlink(current)
    // Concatenate rather than join so the kernel resolves `..` relative to
    // the link's directory exactly as open would.
    current = isAbsolute(target) ? target : `${dirname(current)}/${target}`
  }
  throw new HostFilesystemError('Too many levels of symbolic links', path, 'ELOOP')
}

/**
 * Publish complete bytes from a fresh inode with the requested permissions.
 * Readers holding the previous inode can only see the previous contents.
 */
async function writeFileSecureUnix(
  requested: string,
  content: Uint8Array,
  mode: number,
  dangerouslySkipAclCheck: boolean,
): Promise<void> {
  const path = await resolveWriteTarget(requested)
  // Preserve the existing destination's write-access check without following
  // symlinks or blocking on a FIFO.
  const previous = await open(
    path,
    constants.O_WRONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  ).catch((err: unknown) => {
    if (isErrnoException(err) && err.code === 'ENOENT') return undefined
    throw err
  })
  if (previous !== undefined) {
    try {
      if (!(await previous.stat()).isFile()) {
        throw new HostFilesystemError('Expected a regular file', path, undefined)
      }
    } finally {
      await previous.close()
    }
  }

  const stage = await openPublicationStage(path, mode, dangerouslySkipAclCheck)
  let renamed = false
  try {
    const { file } = stage
    try {
      await applyStagingMode(file, stage.path, mode)
      await file.writeFile(content)
      await syncStagedFile(file)
    } catch (err) {
      await file.close().catch(() => undefined)
      throw err
    }
    await file.close()
    await rename(stage.path, path)
    renamed = true
  } finally {
    await discardPublicationStage(stage, renamed)
  }
}

/**
 * Compare config directories by identity (trailing slash, `.` segments,
 * symlinks). A missing directory resolves its nearest existing ancestor and
 * re-appends the missing tail; a tail containing `..` never matches.
 */
function sameConfigDir(a: string, b: string): boolean {
  const left = canonicalConfigDir(a)
  return left !== undefined && left === canonicalConfigDir(b)
}

/**
 * Resolve `dir` through the filesystem as far as it exists. `undefined` when
 * no ancestor resolves, a lookup fails other than by absence, or the missing
 * tail contains `..` (collapsing it lexically could disagree with the kernel
 * once a parent is created as a symlink).
 */
function canonicalConfigDir(dir: string): string | undefined {
  // Not `resolve`: it would collapse `..` lexically before the walk.
  let current = isAbsolute(dir) ? dir : `${process.cwd()}${sep}${dir}`
  const tail: string[] = []
  for (;;) {
    try {
      // `.native` returns the on-disk spelling on case-insensitive
      // filesystems (APFS, NTFS), matching Rust's `fs::canonicalize`; the JS
      // implementation keeps the caller's case and would misclassify
      // `~/.config/VaultKeeper` as an isolated directory.
      return join(realpathSync.native(current), ...tail.reverse())
    } catch (err) {
      if (!(isErrnoException(err) && err.code === 'ENOENT')) return undefined
    }
    const name = basename(current)
    const parent = dirname(current)
    if (name === '..' || parent === current) return undefined
    if (name !== '.' && name !== '') tail.push(name)
    current = parent
  }
}

/**
 * The pre-#99 store under the account home, or `undefined` when the home is
 * unknown: `os.homedir()` returns '' for an empty HOME, and a relative store
 * would resolve against the cwd (and is rejected by the WASM bridge).
 */
function legacyFileStoreDirFor(home: string): string | undefined {
  return home !== '' && isAbsolute(home) ? join(home, '.vaultkeeper', 'file') : undefined
}

/**
 * Create a Node.js host platform for the WASM module.
 *
 * Uses the standard vaultkeeper config directory:
 * - macOS/Linux: `~/.config/vaultkeeper`
 * - Windows: `%APPDATA%/vaultkeeper`
 *
 * Override with `VAULTKEEPER_CONFIG_DIR` environment variable.
 * Pass dangerouslySkipAclCheck in options to permit writes with a warning
 * when the host cannot remove inherited macOS ACLs from its staging directory.
 * With the Node permission model on macOS, the audit sink requires
 * --allow-child-process to maintain audit file privacy even when the custody
 * staging option is set.
 *
 * @public
 */
export function createNodeHost(
  configDirOverride?: string,
  options?: Pick<VaultKeeperOptions, 'dangerouslySkipAclCheck'>,
): WasmHostPlatform {
  const configDir = configDirOverride ?? resolveConfigDir()
  const dangerouslySkipAclCheck = options?.dangerouslySkipAclCheck === true
  const legacyFileStoreDir = sameConfigDir(configDir, resolvePlatformConfigDir())
    ? legacyFileStoreDirFor(homedir())
    : undefined

  // The filesystem-backed host keeps an owner guard across the Rust
  // transaction, including any asynchronous I/O and rollback.
  const filesystemOwnership = {
    async lockFileStore(
      directory: string,
      wait: boolean,
    ): Promise<{ release: () => Promise<void> }> {
      await makeOwnerOnlyDir(directory)
      const release = await acquirePublicationLock(
        directory,
        wait ? LOCK_WAIT_BUDGET_MS : 0,
        '.vkg',
      ).catch((error: unknown) => {
        throw toHostFilesystemError(error, directory)
      })
      return { release }
    },
  }
  const host: WasmHostPlatform = {
    ...filesystemOwnership,
    recordAudit(line) {
      // The receiver is the active host, including hosts composed by spreading
      // this one and overriding configDir.
      return appendKeeperAudit(this.configDir(), line)
    },

    async exec(
      cmd: string,
      args: string[],
      options?: ExecOptions,
    ): Promise<{ stdout: Uint8Array; stderr: Uint8Array; exitCode: number }> {
      return new Promise((resolve) => {
        // Issue #239: `env`/`cwd` are additive on top of the pre-#239
        // behavior. Passing `env: undefined` to `execFile` (the case when
        // `options.env` is omitted) makes the child inherit `process.env`
        // unchanged — Node's own default — so omitting `env` here reproduces
        // the pre-#239 behavior exactly. Merging with `{ ...process.env,
        // ...options.env }` (rather than passing `options.env` alone) means
        // only the named variables are overridden; every other inherited
        // variable is preserved.
        const child = execFile(
          cmd,
          args,
          {
            encoding: 'buffer',
            // The store passphrase never reaches a child process.
            env: { ...process.env, VAULTKEEPER_PASSPHRASE: undefined, ...options?.env },
            cwd: options?.cwd,
          },
          (error, stdout, stderr) => {
            resolve({
              stdout: new Uint8Array(stdout),
              stderr: new Uint8Array(stderr),
              exitCode:
                error?.code !== undefined ? (typeof error.code === 'number' ? error.code : 1) : 0,
            })
          },
        )

        if (options?.stdin !== undefined && child.stdin) {
          child.stdin.write(options.stdin)
          child.stdin.end()
        }
      })
    },

    async readFile(path: string): Promise<Uint8Array> {
      try {
        if (!SETTLED_KEY_FILES.has(basename(path))) return new Uint8Array(await readFile(path))
        const bytes = await readPublishedFile(path, () =>
          readRegularFileOnce(path, undefined, true),
        )
        // Preserve readFile's plain Uint8Array return type without another copy.
        return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async readRegularFile(path: string, maxBytes: number): Promise<Uint8Array> {
      try {
        // A Buffer is a Uint8Array: returned as is, so no second, unzeroed
        // copy of key bytes is left behind.
        return await readPublishedFile(path, () => readRegularFileOnce(path, maxBytes))
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async writeFile(path: string, content: Uint8Array, mode: number): Promise<void> {
      // Ensure parent directory exists (use path.dirname for cross-platform support)
      const dir = dirname(path)
      if (dir && dir !== '.') {
        try {
          await makeOwnerOnlyDir(dir)
        } catch (err) {
          throw toHostFilesystemError(err, dir)
        }
      }
      try {
        if (osPlatform() === 'win32') {
          await writeFile(path, content)
        } else {
          await writeFileSecureUnix(path, content, mode, dangerouslySkipAclCheck)
        }
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async writeFileIfAbsent(path: string, content: Uint8Array, mode: number): Promise<boolean> {
      const dir = dirname(path)
      let stage: PublicationStage
      try {
        await makeOwnerOnlyDir(dir)
      } catch (err) {
        // Report the directory that could not be created, as `writeFile` does.
        throw toHostFilesystemError(err, dir)
      }
      try {
        stage = await openPublicationStage(path, mode, dangerouslySkipAclCheck)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
      let stageConsumed = false
      try {
        await writePublicationStage(stage, content, mode)
        return await withPublicationLock(dir, async () => {
          // Checked reads can wait for this lock until the staging alias is gone.
          try {
            await link(stage.path, path)
          } catch (err) {
            if (isErrnoException(err)) {
              if (err.code === 'EEXIST') return false
              // libuv can report a Windows exFAT link failure as EISDIR.
              if (
                err.code === 'ENOTSUP' ||
                err.code === 'EOPNOTSUPP' ||
                err.code === 'ENOSYS' ||
                err.code === 'EPERM' ||
                (process.platform === 'win32' && err.code === 'EISDIR')
              ) {
                throw new LockingNotSupportedError(
                  `Cannot atomically publish ${path} because the filesystem refused hard links. Move the vault to a filesystem that supports hard links.`,
                )
              }
            }
            throw err
          }
          try {
            await unlink(stage.path)
            stageConsumed = true
          } catch {
            // A failure here leaves the destination published, so it must not
            // invite an errno-based retry under another filename.
            throw new HostFilesystemError(
              `Could not finish publishing ${path} because its staging hard link at ${stage.path} could not be removed. Stop vaultkeeper writers, remove the extra staging link, and retry.`,
              path,
              undefined,
            )
          }
          return true
        })
      } catch (err) {
        if (err instanceof LockingNotSupportedError) throw err
        throw toHostFilesystemError(err, path)
      } finally {
        await discardPublicationStage(stage, stageConsumed)
      }
    },

    async fileExists(path: string): Promise<boolean> {
      try {
        await lstat(path)
        return true
      } catch (err) {
        // Mirror the native host's `file_exists` (crates/vaultkeeper-cli/src/host.rs):
        // only a genuine "does not exist" collapses to `false`. Any other
        // failure (e.g. EACCES resolving a parent directory) must surface as
        // a typed error rather than masquerade as "not found".
        if (isErrnoException(err) && err.code === 'ENOENT') {
          return false
        }
        throw toHostFilesystemError(err, path)
      }
    },

    async canonicalizePath(path: string): Promise<string> {
      try {
        return await realpath(path)
      } catch (err) {
        if (isErrnoException(err) && err.code === 'ENOENT') return path
        throw toHostFilesystemError(err, path)
      }
    },

    async deleteFile(path: string): Promise<void> {
      try {
        await unlink(path)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async tryCreateLockFile(path: string, content: Uint8Array): Promise<void> {
      try {
        await makeOwnerOnlyDir(dirname(path))
        // Publish atomically where hard links work: write the marker to a
        // private temp sibling, then link it into place. `link` fails with
        // EEXIST while the lock is held, and the lock never exists without
        // its marker. The native CLI and the TypeScript library create the
        // same `keys.enc.lock` the same way, so all three runtimes exclude
        // each other.
        const staged = `${path}.${randomBytes(8).toString('hex')}.tmp`
        let linked: boolean
        try {
          const file = await open(staged, 'wx', 0o600)
          try {
            // A restrictive umask strips owner read; the writer must be
            // able to re-read its own marker.
            if (osPlatform() !== 'win32') await applyStagingMode(file, staged, 0o600)
            await file.writeFile(content)
          } finally {
            await file.close()
          }
          await link(staged, path)
          linked = true
        } catch (err) {
          if (isErrnoException(err) && err.code === 'EEXIST') throw err
          linked = false
        } finally {
          await unlink(staged).catch(() => undefined)
        }
        if (linked) return
        // No hard links here: `wx` is O_CREAT | O_EXCL, so exactly one
        // creator wins. A lock left empty by a crash before the marker is
        // written is reclaimed by its age (`fileModifiedMs`).
        const lock = await open(path, 'wx', 0o600)
        try {
          try {
            if (osPlatform() !== 'win32') await applyStagingMode(lock, path, 0o600)
            await lock.writeFile(content)
          } finally {
            await lock.close()
          }
        } catch (err) {
          await unlink(path).catch(() => undefined)
          throw err
        }
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async fileModifiedMs(path: string): Promise<number | undefined> {
      try {
        // The entry itself: a symbolic link, FIFO or directory reports
        // `undefined`, so the core never reads through or opens one.
        const entry = await lstat(path)
        return entry.isFile() ? entry.mtimeMs : undefined
      } catch (err) {
        if (isErrnoException(err) && err.code === 'ENOENT') return undefined
        throw toHostFilesystemError(err, path)
      }
    },

    async fileFingerprint(path: string): Promise<FileFingerprint | undefined> {
      const sample = async (): Promise<FileFingerprint> => {
        // This follows links just as the settled key-state read does. Keep
        // inode and nanosecond time exact across the JS/WASM boundary.
        const { nlink, dev, ino, size, mtimeNs } = await stat(path, { bigint: true })
        if (nlink > 1n) throw hardLinkedFile(path)
        return { dev, ino, size, mtimeNs }
      }
      try {
        return await sample().catch((err: unknown) => {
          if (err instanceof HostFilesystemError && err.code === 'EMLINK') {
            return afterPublicationSettles(path, sample)
          }
          throw err
        })
      } catch (err) {
        if (isErrnoException(err) && err.code === 'ENOENT') return undefined
        throw toHostFilesystemError(err, path)
      }
    },

    async publishFileIfAbsent(path: string, content: Uint8Array): Promise<boolean> {
      try {
        if (this.writeFileIfAbsent !== undefined) {
          return await this.writeFileIfAbsent(path, content, 0o600)
        }
      } catch (err) {
        if (!(err instanceof LockingNotSupportedError)) throw err
      }

      const dir = dirname(path)
      try {
        await makeOwnerOnlyDir(dir)
        return await withPublicationLock(dir, async () => {
          if (await this.fileExists(path)) return false
          const builtInFilesystem =
            this.writeFile === builtInFilesystemMethods.writeFile &&
            this.renameFile === builtInFilesystemMethods.renameFile &&
            this.deleteFile === builtInFilesystemMethods.deleteFile &&
            this.fileExists === builtInFilesystemMethods.fileExists
          if (builtInFilesystem) {
            const stage = await openPublicationStage(path, 0o600, dangerouslySkipAclCheck)
            let renamed = false
            try {
              // The Rust bridge owns and zeroes `content` after this Promise
              // settles. The built-in path writes those borrowed bytes before
              // settlement and creates no additional long-lived key array.
              await writePublicationStage(stage, content, 0o600)
              await rename(stage.path, path)
              renamed = true
            } finally {
              await discardPublicationStage(stage, renamed)
            }
          } else {
            const stage = join(dir, randomBytes(3).toString('base64url'))
            if (await this.fileExists(stage)) {
              throw new HostFilesystemError(
                'Publication stage is already occupied',
                stage,
                'EEXIST',
              )
            }
            try {
              // Custom hosts own writeFile inputs and may retain them as the
              // persisted value, so preserve that contract with a copy.
              await this.writeFile(stage, Uint8Array.from(content), 0o600)
              await this.renameFile(stage, path)
            } catch (err) {
              await this.deleteFile(stage).catch(() => undefined)
              throw err
            }
          }
          return true
        })
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async lockTrustManifest(lockPath: string): ReturnType<typeof lockTrustManifest> {
      const dir = dirname(lockPath)
      try {
        await mkdir(dir, { recursive: true })
      } catch (err) {
        throw toHostFilesystemError(err, dir)
      }
      try {
        return await lockTrustManifest(lockPath)
      } catch (err) {
        throw toHostFilesystemError(err, lockPath)
      }
    },
    async renameFile(from: string, to: string): Promise<void> {
      try {
        await rename(from, to)
      } catch (err) {
        throw toHostFilesystemError(err, to)
      }
    },

    async listDir(path: string): Promise<string[]> {
      try {
        const entries = await readdir(path, { encoding: 'buffer' })
        const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
        return entries.map((entry) => decoder.decode(entry))
      } catch (err) {
        // Only a missing directory is empty. Anything else (EACCES, ENOTDIR)
        // may hide sealed records that key repair must not overlook.
        if (isErrnoException(err) && err.code === 'ENOENT') return []
        throw toHostFilesystemError(err, path)
      }
    },

    async listDirForLowercaseLookup(
      path: string,
      include: (name: string) => boolean,
    ): Promise<string[]> {
      let entries: string[]
      try {
        entries = await readdir(path)
      } catch (err) {
        // A missing directory has no records. Any other failure is not an empty inventory.
        if (isErrnoException(err) && err.code === 'ENOENT') return []
        throw toHostFilesystemError(err, path)
      }
      const names = new Set<string>()
      for (const name of entries) {
        const canonical = name.replace(/[A-Z]/g, (letter) => letter.toLowerCase())
        // Unrelated entries must not participate in record lookup or its failure modes.
        if (!include(canonical)) continue
        // Probe the spelling the core opens rather than assuming case folding.
        try {
          if ((await stat(join(path, canonical))).isFile()) names.add(canonical)
        } catch (err) {
          // A dangling or cyclic link, or an uppercase name on a case-sensitive
          // volume, is unreachable. Keep any other failure for the reader to report.
          if (
            !isErrnoException(err) ||
            (err.code !== 'ENOENT' && err.code !== 'ENOTDIR' && err.code !== 'ELOOP')
          ) {
            names.add(canonical)
          }
        }
      }
      return [...names]
    },

    platform(): string {
      const p = osPlatform()
      if (p === 'darwin') return 'darwin'
      if (p === 'win32') return 'win32'
      return 'linux'
    },

    configDir(): string {
      return configDir
    },

    /**
     * Store key unlock: `VAULTKEEPER_PASSPHRASE` wraps store keys, and
     * `VAULTKEEPER_DEV_PLAIN_KEY=1` permits plain key files (development only).
     */
    keyUnlock(): { passphrase?: string; allowPlainKey: boolean } {
      const passphrase = process.env.VAULTKEEPER_PASSPHRASE
      return {
        ...(passphrase === undefined || passphrase === '' ? {} : { passphrase }),
        allowPlainKey: process.env.VAULTKEEPER_DEV_PLAIN_KEY === '1',
      }
    },
    /**
     * Issue #239: bridges `HostPlatform::http_fetch` to Node's global
     * `fetch` (stable since Node 20, this package's minimum supported
     * version). No core consumer calls this yet — see the trait default's
     * doc comment (`crates/vaultkeeper-custody/src/backend/types.rs`).
     */
    async httpFetch(request: HttpFetchRequest): Promise<HttpFetchResponse> {
      // `exactOptionalPropertyTypes` forbids assigning `body: undefined`
      // explicitly — omit the property entirely rather than set it to
      // `undefined` when there's no request body.
      const init: RequestInit = { method: request.method, headers: request.headers }
      if (request.body !== undefined) {
        init.body = new Uint8Array(request.body)
      }
      const response = await fetch(request.url, init)
      const body = new Uint8Array(await response.arrayBuffer())
      const headers = Object.fromEntries(response.headers.entries())
      return { status: response.status, headers, body }
    },
  }
  /** Immutable identities distinguish direct overrides on the returned host. */
  const builtInFilesystemMethods = Object.freeze({ ...host })
  if (legacyFileStoreDir !== undefined) {
    // Non-enumerable so `{ ...createNodeHost(), configDir }` does not inherit
    // the machine-default store's legacy capability into a custom directory.
    // The WASM bridge reads it by property lookup, which still sees it.
    Object.defineProperty(host, 'legacyFileStoreDir', {
      value: (): string => legacyFileStoreDir,
      enumerable: false,
      writable: true,
      configurable: true,
    })
  }
  return host
}

function resolveConfigDir(): string {
  const envDir = process.env.VAULTKEEPER_CONFIG_DIR
  if (envDir) return envDir

  return resolvePlatformConfigDir()
}

/** Resolve the machine default without crossing an explicit config override. */
function resolvePlatformConfigDir(): string {
  const p = osPlatform()
  const home = homedir()
  if (p === 'win32')
    return join(process.env.APPDATA ?? join(home, 'AppData', 'Roaming'), 'vaultkeeper')
  // macOS and Linux both use ~/.config/vaultkeeper (matching the TS SDK)
  return join(home, '.config', 'vaultkeeper')
}
