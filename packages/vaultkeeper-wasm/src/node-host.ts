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
import { basename, dirname, isAbsolute, join, resolve as resolvePath } from 'node:path'
import { promisify } from 'node:util'
import { lockTrustManifest } from '../host/trust-lock.js'
import { LockingNotSupportedError } from './errors.js'
import type { ExecOptions, HttpFetchRequest, HttpFetchResponse, WasmHostPlatform } from './types.js'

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
class HostFilesystemError extends Error {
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

/** Wrap a caught `fs` failure into the {@link HostFilesystemError} contract. */
function toHostFilesystemError(err: unknown, path: string): HostFilesystemError {
  const message = err instanceof Error ? err.message : String(err)
  const code = isErrnoException(err) && typeof err.code === 'string' ? err.code : undefined
  return new HostFilesystemError(message, path, code)
}

/**
 * Remove inherited macOS ACLs from a new, empty staging directory before
 * creating the file. Clearing the file's ACL would leave a window for other
 * users to open it and retain a descriptor that could read later writes.
 */
async function makeStagingDirPrivate(directory: string): Promise<void> {
  // Node has no macOS ACL API. Use the system utility and pass only the path.
  const operand = isAbsolute(directory) ? directory : `./${directory}`
  const chmod = promisify(execFile)
  // The ACL utility opens the directory, so restore any owner bits stripped
  // by umask while the directory is still empty.
  if (((await lstat(directory)).mode & 0o777) !== 0o700) {
    await chmod('/bin/chmod', ['-h', '700', operand])
  }
  await chmod('/bin/chmod', ['-h', '-N', operand])
  const metadata = await lstat(directory)
  if (!metadata.isDirectory() || (metadata.mode & 0o777) !== 0o700) {
    throw new HostFilesystemError('Staging directory is not owner-only', directory, undefined)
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

  // A short name keeps the stage within the path budget of short key filenames.
  let name: string
  do {
    name = `.vk-${randomBytes(9).toString('base64url')}`
  } while (name === basename(path))
  // Keep the kernel's resolution of parent components such as symlink/..
  const sibling = `${dirname(path)}/${name}`
  const stagingDir = osPlatform() === 'darwin' ? sibling : undefined
  const staging = stagingDir === undefined ? sibling : `${stagingDir}/c`
  if (stagingDir !== undefined) {
    await mkdir(stagingDir, { mode: 0o700 })
  }
  try {
    if (stagingDir !== undefined) {
      await makeStagingDirPrivate(stagingDir)
    }
    const file = await open(staging, 'wx', mode)
    try {
      try {
        await applyStagingMode(file, staging, mode)
        await file.writeFile(content)
        await syncStagedFile(file)
      } catch (err) {
        await file.close().catch(() => undefined)
        throw err
      }
      await file.close()
      await rename(staging, path)
    } catch (err) {
      await unlink(staging).catch(() => undefined)
      throw err
    }
  } finally {
    if (stagingDir !== undefined) {
      await rmdir(stagingDir).catch(() => undefined)
    }
  }
}

/**
 * Compare config directories by identity (trailing slash, `.` segments,
 * symlinks). A missing directory whose spelling contains `..` never matches.
 */
function sameConfigDir(a: string, b: string): boolean {
  const canonical = (dir: string): string | undefined => {
    try {
      // `.native` returns the on-disk spelling on case-insensitive
      // filesystems (APFS, NTFS), matching Rust's `fs::canonicalize`; the JS
      // implementation keeps the caller's case and would misclassify
      // `~/.config/VaultKeeper` as an isolated directory.
      return realpathSync.native(dir)
    } catch {
      // A missing directory compares by spelling. Lexically collapsing `..`
      // could disagree with the kernel when a parent is a symlink, so such a
      // spelling never matches.
      return /(^|[\\/])\.\.([\\/]|$)/.test(dir) ? undefined : resolvePath(dir)
    }
  }
  const left = canonical(a)
  return left !== undefined && left === canonical(b)
}

/**
 * Create a Node.js host platform for the WASM module.
 *
 * Uses the standard vaultkeeper config directory:
 * - macOS/Linux: `~/.config/vaultkeeper`
 * - Windows: `%APPDATA%/vaultkeeper`
 *
 * Override with `VAULTKEEPER_CONFIG_DIR` environment variable.
 */
export function createNodeHost(configDirOverride?: string): WasmHostPlatform {
  const configDir = configDirOverride ?? resolveConfigDir()
  const legacyFileStoreCapability = sameConfigDir(configDir, resolvePlatformConfigDir())
    ? {
        /** Return the retired store visible only to the machine-default SDK. */
        legacyFileStoreDir: (): string => join(homedir(), '.vaultkeeper', 'file'),
      }
    : {}

  return {
    ...legacyFileStoreCapability,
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
            env: options?.env ? { ...process.env, ...options.env } : undefined,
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
        const buf = await readFile(path)
        return new Uint8Array(buf)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async writeFile(path: string, content: Uint8Array, mode: number): Promise<void> {
      // Ensure parent directory exists (use path.dirname for cross-platform support)
      const dir = dirname(path)
      if (dir && dir !== '.') {
        try {
          await mkdir(dir, { recursive: true, mode: 0o700 })
        } catch (err) {
          throw toHostFilesystemError(err, dir)
        }
      }
      try {
        if (osPlatform() === 'win32') {
          await writeFile(path, content)
        } else {
          await writeFileSecureUnix(path, content, mode)
        }
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async writeFileIfAbsent(path: string, content: Uint8Array, mode: number): Promise<boolean> {
      const dir = dirname(path)
      // Reuse the destination's parent spelling so symlink/.. follows the
      // filesystem and a short path stays within its original path budget.
      const parent = path.slice(0, path.lastIndexOf(basename(path)))
      const temp = `${parent}.vk-${randomBytes(9).toString('base64url')}`
      let file: Awaited<ReturnType<typeof open>>
      try {
        await mkdir(dir, { recursive: true, mode: 0o700 })
        file = await open(temp, 'wx', mode)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
      try {
        try {
          if (osPlatform() !== 'win32') await applyStagingMode(file, temp, mode)
          await file.writeFile(content)
        } catch (err) {
          await file.close().catch(() => undefined)
          throw err
        }
        await file.close()
        try {
          await link(temp, path)
        } catch (err) {
          if (isErrnoException(err)) {
            if (err.code === 'EEXIST') return false
            // A filesystem can refuse a hard link while allowing a rename.
            // libuv maps the Windows exFAT link failure to EISDIR.
            if (
              err.code === 'ENOTSUP' ||
              err.code === 'EOPNOTSUPP' ||
              err.code === 'ENOSYS' ||
              err.code === 'EPERM' ||
              (process.platform === 'win32' && err.code === 'EISDIR')
            ) {
              throw new LockingNotSupportedError(
                `Cannot atomically publish ${path}: ${err.message}`,
              )
            }
          }
          throw err
        }
        return true
      } catch (err) {
        if (err instanceof LockingNotSupportedError) throw err
        throw toHostFilesystemError(err, path)
      } finally {
        await unlink(temp).catch(() => undefined)
      }
    },

    async fileExists(path: string): Promise<boolean> {
      try {
        // Presence is about the directory entry, not whether a link target is
        // currently resolvable. Deletion relies on this to unlink dangling and
        // self-referential links without opening or following them.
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

    async deleteFile(path: string): Promise<void> {
      try {
        await unlink(path)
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
        return await readdir(path)
      } catch {
        return []
      }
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

    /** Resolve directory aliases so deletion never unlinks one store twice. */
    async canonicalizePath(path: string): Promise<string> {
      try {
        return await realpath(path)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    /**
     * Issue #239: bridges `HostPlatform::http_fetch` to Node's global
     * `fetch` (stable since Node 20, this package's minimum supported
     * version). No core consumer calls this yet — see the trait default's
     * doc comment (`crates/vaultkeeper-core/src/backend/types.rs`).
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
