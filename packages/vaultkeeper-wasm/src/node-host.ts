/**
 * Node.js implementation of WasmHostPlatform.
 *
 * Bridges Node.js file I/O and child_process to the WASM module's
 * expected host platform interface.
 */

import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  lstat,
  link,
  open,
  mkdir,
  readdir,
  readFile,
  realpath,
  rename,
  unlink,
  writeFile,
  chmod,
} from 'node:fs/promises'
import { homedir, platform as osPlatform } from 'node:os'
import { realpathSync } from 'node:fs'
import { dirname, join, resolve as resolvePath } from 'node:path'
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
 * Create a Node.js host platform for the WASM module.
 *
 * Uses the standard vaultkeeper config directory:
 * - macOS/Linux: `~/.config/vaultkeeper`
 * - Windows: `%APPDATA%/vaultkeeper`
 *
 * Override with `VAULTKEEPER_CONFIG_DIR` environment variable.
 */
/** Compare config directories by identity (trailing slash, `.` segments, symlinks). */
function sameConfigDir(a: string, b: string): boolean {
  const canonical = (dir: string): string => {
    const resolved = resolvePath(dir)
    try {
      return realpathSync(resolved)
    } catch {
      return resolved
    }
  }
  return canonical(a) === canonical(b)
}

export function createNodeHost(configDirOverride?: string): WasmHostPlatform {
  const configDir = configDirOverride ?? resolveConfigDir()
  const legacyFileStoreCapability =
    sameConfigDir(configDir, resolvePlatformConfigDir())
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
          await mkdir(dir, { recursive: true })
        } catch (err) {
          throw toHostFilesystemError(err, dir)
        }
      }
      try {
        // Private files must have their requested mode from the first write.
        await writeFile(path, content, { mode })
        // chmod is a no-op on Windows; skip to avoid errors
        if (osPlatform() !== 'win32') {
          await chmod(path, mode)
        }
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
    },

    async writeFileIfAbsent(path: string, content: Uint8Array, mode: number): Promise<boolean> {
      const dir = dirname(path)
      // Keep private siblings within the same path budget as short store filenames.
      const temp = join(dir, `.vk-${randomBytes(9).toString('base64url')}`)
      let file: Awaited<ReturnType<typeof open>>
      try {
        await mkdir(dir, { recursive: true, mode: 0o700 })
        file = await open(temp, 'wx', mode)
      } catch (err) {
        throw toHostFilesystemError(err, path)
      }
      try {
        try {
          await file.writeFile(content)
          if (osPlatform() !== 'win32') await file.chmod(mode)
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
