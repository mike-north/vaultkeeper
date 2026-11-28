/** Coordinate hard links and guarded renames with the native and Node WASM hosts. */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs/promises'
import { platform } from 'node:os'
import { basename, join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { promisify } from 'node:util'

function codeIs(error: unknown, ...codes: string[]): boolean {
  return (
    error instanceof Error &&
    'code' in error &&
    typeof error.code === 'string' &&
    codes.includes(error.code)
  )
}

/** A boot and PID namespace match is required before using local PID liveness. */
let ownerScope: Promise<string> | undefined
function localOwnerScope(): Promise<string> {
  return (ownerScope ??= identifyOwnerScope())
}

async function identifyOwnerScope(): Promise<string> {
  try {
    if (process.platform === 'linux') {
      const namespace = await fs.readlink('/proc/self/ns/pid')
      const boot = await fs.readFile('/proc/sys/kernel/random/boot_id', 'utf8')
      if (namespace && boot.trim()) return `linux:${namespace}:${boot.trim()}`
    }
    if (process.platform === 'darwin') {
      const { stdout } = await promisify(execFile)('/usr/sbin/ioreg', [
        '-rd1',
        '-c',
        'IOPlatformExpertDevice',
      ])
      const machine = /"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"/.exec(stdout)?.[1]
      if (machine !== undefined) return `darwin:${machine.toLowerCase()}`
    }
    if (process.platform === 'win32') {
      const root = process.env.SystemRoot
      if (root === undefined) return ''
      const { stdout } = await promisify(execFile)(join(root, 'System32', 'reg.exe'), [
        'query',
        'HKLM\\SOFTWARE\\Microsoft\\Cryptography',
        '/v',
        'MachineGuid',
      ])
      const machine = /MachineGuid\s+REG_SZ\s+([0-9A-Fa-f-]+)/i.exec(stdout)?.[1]
      if (machine !== undefined) return `win32:${machine.toLowerCase()}`
    }
  } catch {
    // Publication is still possible. Can only reclaim a verified local owner.
  }
  return ''
}

function ownerHasExited(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return false
  } catch (error) {
    return codeIs(error, 'ESRCH')
  }
}

/** Only lock metadata is sent to the helper. The parent always writes vault data. */
const relativeFilesystemWorker = `
const { promises: fs, readFileSync } = require('node:fs');
const [operation, args] = JSON.parse(readFileSync(0, 'utf8'));
const methods = {
  mkdtemp: fs.mkdtemp,
  chmod: fs.chmod,
  writeMarker: (path, scope) => fs.writeFile(path, scope, { flag: 'wx', mode: 0o600 }),
  rename: fs.rename,
  readDirectory: async (path) => (await fs.lstat(path)).isDirectory() ? fs.readdir(path) : ['occupied'],
  readMarker: (path) => fs.readFile(path, 'utf8'),
  unlink: fs.unlink,
  rmdir: fs.rmdir,
};
methods[operation](...args).then(
  (value) => process.stdout.write(JSON.stringify({ value })),
  ({ code, message }) => process.stdout.write(JSON.stringify({ code, message })),
);`

type LockOperation =
  | 'mkdtemp'
  | 'chmod'
  | 'writeMarker'
  | 'rename'
  | 'readDirectory'
  | 'readMarker'
  | 'unlink'
  | 'rmdir'

/** Use the vault itself as cwd if nested absolute lock paths would exceed PATH_MAX. */
function relativeLockOperation(
  dir: string,
  operation: LockOperation,
  ...args: (string | number)[]
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath,
      ['--input-type=commonjs', '-e', relativeFilesystemWorker],
      { cwd: dir },
      (error, stdout) => {
        if (error !== null) {
          reject(
            error instanceof Error ? error : new TypeError('Lock helper failed', { cause: error }),
          )
          return
        }
        try {
          const reply: unknown = JSON.parse(stdout)
          if (typeof reply !== 'object' || reply === null) {
            reject(new TypeError('Invalid publication lock response'))
          } else if ('code' in reply && 'message' in reply && typeof reply.message === 'string') {
            reject(Object.assign(new Error(reply.message), { code: reply.code }))
          } else {
            resolve('value' in reply ? reply.value : undefined)
          }
        } catch (err) {
          reject(err instanceof Error ? err : new TypeError(String(err)))
        }
      },
    )
    child.stdin?.on('error', reject)
    child.stdin?.end(JSON.stringify([operation, args]))
  })
}

/** All paths are relative to the same physical vault directory, even at PATH_MAX. */
async function lockFilesystem(dir: string) {
  const canonical = await fs.realpath(dir)
  const relative = process.platform !== 'win32' && Buffer.byteLength(canonical) > 970
  const call = (operation: LockOperation, ...args: (string | number)[]): Promise<unknown> =>
    relativeLockOperation(canonical, operation, ...args)
  const full = (path: string): string => join(canonical, path)
  return {
    async makeStage(): Promise<string> {
      if (!relative) return basename(await fs.mkdtemp(full('.vkt-')))
      const value = await call('mkdtemp', '.vkt-')
      if (typeof value === 'string') return value
      throw new TypeError('Invalid publication stage name')
    },
    async chmod(path: string, mode: number): Promise<void> {
      if (relative) await call('chmod', path, mode)
      else await fs.chmod(full(path), mode)
    },
    async writeMarker(path: string, scope: string): Promise<void> {
      if (relative) await call('writeMarker', path, scope)
      else {
        const marker = await fs.open(full(path), 'wx', 0o600)
        try {
          await marker.writeFile(scope)
        } finally {
          await marker.close()
        }
      }
    },
    async rename(from: string, to: string): Promise<void> {
      if (relative) await call('rename', from, to)
      else await fs.rename(full(from), full(to))
    },
    async readDirectory(path: string): Promise<string[]> {
      if (!relative) {
        const entry = await fs.lstat(full(path))
        return entry.isDirectory() ? fs.readdir(full(path)) : ['occupied']
      }
      const value = await call('readDirectory', path)
      if (Array.isArray(value) && value.every((entry: unknown) => typeof entry === 'string'))
        return value
      throw new TypeError('Invalid publication lock entries')
    },
    async readMarker(path: string): Promise<string> {
      if (!relative) return fs.readFile(full(path), 'utf8')
      const value = await call('readMarker', path)
      if (typeof value === 'string') return value
      throw new TypeError('Invalid publication lock marker')
    },
    async unlink(path: string): Promise<void> {
      if (relative) await call('unlink', path)
      else await fs.unlink(full(path))
    },
    async rmdir(path: string): Promise<void> {
      if (relative) await call('rmdir', path)
      else await fs.rmdir(full(path))
    },
  }
}

type LockFilesystem = Awaited<ReturnType<typeof lockFilesystem>>

async function removeOwnedLock(files: LockFilesystem, lock: string, owner: string): Promise<void> {
  await files.unlink(join(lock, owner)).catch(() => undefined)
  // A delayed cleaner cannot remove a successor's nonempty directory.
  await files.rmdir(lock).catch(() => undefined)
}

/** Reclaim only an empty lock or the exact marker of a verified-dead local writer. */
async function reclaimLock(files: LockFilesystem, lock: string, scope: string): Promise<void> {
  try {
    const entries = await files.readDirectory(lock)
    if (entries.length === 0) {
      await files.rmdir(lock).catch(() => undefined)
      return
    }
    const owner = entries[0]
    if (entries.length !== 1 || owner === undefined || scope === '') return
    if (!/^[A-Za-z0-9_-]{16}$/.test(owner)) return
    const details = await files.readMarker(join(lock, owner))
    const [pidText, ownerScope] = details.split('\n')
    const pid = Number(pidText)
    if (
      ownerScope === scope &&
      Number.isInteger(pid) &&
      pid > 0 &&
      pid <= 0x7fffffff &&
      ownerHasExited(pid)
    ) {
      await removeOwnedLock(files, lock, owner)
    }
  } catch (error) {
    if (!codeIs(error, 'ENOENT')) throw error
  }
}

/** Install a complete nonempty directory, which a competing rename cannot replace. */
export async function withPublicationLock<T>(dir: string, publish: () => Promise<T>): Promise<T> {
  const files = await lockFilesystem(dir)
  const scope = await localOwnerScope()
  const stage = await files.makeStage()
  const owner = randomBytes(12).toString('base64url')
  const lock = '.vkl'
  let installed = false
  try {
    if (platform() !== 'win32') await files.chmod(stage, 0o700)
    const marker = join(stage, owner)
    await files.writeMarker(marker, `${String(process.pid)}\n${scope}`)
    if (platform() !== 'win32') await files.chmod(marker, 0o600)
    for (let attempt = 0; ; attempt++) {
      try {
        await files.rename(stage, lock)
        installed = true
        break
      } catch (error) {
        const occupied =
          codeIs(error, 'EEXIST', 'ENOTEMPTY') ||
          (process.platform === 'win32' && codeIs(error, 'EACCES', 'EPERM'))
        if (!occupied || attempt >= 100) throw error
        await reclaimLock(files, lock, scope)
        await setTimeout(10)
      }
    }
    return await publish()
  } finally {
    await removeOwnedLock(files, installed ? lock : stage, owner)
  }
}
