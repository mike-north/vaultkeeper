/** Coordinate hard links and guarded renames with the native and Node WASM hosts. */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { constants as fsConstants } from 'node:fs'
import * as fs from 'node:fs/promises'
import { platform } from 'node:os'
import { basename, join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { promisify } from 'node:util'
import { VaultError } from '../errors.js'

/** Typed transport for an errno reported by the relative filesystem helper. */
class PublicationLockFilesystemError extends VaultError {
  readonly code: string | undefined

  constructor(message: string, code: unknown) {
    super(message)
    this.name = 'PublicationLockFilesystemError'
    this.code = typeof code === 'string' ? code : undefined
  }
}

/**
 * The `.vkl` lock stayed occupied for the whole wait budget. Callers map this
 * onto their own typed filesystem error, keeping the lock path and the owner
 * the marker names.
 *
 * @internal
 */
export class PublicationLockTimeoutError extends VaultError {
  /** Absolute path of the occupied `.vkl` entry. */
  readonly path: string
  /** Always `EEXIST`, matching the native host's lock contention code. */
  readonly code = 'EEXIST'
  /** PID recorded by the current owner, when its marker could be read. */
  readonly ownerPid: number | undefined
  /** Owner scope (machine, PID namespace, boot) recorded by the current owner. */
  readonly ownerScope: string | undefined

  constructor(path: string, dir: string, waitedMs: number, owner: LockOwnerDescription) {
    const holder =
      owner.pid === undefined
        ? owner.summary
        : `held by PID ${String(owner.pid)} in scope "${owner.scope ?? ''}"`
    super(
      `Timed out waiting for the publication lock at ${path} after ${String(waitedMs)}ms ` +
        `(${holder}). Another vaultkeeper process may be holding it; if no vaultkeeper ` +
        `process is using ${dir}, the lock was abandoned and can be deleted`,
    )
    this.name = 'PublicationLockTimeoutError'
    this.path = path
    this.ownerPid = owner.pid
    this.ownerScope = owner.scope
  }
}

/** What an occupied `.vkl` entry says about its owner. */
interface LockOwnerDescription {
  readonly summary: string
  readonly pid?: number
  readonly scope?: string
}

/**
 * Wall-clock budget for acquiring the `.vkl` lock. Matches the revocation-state
 * lock (`LOCK_WAIT_BUDGET_MS` in crates/vaultkeeper-custody/src/marker_lock.rs).
 *
 * @internal
 */
export const LOCK_WAIT_BUDGET_MS = 10_000
/** Ceiling of the pause after the first contended attempt. */
const RETRY_PAUSE_MS = 2
/** Upper bound on a single pause between attempts. */
const RETRY_PAUSE_MAX_MS = 16

/**
 * Equal jitter under an exponential ceiling: the ceiling doubles from
 * `RETRY_PAUSE_MS` up to `RETRY_PAUSE_MAX_MS`, and the pause is drawn from
 * `[ceiling / 2, ceiling]` so waiters that start together drift apart.
 *
 * @internal
 */
export function retryPauseMs(attempt: number, random: number = Math.random()): number {
  const ceiling = Math.min(RETRY_PAUSE_MS * 2 ** Math.min(attempt, 16), RETRY_PAUSE_MAX_MS)
  const floor = ceiling / 2
  return floor + random * (ceiling - floor)
}

/** Longest marker a reader will accept; a real marker is far shorter. */
const MARKER_READ_LIMIT = 256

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
      let machine = ''
      for (const file of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
        try {
          machine = (await fs.readFile(file, 'utf8')).trim().toLowerCase()
          if (/^[0-9a-f]{32}$/.test(machine)) break
          machine = ''
        } catch {
          // Try the next standard machine-id location.
        }
      }
      if (namespace && boot.trim() && machine) return `linux|${machine}|${namespace}|${boot.trim()}`
      if (namespace && boot.trim()) return `linux:${namespace}:${boot.trim()}`
    }
    if (process.platform === 'darwin') {
      const { stdout } = await promisify(execFile)('/usr/sbin/ioreg', [
        '-rd1',
        '-c',
        'IOPlatformExpertDevice',
      ])
      const machine = /"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"/.exec(stdout)?.[1]
      // A machine ID alone cannot tell cloned VMs apart, so the scope also
      // names the boot session, in the same format as the native CLI. A marker
      // in the earlier machine-only format never compares equal to it.
      const { stdout: session } = await promisify(execFile)('/usr/sbin/sysctl', [
        '-n',
        'kern.bootsessionuuid',
      ])
      const boot = session.trim().toLowerCase()
      if (machine?.length === 36 && /^[0-9a-f-]{36}$/.test(boot)) {
        return `darwin:${machine.toLowerCase()}:${boot}`
      }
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

/** Comparable Linux runtime identity; an empty machine marks a legacy scope. */
interface LinuxOwnerScope {
  readonly machine: string
  readonly namespace: string
  readonly boot: string
}

/** Decode both the machine-aware scope and the legacy boot-only scope. */
function parseLinuxOwnerScope(scope: string): LinuxOwnerScope | undefined {
  const current = scope.split('|')
  if (
    current.length === 4 &&
    current[0] === 'linux' &&
    current[1] !== undefined &&
    current[2] !== undefined &&
    current[3] !== undefined
  ) {
    return { machine: current[1], namespace: current[2], boot: current[3] }
  }
  const legacy = /^linux:(pid:\[[^\]]+\]):(.+)$/.exec(scope)
  if (legacy?.[1] !== undefined && legacy[2] !== undefined) {
    return { machine: '', namespace: legacy[1], boot: legacy[2] }
  }
  return undefined
}

/**
 * Pin locale-sensitive process identity output to one cross-client representation.
 *
 * @internal
 */
export function canonicalProcessIdentityEnvironment(
  environment: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  return { ...environment, TZ: 'UTC', LC_ALL: 'C' }
}

/** Identify a process incarnation so PID reuse cannot impersonate an owner. */
async function processIdentity(pid: number): Promise<string> {
  try {
    if (process.platform === 'linux') {
      const stat = await fs.readFile(`/proc/${String(pid)}/stat`, 'utf8')
      const afterName = stat
        .slice(stat.lastIndexOf(')') + 1)
        .trim()
        .split(/\s+/)
      return afterName[19] ?? ''
    }
    if (process.platform === 'darwin') {
      const { stdout } = await promisify(execFile)(
        '/bin/ps',
        ['-o', 'lstart=', '-p', String(pid)],
        { env: canonicalProcessIdentityEnvironment() },
      )
      return stdout.trim()
    }
  } catch {
    // A missing process is confirmed below with the platform liveness probe.
  }
  return ''
}

/**
 * An exited process stays visible to signal zero until its parent reaps it.
 * Its PID cannot be reused before then, so a defunct PID never names a live owner.
 */
async function processIsDefunct(pid: number): Promise<boolean> {
  try {
    if (process.platform === 'linux') {
      const stat = await fs.readFile(`/proc/${String(pid)}/stat`, 'utf8')
      const state = stat
        .slice(stat.lastIndexOf(')') + 1)
        .trim()
        .charAt(0)
      return state === 'Z' || state === 'X'
    }
    if (process.platform === 'darwin') {
      const { stdout } = await promisify(execFile)('/bin/ps', ['-o', 'stat=', '-p', String(pid)], {
        env: canonicalProcessIdentityEnvironment(),
      })
      return stdout.trim().startsWith('Z')
    }
  } catch {
    // An unreadable or missing process is judged by identity and liveness below.
  }
  return false
}

/**
 * Reclaim only a provably dead process incarnation in this PID namespace and
 * boot. A matching machine ID is not proof of anything: cloned VMs and baked
 * container images share one, so an owner from another boot or namespace is
 * never reclaimed automatically.
 */
async function ownerCanBeReclaimed(
  pid: number,
  ownerScope: string,
  ownerIdentity: string,
  scope: string,
): Promise<boolean> {
  const ownerLinux = parseLinuxOwnerScope(ownerScope)
  const localLinux = parseLinuxOwnerScope(scope)
  const sameRuntime =
    ownerScope === scope ||
    (ownerLinux !== undefined &&
      ownerLinux.namespace === localLinux?.namespace &&
      ownerLinux.boot === localLinux.boot)
  if (sameRuntime) {
    if (await processIsDefunct(pid)) return true
    const currentIdentity = await processIdentity(pid)
    if (ownerIdentity !== '' && currentIdentity !== '' && ownerIdentity !== currentIdentity)
      return true
    return currentIdentity === '' && ownerHasExited(pid)
  }
  return false
}

/** Only lock metadata is sent to the helper. The parent always writes vault data. */
const relativeFilesystemWorker = `
const { constants, promises: fs, readFileSync } = require('node:fs');
const [operation, args] = JSON.parse(readFileSync(0, 'utf8'));
const methods = {
  mkdtemp: fs.mkdtemp,
  chmod: fs.chmod,
  writeMarker: (path, scope) => fs.writeFile(path, scope, { flag: 'wx', mode: 0o600 }),
  rename: fs.rename,
  readDirectory: async (path) => (await fs.lstat(path)).isDirectory() ? fs.readdir(path) : ['occupied'],
  readMarker: async (path, limit) => {
    const file = await fs.open(
      path,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    try {
      if (!(await file.stat()).isFile()) {
        throw Object.assign(new Error('Lock marker is not a regular file'), { code: 'EINVAL' });
      }
      const buffer = Buffer.alloc(limit);
      const { bytesRead } = await file.read(buffer, 0, limit, 0);
      return buffer.subarray(0, bytesRead).toString('utf8');
    } finally {
      await file.close();
    }
  },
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
      {
        cwd: dir,
        // The worker has its own cwd and a fixed stdout protocol. Application
        // startup hooks are evaluated in the embedding process's context.
        env: { ...process.env, NODE_OPTIONS: '', VAULTKEEPER_PASSPHRASE: undefined },
      },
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
            reject(new PublicationLockFilesystemError(reply.message, reply.code))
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

/** Keep the shared lock in the vault, using relative I/O only on actual path overflow. */
async function lockFilesystem(dir: string) {
  const canonical = await fs.realpath(dir)
  const call = (operation: LockOperation, ...args: (string | number)[]): Promise<unknown> =>
    relativeLockOperation(canonical, operation, ...args)
  const full = (path: string): string => join(canonical, path)

  // An operation must pass the embedding process's filesystem access checks
  // before it can use the worker to handle the kernel's pathname limit.
  async function withRelativeFallback<T>(
    absolute: () => Promise<T>,
    relative: () => Promise<T>,
  ): Promise<T> {
    try {
      return await absolute()
    } catch (error) {
      if (process.platform === 'win32' || !codeIs(error, 'ENAMETOOLONG')) throw error
      return relative()
    }
  }

  /** File mutations have no result to decode from the worker. */
  function mutate(
    absolute: () => Promise<void>,
    operation: LockOperation,
    ...args: (string | number)[]
  ): Promise<void> {
    return withRelativeFallback(absolute, async () => {
      await call(operation, ...args)
    })
  }

  return {
    directory: canonical,
    makeStage(): Promise<string> {
      return withRelativeFallback(
        async () => basename(await fs.mkdtemp(full('.vkt-'))),
        async () => {
          const value = await call('mkdtemp', '.vkt-')
          if (typeof value === 'string') return value
          throw new TypeError('Invalid publication stage name')
        },
      )
    },
    chmod(path: string, mode: number): Promise<void> {
      return mutate(() => fs.chmod(full(path), mode), 'chmod', path, mode)
    },
    writeMarker(path: string, scope: string): Promise<void> {
      return mutate(
        async () => {
          const marker = await fs.open(full(path), 'wx', 0o600)
          try {
            await marker.writeFile(scope)
          } finally {
            await marker.close()
          }
        },
        'writeMarker',
        path,
        scope,
      )
    },
    rename(from: string, to: string): Promise<void> {
      return mutate(() => fs.rename(full(from), full(to)), 'rename', from, to)
    },
    readDirectory(path: string): Promise<string[]> {
      return withRelativeFallback(
        async () => {
          const entry = await fs.lstat(full(path))
          return entry.isDirectory() ? fs.readdir(full(path)) : ['occupied']
        },
        async () => {
          const value = await call('readDirectory', path)
          if (Array.isArray(value) && value.every((entry: unknown) => typeof entry === 'string'))
            return value
          throw new TypeError('Invalid publication lock entries')
        },
      )
    },
    readMarker(path: string): Promise<string> {
      return withRelativeFallback(
        () => readBoundedMarker(full(path)),
        async () => {
          const value = await call('readMarker', path, MARKER_READ_LIMIT)
          if (typeof value === 'string') return value
          throw new TypeError('Invalid publication lock marker')
        },
      )
    },
    unlink(path: string): Promise<void> {
      return mutate(() => fs.unlink(full(path)), 'unlink', path)
    },
    rmdir(path: string): Promise<void> {
      return mutate(() => fs.rmdir(full(path)), 'rmdir', path)
    },
  }
}

type LockFilesystem = Awaited<ReturnType<typeof lockFilesystem>>

/**
 * Read at most `MARKER_READ_LIMIT` bytes from a regular file, without following
 * a planted symlink or blocking on a planted FIFO.
 */
async function readBoundedMarker(path: string): Promise<string> {
  // Windows has neither flag; the marker's lock directory is owner-only there.
  const flags = process.platform === 'win32' ? 0 : fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK
  const file = await fs.open(path, fsConstants.O_RDONLY | flags)
  try {
    if (!(await file.stat()).isFile()) {
      throw new PublicationLockFilesystemError('Lock marker is not a regular file', 'EINVAL')
    }
    const buffer = Buffer.alloc(MARKER_READ_LIMIT)
    const { bytesRead } = await file.read(buffer, 0, MARKER_READ_LIMIT, 0)
    return buffer.subarray(0, bytesRead).toString('utf8')
  } finally {
    await file.close()
  }
}

const OWNER_NAME = /^[A-Za-z0-9_-]{16}$/

/** Parse a marker's PID and scope lines. */
function parseMarker(
  details: string,
): { pid: number; scope: string; identity: string } | undefined {
  const [pidText, scope, identity = ''] = details.split('\n')
  const pid = Number(pidText)
  if (scope === undefined || !Number.isInteger(pid) || pid <= 0 || pid > 0x7fffffff)
    return undefined
  return { pid, scope, identity }
}

/** Best-effort description of whoever holds `.vkl`, for the timeout message. */
async function describeLockOwner(
  files: LockFilesystem,
  lock: string,
): Promise<LockOwnerDescription> {
  try {
    const entries = await files.readDirectory(lock)
    if (entries.length === 0) return { summary: 'an empty lock directory' }
    if (entries.length !== 1)
      return { summary: `a lock directory with ${String(entries.length)} entries` }
    const owner = entries[0]
    if (owner === undefined || !OWNER_NAME.test(owner)) {
      return { summary: 'an entry vaultkeeper did not create' }
    }
    const details = await files.readMarker(join(lock, owner)).catch(() => undefined)
    const marker = details === undefined ? undefined : parseMarker(details)
    if (marker === undefined) return { summary: 'an unreadable owner marker' }
    return { summary: '', pid: marker.pid, scope: marker.scope }
  } catch (error) {
    if (codeIs(error, 'ENOENT')) return { summary: 'an owner that has just released it' }
    return { summary: 'an owner that could not be inspected' }
  }
}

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
    if (!OWNER_NAME.test(owner)) return
    // A marker that cannot be read (gone, a planted symlink, unreadable) never
    // proves its owner dead. A stuck lock surfaces as the typed timeout error.
    let details: string
    try {
      details = await files.readMarker(join(lock, owner))
    } catch {
      return
    }
    const marker = parseMarker(details)
    if (
      marker !== undefined &&
      (await ownerCanBeReclaimed(marker.pid, marker.scope, marker.identity, scope))
    ) {
      await removeOwnedLock(files, lock, owner)
    }
  } catch (error) {
    if (!codeIs(error, 'ENOENT')) throw error
  }
}

/**
 * Install a complete nonempty directory, which a competing rename cannot replace.
 *
 * Publishers use it until the private stage no longer names the destination.
 * A checked reader that observes a second name can wait for publication to settle.
 *
 * @internal
 */
export async function withPublicationLock<T>(
  dir: string,
  publish: () => Promise<T>,
  waitBudgetMs: number = LOCK_WAIT_BUDGET_MS,
): Promise<T> {
  const held = await acquirePublicationLock(dir, waitBudgetMs, '.vkl')
  try {
    return await publish()
  } finally {
    await held()
  }
}

/** Hold a non-expiring owner marker until release. The file store uses a
 * distinct name because its transaction can publish keys under `.vkl`.
 * @internal
 */
export async function acquirePublicationLock(
  dir: string,
  waitBudgetMs: number,
  lock: '.vkl' | '.vkg',
): Promise<() => Promise<void>> {
  const files = await lockFilesystem(dir)
  const scope = await localOwnerScope()
  const stage = await files.makeStage()
  const owner = randomBytes(12).toString('base64url')
  try {
    if (platform() !== 'win32') await files.chmod(stage, 0o700)
    const marker = join(stage, owner)
    const identity = await processIdentity(process.pid)
    await files.writeMarker(marker, `${String(process.pid)}\n${scope}\n${identity}`)
    if (platform() !== 'win32') await files.chmod(marker, 0o600)
    let started = performance.now()
    let holder: string | undefined
    for (let attempt = 0; ; attempt++) {
      try {
        await files.rename(stage, lock)
        return async () => {
          await files.unlink(join(lock, owner))
          // An empty directory can be reclaimed if its removal fails.
          await files.rmdir(lock).catch((error: unknown) => {
            // A successor may already have installed its nonempty lock.
            if (!codeIs(error, 'ENOENT', 'ENOTEMPTY', 'EEXIST')) throw error
          })
        }
      } catch (error) {
        // ENOTDIR: a non-directory entry occupies the lock name.
        const occupied =
          codeIs(error, 'EEXIST', 'ENOTEMPTY', 'ENOTDIR') ||
          (process.platform === 'win32' && codeIs(error, 'EACCES', 'EPERM'))
        if (!occupied) throw error
        await reclaimLock(files, lock, scope)
        // A different owner shows the queue is progressing; charge each
        // holder its own budget rather than the time spent behind others.
        if (lock === '.vkg' && waitBudgetMs > 0) {
          const entries = await files.readDirectory(lock).catch(() => [])
          const current = entries.length === 1 ? entries[0] : undefined
          if (current !== undefined && current !== holder) {
            holder = current
            started = performance.now()
          }
        }
        const waited = Math.floor(performance.now() - started)
        // A try-lock retries once after inspecting a possibly abandoned owner.
        if (waitBudgetMs === 0 && attempt === 0) continue
        if (waited >= waitBudgetMs) {
          throw new PublicationLockTimeoutError(
            join(files.directory, lock),
            files.directory,
            waited,
            await describeLockOwner(files, lock),
          )
        }
        await setTimeout(retryPauseMs(attempt))
      }
    }
  } catch (error) {
    await removeOwnedLock(files, stage, owner)
    throw error
  }
}
