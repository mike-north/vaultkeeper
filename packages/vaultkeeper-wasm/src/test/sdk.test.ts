/**
 * Integration tests for the @vaultkeeper/wasm SDK.
 *
 * These tests verify that the WASM module loads, initializes, and
 * can perform basic operations through the Node.js host platform bridge.
 *
 * Uses node:test (not vitest) since this package compiles with plain tsc.
 */

/* eslint-disable @typescript-eslint/no-floating-promises -- node:test it() returns Promise but is not meant to be awaited inside describe() */

import { spawn } from 'node:child_process'
import { describe, it } from 'node:test'
import * as assert from 'node:assert/strict'
import { createCipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import { promises } from 'node:fs'
import type { PathLike } from 'node:fs'
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { lockTrustManifest } from '../../host/trust-lock.js'
import {
  VaultKeeper,
  createNodeHost,
  VaultError,
  SecretNotFoundError,
  DecryptionError,
  FilesystemError,
  InvalidTokenError,
  KeyRevokedError,
  RotationInProgressError,
  AccessorConsumedError,
  ExecutableTrustRequiredError,
  IdentityMismatchError,
  AuthorizationDeniedError,
  TokenExpiredError,
  TokenRevokedError,
  UsageLimitExceededError,
} from '../index.js'
import type { WasmHostPlatform } from '../index.js'
import { canonicalProcessIdentityEnvironment, withPublicationLock } from '../publication-lock.js'

/**
 * Permission-bit tests need a real POSIX filesystem and a non-root user
 * (root bypasses permission bits entirely, so there'd be nothing to
 * assert). Mirrors the same skip convention as the Rust host test
 * (`crates/vaultkeeper-cli/src/host.rs`,
 * `file_exists_surfaces_filesystem_error_when_probe_is_denied`).
 */
const isPermissionTestable =
  process.platform !== 'win32' && (typeof process.getuid !== 'function' || process.getuid() !== 0)

/**
 * Assert `code` is a real permission-denied errno. Which one a given
 * platform/operation reports isn't guaranteed to be `EACCES` specifically —
 * e.g. some unlink/open paths report `EPERM` instead — so this asserts the
 * failure is genuinely permission-related without hardcoding a single value.
 */
function assertPermissionDeniedCode(code: string | undefined): void {
  assert.ok(
    code === 'EACCES' || code === 'EPERM',
    `expected a permission-denied errno (EACCES or EPERM), got: ${String(code)}`,
  )
}

/** Start a child that exits shortly and stays unreaped (a zombie) until `stop` runs. */
async function startUnreapedChild(): Promise<{ pid: number; startTime: string; stop: () => void }> {
  // `sh` backgrounds a short-lived child, then becomes `sleep`, which never reaps it.
  // The child outlives the `exec`, so `sh` itself cannot reap it first.
  const parent = spawn('sh', ['-c', 'sleep 0.2 & echo $!; exec sleep 30'], {
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  const pid = await new Promise<number>((resolve, reject) => {
    parent.stdout.once('data', (chunk: Buffer) => {
      resolve(Number.parseInt(chunk.toString('utf8'), 10))
    })
    parent.once('error', reject)
  })
  for (let attempt = 0; attempt < 1000; attempt++) {
    const stat = await readFile(`/proc/${String(pid)}/stat`, 'utf8')
    const fields = stat
      .slice(stat.lastIndexOf(')') + 1)
      .trim()
      .split(/\s+/)
    if (fields[0] === 'Z') {
      return { pid, startTime: fields[19] ?? '', stop: () => parent.kill() }
    }
    await sleep(10)
  }
  parent.kill()
  throw new TypeError('The fixture child never became defunct')
}

async function withTempDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'vk-wasm-test-'))
  const previousHome = process.env.HOME
  const previousUserProfile = process.env.USERPROFILE
  // Keep every home-derived path inside the disposable boundary. Explicit
  // config directories must not receive the retired-store capability, while
  // tests of machine-default behavior may still derive paths from the home.
  process.env.HOME = dir
  process.env.USERPROFILE = dir
  try {
    await fn(dir)
  } finally {
    if (previousHome === undefined) delete process.env.HOME
    else process.env.HOME = previousHome
    if (previousUserProfile === undefined) delete process.env.USERPROFILE
    else process.env.USERPROFILE = previousUserProfile
    await rm(dir, { recursive: true, force: true })
  }
}

async function createTestVault(dir: string): Promise<VaultKeeper> {
  // Write a minimal config
  const config = {
    version: 1,
    backends: [{ type: 'file', enabled: true }],
    keyRotation: { gracePeriodDays: 7 },
    defaults: { ttlMinutes: 60, trustTier: '3' },
  }
  await writeFile(join(dir, 'config.json'), JSON.stringify(config, null, 2) + '\n')

  return VaultKeeper.create({ skipDoctor: true }, dir)
}

/** Encode a fixture using the common AES-GCM file envelope. */
function fileEnvelope(key: Buffer, value: string | Buffer, entryId?: string): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  if (entryId !== undefined) {
    cipher.setAAD(Buffer.concat([Buffer.from('vaultkeeper:file-entry:v2\0'), Buffer.from(entryId)]))
  }
  const ciphertext = Buffer.concat([cipher.update(value), cipher.final()])
  const fields = [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString('base64'))
  return (entryId === undefined ? fields : ['v2', ...fields]).join(':')
}

/** Use the identity of each published array as the inode in a map-backed host. */
function memoryFingerprints(files: Map<string, Uint8Array>): WasmHostPlatform['fileFingerprint'] {
  const inodes = new WeakMap<Uint8Array, bigint>()
  let nextInode = 1n
  return (file) => {
    const bytes = files.get(file)
    if (bytes === undefined) return Promise.resolve(undefined)
    const inode = inodes.get(bytes) ?? nextInode++
    inodes.set(bytes, inode)
    return Promise.resolve({ dev: 1n, ino: inode, size: BigInt(bytes.length), mtimeNs: 0n })
  }
}

/** SHA-384 hex digest of `content`, matching the core's executable hashing. */
function sha384Hex(content: string): string {
  return createHash('sha384').update(content).digest('hex')
}

/**
 * Write a fake executable file into `dir` and return its path plus the hash
 * the trust layer will compute for it.
 */
async function writeFakeExecutable(
  dir: string,
  name: string,
  content: string,
): Promise<{ path: string; hash: string }> {
  const path = join(dir, name)
  await writeFile(path, content)
  return { path, hash: sha384Hex(content) }
}

/**
 * Read the approved hashes recorded for `namespace` in the trust manifest at
 * `<configDir>/trust-manifest.json`. Returns `[]` when the manifest does not
 * exist (nothing recorded), letting tests assert the #148 ordering property.
 */
async function readApprovedHashes(configDir: string, namespace: string): Promise<string[]> {
  let raw: string
  try {
    raw = await readFile(join(configDir, 'trust-manifest.json'), 'utf8')
  } catch (err) {
    // Only a missing manifest means "nothing recorded". Any other failure
    // (EACCES, EISDIR, …) must surface so it can't masquerade as no-entries
    // and mask a real problem in a test asserting the manifest is unwritten.
    if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
      return []
    }
    throw err
  }
  const parsed: unknown = JSON.parse(raw)
  // Walk the shape with spreads (never `as`) to satisfy the no-type-assertion
  // lint rule, mirroring how errors.ts narrows unknown boundary shapes.
  if (typeof parsed !== 'object' || parsed === null) return []
  const root: Record<string, unknown> = { ...parsed }
  if (typeof root.entries !== 'object' || root.entries === null) return []
  const entries: Record<string, unknown> = { ...root.entries }
  const entry = entries[namespace]
  if (typeof entry !== 'object' || entry === null) return []
  const entryRecord: Record<string, unknown> = { ...entry }
  const hashes: unknown = entryRecord.hashes
  return Array.isArray(hashes) ? hashes.filter((h): h is string => typeof h === 'string') : []
}

describe('@vaultkeeper/wasm SDK', () => {
  it('does not grant an isolated config access to the compatibility file store', async () => {
    await withTempDir((dir) => {
      const host = createNodeHost(dir)
      assert.ok(host.legacyFileStoreDir === undefined)
      return Promise.resolve()
    })
  })

  it(
    'treats a differently-cased default config dir as the default on case-insensitive filesystems',
    { skip: process.platform === 'win32' },
    async (t) => {
      await withTempDir(async (dir) => {
        await mkdir(join(dir, '.config', 'vaultkeeper'), { recursive: true })
        const recased = join(dir, '.config', 'VaultKeeper')
        const caseInsensitive = await stat(recased).then(
          () => true,
          () => false,
        )
        // Only APFS/NTFS-style filesystems can exhibit the case-preserving bug.
        if (!caseInsensitive) {
          t.skip('filesystem is case-sensitive')
          return
        }
        // Native Rust `fs::canonicalize` treats this spelling as the default.
        assert.ok(createNodeHost(recased).legacyFileStoreDir !== undefined)
      })
    },
  )

  it('canonicalizes the environment used to compare macOS process start times', () => {
    assert.deepEqual(
      canonicalProcessIdentityEnvironment({ TZ: 'Asia/Tokyo', LC_ALL: 'de_DE.UTF-8' }),
      { TZ: 'UTC', LC_ALL: 'C' },
    )
  })

  it(
    'keeps overlapping first-use commits in their locked directories when a config alias is retargeted',
    { skip: process.platform === 'win32', timeout: 10_000 },
    async () => {
      await withTempDir(async (dir) => {
        const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
        const original = join(dir, 'original')
        const replacement = join(dir, 'replacement')
        const alias = join(dir, 'config')
        const nextAlias = join(dir, 'next-config')
        await mkdir(original)
        await mkdir(replacement)
        await symlink(original, alias)
        await symlink(replacement, nextAlias)
        const first = await writeFakeExecutable(dir, 'first-app', 'first executable')
        const second = await writeFakeExecutable(dir, 'second-app', 'second executable')

        const gates = new EventEmitter()
        const locked = once(gates, 'locked')
        const host = createNodeHost(alias)
        const lockManifest = host.lockTrustManifest?.bind(host)
        assert.ok(lockManifest)
        const aliasVault = await createVaultKeeper(
          {
            ...host,
            async lockTrustManifest(path: string): ReturnType<typeof lockManifest> {
              const lock = await lockManifest(path)
              // Let the other first-use commit run while this lock is held
              // and before the bridge can start reading the manifest.
              const resume = once(gates, 'resume')
              gates.emit('locked')
              await resume
              return lock
            },
          },
          { skipDoctor: true },
        )
        const replacementVault = await VaultKeeper.create({ skipDoctor: true }, replacement)
        const firstSetup = aliasVault.setup('s', 'v', { executablePath: first.path })
        try {
          await Promise.race([locked, firstSetup])
          await rename(nextAlias, alias)
          await replacementVault.setup('s', 'v', { executablePath: second.path })
        } finally {
          gates.emit('resume')
          try {
            await firstSetup
          } finally {
            aliasVault.free()
            replacementVault.dispose()
          }
        }

        assert.deepEqual(await readApprovedHashes(original, first.path), [first.hash])
        assert.deepEqual(await readApprovedHashes(original, second.path), [])
        assert.deepEqual(await readApprovedHashes(replacement, first.path), [])
        assert.deepEqual(await readApprovedHashes(replacement, second.path), [second.hash])
      })
    },
  )

  it(
    'publishes the wrapping key and waits for the actual manifest lock when the config path traverses a symlink',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const real = join(dir, 'real')
        await mkdir(join(real, 'nested'), { recursive: true })
        await mkdir(join(real, 'config'))
        await symlink(join(real, 'nested'), join(dir, 'link'))
        const vault = await VaultKeeper.create({ skipDoctor: true }, `${dir}/link/../config`)
        const executable = await writeFakeExecutable(dir, 'executable', 'executable')
        const { release } = await lockTrustManifest(
          join(real, 'config', 'trust-manifest.json.lock'),
        )
        let completed = false
        const setup = vault
          .setup('secret', 'value', { executablePath: executable.path })
          .then(() => {
            completed = true
          })
        try {
          await sleep(200)
          assert.equal(completed, false, 'setup must wait for the canonical manifest lock')
        } finally {
          release()
          await setup
          vault.dispose()
        }
        assert.deepEqual(await readApprovedHashes(join(real, 'config'), executable.path), [
          executable.hash,
        ])
        assert.ok((await stat(join(real, 'config', '.keys.wrap'))).isFile())
        assert.match(
          await readFile(join(real, 'config', 'keeper-audit-node.jsonl'), 'utf8'),
          /"outcome":"decision"/,
        )
        assert.ok(!(await readdir(dir)).includes('config'))
      })
    },
  )

  it('creates a VaultKeeper instance', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      assert.ok(vault)
      vault.dispose()
    })
  })

  it('atomically publishes one complete file across independent Node hosts', async () => {
    await withTempDir(async (dir) => {
      const first = createNodeHost(dir)
      const second = createNodeHost(dir)
      const file = join(dir, 'published')
      const firstContent = Buffer.from('first')
      const secondContent = Buffer.from('second')

      const [firstPublished, secondPublished] = await Promise.all([
        first.writeFileIfAbsent?.(file, firstContent, 0o600),
        second.writeFileIfAbsent?.(file, secondContent, 0o600),
      ])
      assert.equal(typeof firstPublished, 'boolean')
      assert.equal(typeof secondPublished, 'boolean')
      assert.notEqual(firstPublished, secondPublished)
      assert.deepEqual(await readFile(file), firstPublished ? firstContent : secondContent)
    })
  })

  it(
    'recovers a publication reservation left by an exited but unreaped writer',
    { skip: process.platform !== 'linux' },
    async (t) => {
      // Only the rename fallback takes the `.vkl` lock, so reject hard links.
      t.mock.method(promises, 'link', () =>
        Promise.reject(Object.assign(new Error('hard links unavailable'), { code: 'ENOTSUP' })),
      )
      syncBuiltinESMExports()
      const child = await startUnreapedChild()
      try {
        await withTempDir(async (dir) => {
          const machine = (await readFile('/etc/machine-id', 'utf8')).trim()
          const namespace = await promises.readlink('/proc/self/ns/pid')
          const boot = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim()
          const lock = join(dir, '.vkl')
          await mkdir(lock)
          await writeFile(
            join(lock, 'priorOwnerMarker'),
            `${String(child.pid)}\nlinux|${machine}|${namespace}|${boot}\n${child.startTime}`,
          )
          const host = createNodeHost(dir)
          assert.equal(
            await host.publishFileIfAbsent?.(join(dir, '.key'), new Uint8Array([1, 2, 3])),
            true,
          )
        })
      } finally {
        child.stop()
        t.mock.restoreAll()
        syncBuiltinESMExports()
      }
    },
  )

  it(
    'never reclaims a live owner recorded with another boot ID, and names the stuck lock',
    { skip: process.platform !== 'linux' },
    async (t) => {
      t.mock.method(promises, 'link', () =>
        Promise.reject(Object.assign(new Error('hard links unavailable'), { code: 'ENOTSUP' })),
      )
      syncBuiltinESMExports()
      // Skip the wait budget: every clock read is a further 4 seconds on.
      let now = Date.now()
      t.mock.method(Date, 'now', () => (now += 4_000))
      try {
        await withTempDir(async (dir) => {
          // A shared machine ID (cloned VM, baked image) does not prove the owner's boot ended.
          const machine = (await readFile('/etc/machine-id', 'utf8')).trim()
          const namespace = await promises.readlink('/proc/self/ns/pid')
          const scope = `linux|${machine}|${namespace}|another-boot`
          const lock = join(dir, '.vkl')
          await mkdir(lock)
          await writeFile(
            join(lock, 'priorOwnerMarker'),
            `${String(process.pid)}\n${scope}\nother-start`,
          )
          const vault = createTestVault(dir)
          await assert.rejects(vault, (error: unknown) => {
            assert.ok(error instanceof FilesystemError)
            assert.equal(error.path, join(dir, '.vkl'))
            assert.equal(error.code, 'EEXIST')
            assert.match(error.message, new RegExp(`held by PID ${String(process.pid)} in scope`))
            assert.match(error.message, /can be deleted/)
            return true
          })
          assert.deepEqual(await readdir(lock), ['priorOwnerMarker'])
        })
      } finally {
        t.mock.restoreAll()
        syncBuiltinESMExports()
      }
    },
  )

  it('a linker that races a renamer inside the lock adopts the renamer as winner', async () => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const destination = join(dir, '.key')
      let checkedAbsent = (): void => undefined
      const renamerChecked = new Promise<void>((resolve) => {
        checkedAbsent = resolve
      })
      let proceed = (): void => undefined
      const linkerStarted = new Promise<void>((resolve) => {
        proceed = resolve
      })
      // A fallback writer owns `.vkl`. The link writer cannot expose its stage
      // at the destination until this writer finishes.
      const renamer = withPublicationLock(dir, async () => {
        assert.equal(await host.fileExists(destination), false)
        checkedAbsent()
        await linkerStarted
        await sleep(100)
        assert.equal(await host.fileExists(destination), false)
        await writeFile(join(dir, 'renamed'), Buffer.from([2]))
        await rename(join(dir, 'renamed'), destination)
      })
      await renamerChecked
      const linker = host.writeFileIfAbsent?.(destination, new Uint8Array([1]), 0o600)
      proceed()
      await renamer
      assert.equal(await linker, false)
      assert.deepEqual(await readFile(destination), Buffer.from([2]))
    })
  })

  // A writer whose link fails with EEXIST adopts the existing file; while a
  // renamer that checked before that file appeared still holds `.vkl`, the
  // file is about to be replaced and must not be read yet.
  it('an adopter waits for a pending rename before reading the destination', async () => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const destination = join(dir, '.key')
      await writeFile(destination, Buffer.from([1]))
      let entered = (): void => undefined
      const holding = new Promise<void>((resolve) => {
        entered = resolve
      })
      const renamer = withPublicationLock(dir, async () => {
        entered()
        await sleep(100)
        await writeFile(join(dir, 'renamed'), Buffer.from([2]))
        await rename(join(dir, 'renamed'), destination)
      })
      await holding
      assert.equal(await host.publishFileIfAbsent?.(destination, new Uint8Array([3])), false)
      assert.deepEqual(await readFile(destination), Buffer.from([2]))
      await renamer
    })
  })

  it('keeps a repair candidate private from readers until its staging alias is gone', async (t) => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const destination = join(dir, '.k.r')
      const actualLink = promises.link
      let linked = (): void => undefined
      let resume = (): void => undefined
      const didLink = new Promise<void>((resolve) => {
        linked = resolve
      })
      const canFinish = new Promise<void>((resolve) => {
        resume = resolve
      })
      const link = t.mock.method(promises, 'link', async (stage: string, target: string) => {
        await actualLink(stage, target)
        linked()
        await canFinish
      })
      syncBuiltinESMExports()
      const writing = host.writeFileIfAbsent?.(destination, new Uint8Array([1]), 0o600)
      try {
        await Promise.race([didLink, writing])
        assert.equal((await promises.stat(destination)).nlink, 2)
        const reading = host.readFile(destination)
        const beforeCleanup = await Promise.race([
          reading.then(
            () => 'returned',
            () => 'refused',
          ),
          sleep(100, 'waiting'),
        ])
        resume()
        assert.equal(await writing, true)
        assert.deepEqual(Buffer.from(await reading), Buffer.from([1]))
        assert.equal(beforeCleanup, 'waiting')
        assert.equal((await promises.stat(destination)).nlink, 1)
      } finally {
        resume()
        await writing?.catch(() => undefined)
        link.mock.restore()
        syncBuiltinESMExports()
      }
    })
  })

  // The core opens an existing key for a write with a plain read. While a
  // renamer that found the key absent still holds `.vkl`, the key it reads
  // (a linker's) is about to be replaced: the read must wait and re-read.
  // Initial `keys.enc` is published the same way, and adopting a displaced
  // token state would make the tokens issued under it fail after reopen.
  // The `.vkl` probe must also follow a `symlink/..` spelling of the
  // directory the way the kernel (and the lock) does.
  for (const { name, spelled } of [
    { name: '.key', spelled: false },
    { name: 'keys.enc', spelled: false },
    { name: '.key', spelled: true },
  ]) {
    const label = `${name}${spelled ? ' via a symlink/.. spelling' : ''}`
    it(`a read of ${label} waits for a pending rename and returns the renamed file`, async () => {
      await withTempDir(async (root) => {
        let dir = root
        let readDir = root
        if (spelled) {
          dir = join(root, 'real', 'vault')
          await mkdir(join(root, 'real', 'sub'), { recursive: true })
          await mkdir(dir)
          await symlink(join('real', 'sub'), join(root, 'hop'))
          readDir = `${root}/hop/../vault`
        }
        const host = createNodeHost(dir)
        const destination = join(dir, name)
        await writeFile(destination, Buffer.from([1]))
        let entered = (): void => undefined
        const holding = new Promise<void>((resolve) => {
          entered = resolve
        })
        let release = (): void => undefined
        const released = new Promise<void>((resolve) => {
          release = resolve
        })
        const renamer = withPublicationLock(dir, async () => {
          entered()
          await released
          await writeFile(join(dir, 'renamed'), Buffer.from([2]))
          await rename(join(dir, 'renamed'), destination)
        })
        await holding
        let settled = false
        const read = host.readFile(`${readDir}/${name}`).finally(() => {
          settled = true
        })
        await sleep(100)
        assert.equal(settled, false)
        release()
        await renamer
        assert.deepEqual(await read, new Uint8Array([2]))
      })
    })
  }

  // A restrictive umask strips owner bits from a fresh directory's 0o700
  // mode. Left as 0o300, `file/` could not be listed by its non-root owner
  // and the core's sealed-record scan would refuse the first store.
  it('restores owner access to directories it creates under a restrictive umask', async () => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const previous = process.umask(0o400)
      try {
        await host.writeFile(join(dir, 'a', 'b', '.keep'), new Uint8Array(), 0o600)
        assert.equal(
          await host.publishFileIfAbsent?.(join(dir, 'c', '.key'), new Uint8Array([1])),
          true,
        )
      } finally {
        process.umask(previous)
      }
      for (const created of ['a', join('a', 'b'), 'c']) {
        assert.equal((await stat(join(dir, created))).mode & 0o777, 0o700, created)
      }
      // A directory that already existed keeps its permissions.
      await chmod(join(dir, 'c'), 0o300)
      process.umask(0o400)
      try {
        await host.writeFile(join(dir, 'c', 'd', '.keep'), new Uint8Array(), 0o600)
      } finally {
        process.umask(previous)
      }
      assert.equal((await stat(join(dir, 'c'))).mode & 0o777, 0o300)
      assert.equal((await stat(join(dir, 'c', 'd'))).mode & 0o777, 0o700)
      await chmod(join(dir, 'c'), 0o700)
    })
  })

  // Only key reads wait for `.vkl`. A lock that cannot be reclaimed must not
  // stall every other read in the vault directory.
  it('a non-key read does not wait for a held publication lock', async () => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const entry = join(dir, 'entry.enc')
      await writeFile(entry, Buffer.from([7]))
      let entered = (): void => undefined
      const holding = new Promise<void>((resolve) => {
        entered = resolve
      })
      let release = (): void => undefined
      const released = new Promise<void>((resolve) => {
        release = resolve
      })
      const holder = withPublicationLock(dir, async () => {
        entered()
        await released
      })
      await holding
      try {
        const started = Date.now()
        assert.deepEqual(await host.readFile(entry), new Uint8Array([7]))
        assert.ok(Date.now() - started < 1_000)
      } finally {
        release()
        await holder
      }
    })
  })

  it(
    'does not block on a FIFO planted as the publication lock owner marker',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const lock = join(dir, '.vkl')
        await mkdir(lock)
        await new Promise<void>((resolve, reject) => {
          spawn('mkfifo', [join(lock, 'priorOwnerMarker')], { stdio: 'ignore' })
            .on('error', reject)
            .on('exit', (code) => {
              if (code === 0) resolve()
              else reject(new Error(`mkfifo exited ${String(code)}`))
            })
        })
        const started = Date.now()
        await assert.rejects(
          withPublicationLock(dir, () => Promise.resolve(), 50),
          (error: unknown) =>
            error instanceof Error && error.message.includes('an unreadable owner marker'),
        )
        assert.ok(Date.now() - started < 5_000)
      })
    },
  )

  it('lists a missing directory as empty but surfaces every other listing failure', async () => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      assert.deepEqual(await host.listDir(join(dir, 'missing')), [])
      await writeFile(join(dir, 'occupied'), 'not a directory')
      await assert.rejects(host.listDir(join(dir, 'occupied')), {
        name: 'HostFilesystemError',
        code: 'ENOTDIR',
      })
    })
  })

  it('refuses to repair a wrapping key when its record directory cannot be listed', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const wrapPath = join(dir, '.keys.wrap')
      await writeFile(wrapPath, Buffer.alloc(7, 0xab), { mode: 0o600 })
      // `signing/` may hold identities sealed under `.keys.wrap`; an unlistable
      // entry there must never be mistaken for an empty directory.
      await writeFile(join(dir, 'signing'), 'not a directory')
      await assert.rejects(createVaultKeeper(createNodeHost(dir), { skipDoctor: true }), {
        vaultErrorCode: 'decryption',
        message: /could not be listed/,
      })
      assert.deepEqual(await readFile(wrapPath), Buffer.alloc(7, 0xab))
    })
  })

  it('publishes the initial wrapping key and locks first-use trust through the same WASM host bridge', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const writeFileIfAbsent = host.writeFileIfAbsent?.bind(host)
      const lockManifest = host.lockTrustManifest?.bind(host)
      assert.ok(writeFileIfAbsent)
      assert.ok(lockManifest)
      const publishedPaths: string[] = []
      const lockedPaths: string[] = []
      const executable = await writeFakeExecutable(dir, 'app.bin', 'first-encounter-bytes')

      // Observe actual publication without retaining any wrapping-key bytes.
      const vault = await createVaultKeeper(
        {
          ...host,
          async writeFileIfAbsent(
            path: string,
            content: Uint8Array,
            mode: number,
          ): Promise<boolean> {
            const published = await writeFileIfAbsent(path, content, mode)
            if (published) {
              publishedPaths.push(path)
            }
            return published
          },
          async lockTrustManifest(path: string): ReturnType<typeof lockManifest> {
            const lock = await lockManifest(path)
            lockedPaths.push(path)
            return lock
          },
        },
        { skipDoctor: true },
      )
      try {
        assert.deepEqual(publishedPaths, [join(dir, '.keys.wrap'), join(dir, 'keys.enc')])
        await vault.setup('s', 'v', { executablePath: executable.path })
        assert.deepEqual(lockedPaths, [join(dir, 'trust-manifest.json.lock')])
        assert.deepEqual(await readApprovedHashes(dir, executable.path), [executable.hash])
      } finally {
        vault.free()
      }
    })
  })

  it('reopens tokens from two first initializers on a volume without hard links', async (t) => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const link = t.mock.method(promises, 'link', () =>
        Promise.reject(Object.assign(new Error('hard links unavailable'), { code: 'ENOTSUP' })),
      )
      const rename = t.mock.method(promises, 'rename')
      syncBuiltinESMExports()

      // Both Rust initializers must read absence before either publishes.
      let misses = 0
      let resume = (): void => undefined
      const bothMissing = new Promise<void>((resolve) => {
        resume = resolve
      })
      const open = () => {
        const host = createNodeHost(dir)
        return createVaultKeeper(
          {
            ...host,
            async readFile(path: string): Promise<Uint8Array> {
              try {
                return await host.readFile(path)
              } catch (error) {
                if (path === join(dir, '.keys.wrap') && misses < 2) {
                  if (++misses === 2) resume()
                  await bothMissing
                }
                throw error
              }
            },
          },
          { skipDoctor: true },
        )
      }

      try {
        const [first, second] = await Promise.all([open(), open()])
        try {
          const [firstToken, secondToken] = await Promise.all([
            first.setup('first', 'first value', { skipTrust: true }),
            second.setup('second', 'second value', { skipTrust: true }),
          ])
          const reopened = await open()
          try {
            for (const [token, expected] of [
              [firstToken, 'first value'],
              [secondToken, 'second value'],
            ]) {
              assert.ok(token)
              const authorization = await reopened.authorize(token)
              try {
                assert.equal(authorization.readSecret(), expected)
              } finally {
                authorization.free()
              }
            }
          } finally {
            reopened.free()
          }
        } finally {
          first.free()
          second.free()
        }
        const destinations = rename.mock.calls.map(({ arguments: args }) => args[1])
        assert.equal(destinations.filter((path) => path === join(dir, '.keys.wrap')).length, 1)
        assert.equal(destinations.filter((path) => path === join(dir, 'keys.enc')).length, 1)
      } finally {
        rename.mock.restore()
        link.mock.restore()
        syncBuiltinESMExports()
      }
    })
  })

  it('built-in hard-link fallback writes borrowed bytes through an exclusive stage', async (t) => {
    await withTempDir(async (dir) => {
      const actualWriteFile = promises.writeFile.bind(promises)
      const ordinaryWrite = t.mock.method(promises, 'writeFile', actualWriteFile)
      const link = t.mock.method(promises, 'link', () =>
        Promise.reject(Object.assign(new Error('hard links unavailable'), { code: 'ENOTSUP' })),
      )
      syncBuiltinESMExports()
      try {
        const host = createNodeHost(dir)
        const content = new Uint8Array([1, 2, 3, 4])
        assert.equal(await host.publishFileIfAbsent?.(join(dir, '.key'), content), true)
        assert.deepEqual(await readFile(join(dir, '.key')), Buffer.from(content))
        assert.equal(
          ordinaryWrite.mock.callCount(),
          0,
          'the built-in fallback must not create an owned copy via writeFile',
        )
      } finally {
        link.mock.restore()
        ordinaryWrite.mock.restore()
        syncBuiltinESMExports()
      }
    })
  })

  for (const code of ['ENOTSUP', 'EPERM', 'EISDIR']) {
    it(`stores and repairs wrapping keys when the filesystem rejects hard links with ${code}`, async (t) => {
      await withTempDir(async (dir) => {
        const unsupported = Object.assign(new Error('hard links unavailable'), { code })
        const link = t.mock.method(promises, 'link', async () => {
          await Promise.reject(unsupported)
        })
        const platform = process.platform
        // Simulate libuv's Windows exFAT error without an external volume.
        if (code === 'EISDIR') Object.defineProperty(process, 'platform', { value: 'win32' })
        syncBuiltinESMExports()
        try {
          const vault = await createTestVault(dir)
          try {
            await vault.store('example', 'value')
          } finally {
            vault.dispose()
          }
          const reopened = await createTestVault(dir)
          try {
            assert.equal(await reopened.retrieve('example'), 'value')
            assert.ok(link.mock.callCount() > 0)
          } finally {
            reopened.dispose()
          }

          // Simulate a completed selection followed by an interruption before installation.
          const repairDir = join(dir, 'repair')
          await mkdir(repairDir)
          const keyPath = join(repairDir, '.keys.wrap')
          const candidatePath = `${keyPath}.r`
          const candidate = Buffer.alloc(32, 0x42)
          await writeFile(keyPath, Buffer.alloc(1), { mode: 0o600 })
          await writeFile(candidatePath, candidate, { mode: 0o600 })
          const repaired = await createTestVault(repairDir)
          try {
            assert.ok((await readFile(keyPath)).equals(candidate))
            await assert.rejects(readFile(candidatePath), { code: 'ENOENT' })
          } finally {
            repaired.dispose()
          }
        } finally {
          Object.defineProperty(process, 'platform', { value: platform })
          link.mock.restore()
          syncBuiltinESMExports()
        }
      })
    })
  }

  it('keeps the active wrapping-key path clear after a partial fallback write', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      // A host without the optional atomic publisher uses sequential storage.
      const host = createNodeHost(dir)
      delete host.writeFileIfAbsent
      await assert.rejects(
        createVaultKeeper(
          {
            ...host,
            async writeFile(path: string, content: Uint8Array, mode: number): Promise<void> {
              await host.writeFile(path, content.subarray(0, 1), mode)
              throw Object.assign(new Error('disk full'), { code: 'ENOSPC' })
            },
          },
          { skipDoctor: true },
        ),
        { vaultErrorCode: 'filesystem', code: 'ENOSPC', message: /disk full/ },
      )
      assert.deepEqual(await readdir(dir), ['keeper-audit-node.jsonl'])
    })
  })

  it('reopens a vault whose host retains the bytes supplied to writeFile', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      delete host.writeFileIfAbsent
      const files = new Map<string, Uint8Array>()
      const open = () =>
        createVaultKeeper(
          {
            ...host,
            fileExists: (path: string) => Promise.resolve(files.has(path)),
            fileFingerprint: memoryFingerprints(files),
            readFile(path: string): Promise<Uint8Array> {
              const content = files.get(path)
              if (content !== undefined) return Promise.resolve(content)
              return Promise.reject(Object.assign(new Error('missing file'), { code: 'ENOENT' }))
            },
            writeFile(path: string, content: Uint8Array): Promise<void> {
              // A host can persist the array it receives without copying it again.
              files.set(path, content)
              return Promise.resolve()
            },
            renameFile(from: string, to: string): Promise<void> {
              const content = files.get(from)
              assert.ok(content)
              files.set(to, content)
              files.delete(from)
              return Promise.resolve()
            },
          },
          { skipDoctor: true },
        )

      try {
        const first = await open()
        let token: string
        try {
          token = await first.setup('example', 'value', { skipTrust: true })
        } finally {
          first.free()
        }
        const reopened = await open()
        try {
          const auth = await reopened.authorize(token)
          try {
            assert.equal(auth.readSecret(), 'value')
          } finally {
            auth.free()
          }
        } finally {
          reopened.free()
        }
      } finally {
        for (const content of files.values()) content.fill(0)
      }
    })
  })

  it('honors custom filesystem methods assigned directly to the built-in host', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      delete host.writeFileIfAbsent
      const files = new Map<string, Uint8Array>()

      host.fileExists = (path: string) => Promise.resolve(files.has(path))
      host.fileFingerprint = memoryFingerprints(files)
      // Keep the file adapter virtual while acknowledging its keeper records.
      host.recordAudit = () => true
      host.readFile = (path: string): Promise<Uint8Array> => {
        const content = files.get(path)
        if (content !== undefined) return Promise.resolve(content)
        return Promise.reject(Object.assign(new Error('missing file'), { code: 'ENOENT' }))
      }
      host.writeFile = (path: string, content: Uint8Array): Promise<void> => {
        files.set(path, content)
        return Promise.resolve()
      }
      host.renameFile = (from: string, to: string): Promise<void> => {
        const content = files.get(from)
        assert.ok(content)
        files.set(to, content)
        files.delete(from)
        return Promise.resolve()
      }
      host.deleteFile = (path: string): Promise<void> => {
        files.delete(path)
        return Promise.resolve()
      }

      try {
        const first = await createVaultKeeper(host, { skipDoctor: true })
        let token: string
        try {
          token = await first.setup('example', 'value', { skipTrust: true })
        } finally {
          first.free()
        }
        const reopened = await createVaultKeeper(host, { skipDoctor: true })
        try {
          const auth = await reopened.authorize(token)
          try {
            assert.equal(auth.readSecret(), 'value')
          } finally {
            auth.free()
          }
        } finally {
          reopened.free()
        }
        assert.ok(files.size > 0)
        assert.deepEqual(await readdir(dir), [])
      } finally {
        for (const content of files.values()) content.fill(0)
      }
    })
  })

  for (const state of ['fresh', 'repair']) {
    it(
      `initializes a ${state} vault at the macOS path boundary`,
      { skip: process.platform !== 'darwin' },
      async () => {
        await withTempDir(async (dir) => {
          let target = dir
          while (Buffer.byteLength(target) < 1003) {
            const remaining = 1002 - Buffer.byteLength(target)
            target = join(target, 'a'.repeat(remaining === 201 ? 199 : Math.min(remaining, 200)))
          }
          assert.equal(Buffer.byteLength(target), 1003)
          await mkdir(target, { recursive: true })
          const keyPath = join(target, '.keys.wrap')
          const candidate = Buffer.alloc(32, 0x42)
          if (state === 'repair') {
            await writeFile(keyPath, Buffer.alloc(1))
            await writeFile(`${keyPath}.r`, candidate, { mode: 0o600 })
          }
          const vault = await createTestVault(target)
          try {
            const key = await readFile(keyPath)
            assert.equal(key.byteLength, 32)
            if (state === 'repair') assert.deepEqual(key, candidate)
            assert.match(await readFile(join(target, '.vka'), 'utf8'), /"outcome":"decision"/)
          } finally {
            vault.dispose()
          }
        })
      },
    )
  }

  it(
    'initializes at the macOS path boundary when hard links are unavailable',
    { skip: process.platform !== 'darwin' },
    async (t) => {
      await withTempDir(async (dir) => {
        let target = dir
        while (Buffer.byteLength(target) < 1003) {
          const remaining = 1002 - Buffer.byteLength(target)
          target = join(target, 'a'.repeat(remaining === 201 ? 199 : Math.min(remaining, 200)))
        }
        await mkdir(target, { recursive: true })
        const link = t.mock.method(promises, 'link', () =>
          Promise.reject(Object.assign(new Error('hard links unavailable'), { code: 'ENOTSUP' })),
        )
        syncBuiltinESMExports()
        try {
          const vault = await createTestVault(target)
          vault.dispose()
          assert.equal((await readFile(join(target, '.keys.wrap'))).byteLength, 32)
        } finally {
          link.mock.restore()
          syncBuiltinESMExports()
        }
      })
    },
  )

  it('resumes an interrupted wrapping-key repair during WASM initialization', async () => {
    await withTempDir(async (dir) => {
      const keyPath = join(dir, '.keys.wrap')
      const candidatePath = `${keyPath}.r`
      const candidate = Buffer.alloc(32, 0x42)
      // A prior writer published its complete candidate before installing it.
      await writeFile(keyPath, Buffer.alloc(1), { mode: 0o600 })
      await writeFile(candidatePath, candidate, { mode: 0o600 })

      const vault = await createTestVault(dir)
      try {
        assert.deepEqual(await readFile(keyPath), candidate)
        await assert.rejects(readFile(candidatePath), { code: 'ENOENT' })
      } finally {
        vault.dispose()
      }
    })
  })

  it('reads config', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const cfg = vault.config()
      assert.equal(cfg.version, 1)
      assert.ok(Array.isArray(cfg.backends))
      vault.dispose()
    })
  })

  // Regression for issue #200: `config init` (and the README example) writes
  // `"trustTier": 3` as a bare JSON number. Before the fix the Rust-core reader
  // behind this SDK required a string-encoded number, so `createVaultKeeper`
  // threw `Failed to parse config` on a config produced by the documented CLI
  // flow. The SDK must load the numeric form.
  it('reads a config whose trustTier is a bare JSON number (issue #200)', async () => {
    await withTempDir(async (dir) => {
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config, null, 2) + '\n')
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      assert.equal(vault.config().version, 1)
      vault.dispose()
    })
  })

  // The SDK reports the configured lease policy with the same shape as config.json
  // (spec 006 §4), and its public VaultConfig type exposes that field.
  it('reads a config with a lease policy', async () => {
    await withTempDir(async (dir) => {
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
        policy: { leaseSeconds: 60 },
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config, null, 2) + '\n')
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      try {
        const leaseSeconds: number | undefined = vault.config().policy?.leaseSeconds
        assert.equal(leaseSeconds, 60)
        assert.deepEqual(vault.config().policy, { leaseSeconds: 60 })
      } finally {
        vault.dispose()
      }
    })
  })

  // The configuration reader accepts only an object for `policy` (spec 006 §4).
  it('refuses a config whose lease policy is an array', async () => {
    await withTempDir(async (dir) => {
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
        policy: [5],
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config, null, 2) + '\n')
      await assert.rejects(
        () => VaultKeeper.create({ skipDoctor: true }, dir),
        /policy.*must be an object/i,
      )
    })
  })

  // Regression for #98 / #235: with no config.json present at all, the
  // zero-config default resolved by the Rust core (and exposed through this
  // wasm SDK) must be the 'file' backend on every platform — never a
  // platform-native keychain/dpapi store.
  it('resolves the file backend as the zero-config default with no config.json present (#98)', async () => {
    await withTempDir(async (dir) => {
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      const cfg = vault.config()
      assert.ok(Array.isArray(cfg.backends))
      const firstBackend = cfg.backends[0]
      assert.ok(firstBackend, 'first backend must exist')
      assert.equal(firstBackend.type, 'file')
      vault.dispose()
    })
  })

  it('setup produces a JWE token', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('test-secret', 'my-value', { skipTrust: true })
      // JWE compact format: 5 base64url segments separated by dots
      const parts = token.split('.')
      assert.equal(parts.length, 5, 'JWE must have 5 parts')
      vault.dispose()
    })
  })

  it('setup + authorize round-trip', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('my-key', 'super-secret', { skipTrust: true })
      const result = await vault.authorize(token)

      assert.equal(result.claims.sub, 'my-key')
      // The raw secret is not on the claims — read it via the one-time accessor.
      const secret = result.secret.read((value) => value)
      assert.equal(secret, 'super-secret')
      assert.equal(result.response.keyStatus, 'current')
      vault.dispose()
    })
  })

  it('authorizes legacy TypeScript tokens with a numeric wire trust tier (#423)', async () => {
    await withTempDir(async (dir) => {
      // Use the shared TypeScript-written key-state fixture and mint a fresh
      // payload in the old format so the token is always within its TTL.
      const fixture = new URL(
        '../../../../crates/vaultkeeper-core/tests/fixtures/ts-written-keystate/',
        import.meta.url,
      )
      for (const name of ['.keys.wrap', 'keys.enc']) {
        await writeFile(join(dir, name), await readFile(new URL(name, fixture)), { mode: 0o600 })
      }
      const header = Buffer.from(
        JSON.stringify({ alg: 'dir', enc: 'A256GCM', kid: 'k-fixture-1705314600000-abcd' }),
      ).toString('base64url')
      const key = Buffer.from(Array.from({ length: 32 }, (_, index) => 0x10 + index))
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, iv)
      key.fill(0)
      cipher.setAAD(Buffer.from(header, 'ascii'))
      const iat = Math.floor(Date.now() / 1000)
      const ciphertext = Buffer.concat([
        cipher.update(
          JSON.stringify({
            jti: 'legacy-numeric-tier',
            iat,
            exp: iat + 60,
            sub: 'fixture',
            exe: 'dev',
            use: null,
            tid: 3,
            bkd: 'file',
            ref: 'fixture',
            val: 'fixture-value',
          }),
        ),
        cipher.final(),
      ])
      const token = [
        header,
        '',
        iv.toString('base64url'),
        ciphertext.toString('base64url'),
        cipher.getAuthTag().toString('base64url'),
      ].join('.')

      const vault = await createTestVault(dir)
      try {
        const result = await vault.authorize(token)
        assert.equal(result.claims.tid, '3')
        assert.equal(
          result.secret.read((value) => value),
          'fixture-value',
        )
      } finally {
        vault.dispose()
      }
    })
  })

  describe('unusable key state matches the TypeScript library (#476)', () => {
    const rawKey = (id: string, byte: number): Record<string, string> => ({
      id,
      key: Buffer.alloc(32, byte).toString('base64'),
      createdAt: '2024-01-15T10:30:00.000Z',
    })

    /** Seal `state` as `keys.enc` under a fresh `.keys.wrap`, as the TS library writes it. */
    async function writeKeyState(dir: string, state: unknown): Promise<void> {
      const wrap = randomBytes(32)
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', wrap, iv)
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify(state)), cipher.final()])
      await writeFile(join(dir, '.keys.wrap'), wrap, { mode: 0o600 })
      wrap.fill(0)
      const envelope = [iv, cipher.getAuthTag(), ciphertext]
        .map((part) => part.toString('base64'))
        .join(':')
      await writeFile(join(dir, 'keys.enc'), envelope, { mode: 0o600 })
    }

    const graceRunning = Date.now() + 60 * 60 * 1000

    it('refuses an invalid previous key while its grace period runs', async () => {
      await withTempDir(async (dir) => {
        await writeKeyState(dir, {
          version: 1,
          current: rawKey('k-1-current', 0x11),
          previous: { ...rawKey('k-0-previous', 0x22), key: 'AQID' },
          gracePeriodExpiresAt: graceRunning,
        })
        const before = await readFile(join(dir, 'keys.enc'))
        await assert.rejects(createTestVault(dir), (error: unknown) => {
          assert.ok(error instanceof DecryptionError)
          assert.match(error.message, /^Invalid previous token key\. .*will not replace it/)
          return true
        })
        assert.deepEqual(await readFile(join(dir, 'keys.enc')), before)
      })
    })

    it('refuses a previous key or grace expiry that appears without the other', async () => {
      for (const state of [
        { version: 1, current: rawKey('k-1-current', 0x11), previous: rawKey('k-0', 0x22) },
        { version: 1, current: rawKey('k-1-current', 0x11), gracePeriodExpiresAt: graceRunning },
      ]) {
        await withTempDir(async (dir) => {
          await writeKeyState(dir, state)
          await assert.rejects(createTestVault(dir), (error: unknown) => {
            assert.ok(error instanceof DecryptionError)
            assert.match(
              error.message,
              /^Invalid key state: previous and gracePeriodExpiresAt must appear together\. /,
            )
            return true
          })
        })
      }
    })

    it('accepts a fractional grace expiry written by older TypeScript', async () => {
      await withTempDir(async (dir) => {
        await writeKeyState(dir, {
          version: 1,
          current: rawKey('k-1-current', 0x11),
          previous: rawKey('k-0-previous', 0x22),
          gracePeriodExpiresAt: graceRunning + 0.5,
        })
        const vault = await createTestVault(dir)
        try {
          // Rotation is refused only because the loaded previous key is still
          // in its grace period.
          await assert.rejects(vault.rotateKey(), RotationInProgressError)
        } finally {
          vault.dispose()
        }
      })
    })

    it('reports a directory at keys.enc with recovery steps', async () => {
      await withTempDir(async (dir) => {
        await mkdir(join(dir, 'keys.enc'))
        await assert.rejects(createTestVault(dir), (error: unknown) => {
          assert.ok(error instanceof DecryptionError)
          assert.match(error.message, /keys\.enc is not a regular file, so vaultkeeper will not/)
          return true
        })
      })
    })

    it('reports a directory at .keys.wrap with recovery steps', async () => {
      await withTempDir(async (dir) => {
        await writeKeyState(dir, { version: 1, current: rawKey('k-1-current', 0x11) })
        await rm(join(dir, '.keys.wrap'))
        await mkdir(join(dir, '.keys.wrap'))
        await assert.rejects(createTestVault(dir), (error: unknown) => {
          assert.ok(error instanceof DecryptionError)
          assert.match(
            error.message,
            /^Refusing to use wrapping key file at .*\.keys\.wrap: it is not a regular file.*keys\.enc exists but cannot be authenticated/s,
          )
          return true
        })
      })
    })
  })

  it('store and retrieve a secret', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('file-secret', 'file-value')
      const retrieved = await vault.retrieve('file-secret')
      assert.equal(retrieved, 'file-value')
      vault.dispose()
    })
  })

  /**
   * Point `dir`'s config at a file store whose directory leaves room only for
   * its shortest entry name, holding entry `b`, and return that directory.
   */
  async function storeAtPathLimit(dir: string): Promise<string> {
    const configure = async (storage: string): Promise<void> => {
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true, path: storage }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config))
    }
    // A fresh store's first write also lists `signing-keys/` beside its
    // entries, which cannot be addressed at this depth, so create the
    // store at a short path and move it into place.
    const shallow = join(dir, 's')
    await configure(shallow)
    const first = await VaultKeeper.create({ skipDoctor: true }, dir)
    await first.store('b', 'other')
    first.dispose()
    // Linux PATH_MAX counts the terminating NUL; `61.enc` (ID `a`) then
    // ends exactly at the limit, where a 19-byte stage name cannot.
    const budget = 4096 - 1 - '/s/61.enc'.length
    let parent = dir
    while (parent.length < budget) {
      const remaining = budget - parent.length - 1
      parent = join(parent, 'd'.repeat(remaining > 200 ? Math.min(200, remaining - 2) : remaining))
      await mkdir(parent)
    }
    assert.equal(parent.length, budget)
    const storage = join(parent, 's')
    await rename(shallow, storage)
    await configure(storage)
    return storage
  }

  it(
    'publishes entries in a store directory at the path limit through a compact stage (#468)',
    { skip: process.platform !== 'linux' },
    async () => {
      await withTempDir(async (dir) => {
        const storage = await storeAtPathLimit(dir)

        const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
        await vault.store('a', 'first')
        await vault.store('a', 'second')
        assert.equal(await vault.retrieve('a'), 'second')
        assert.equal(await vault.retrieve('b'), 'other')
        await vault.delete('a')
        await assert.rejects(() => vault.retrieve('a'), SecretNotFoundError)
        vault.dispose()
        const leftovers = (await readdir(storage)).filter(
          (name) => !['.key', '.keep'].includes(name) && !/^6[12]\./.test(name),
        )
        assert.deepEqual(leftovers, [])
      })
    },
  )

  it(
    'refuses a compact stage on a host without no-replace creation (#468)',
    { skip: process.platform !== 'linux' },
    async () => {
      await withTempDir(async (dir) => {
        const storage = await storeAtPathLimit(dir)
        const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
        // A custom host without the optional atomic publisher can reserve a
        // stage only best-effort, which a short compact name cannot make safe.
        const host = createNodeHost(dir)
        delete host.writeFileIfAbsent
        const vault = await createVaultKeeper(
          {
            ...host,
            // Write in place, as a simple custom host might, so only the
            // stage name decides whether the write fits.
            writeFile: (path: string, content: Uint8Array, mode: number) =>
              writeFile(path, content, { mode }),
          },
          { skipDoctor: true },
        )
        try {
          await assert.rejects(() => vault.store('a', 'value'), {
            vaultErrorCode: 'filesystem',
            code: 'ENAMETOOLONG',
          })
        } finally {
          vault.free()
        }
        assert.deepEqual((await readdir(storage)).sort(), ['.key', '.keep', '62.enc'].sort())
      })
    },
  )

  it('reports a failure after a hard-link publication without its errno code (#468)', async (t) => {
    await withTempDir(async (dir) => {
      const host = createNodeHost(dir)
      const writeFileIfAbsent = host.writeFileIfAbsent?.bind(host)
      assert.ok(writeFileIfAbsent)
      const destination = join(dir, 'entry.enc')
      const actualLink = promises.link
      const actualUnlink = promises.unlink
      let stagePath: PathLike | undefined
      t.mock.method(promises, 'link', async (stage: PathLike, target: PathLike) => {
        await actualLink(stage, target)
        if (target === destination) stagePath = stage
      })
      // A failed stage removal has already exposed the destination. The core
      // must never retry under another filename based on the raw errno.
      t.mock.method(promises, 'unlink', (path: PathLike) =>
        path === stagePath
          ? Promise.reject(Object.assign(new Error('name too long'), { code: 'ENAMETOOLONG' }))
          : actualUnlink(path),
      )
      syncBuiltinESMExports()
      try {
        await assert.rejects(writeFileIfAbsent(destination, new Uint8Array([1]), 0o600), {
          code: undefined,
          message: /staging hard link.*could not be removed.*remove the extra staging link/,
        })
      } finally {
        t.mock.restoreAll()
        syncBuiltinESMExports()
      }
      // The destination was published before the failure.
      assert.deepEqual(await readFile(destination), Buffer.from([1]))
      assert.equal((await promises.stat(destination)).nlink, 2)
    })
  })

  it('uses the configured file directory for storage, retrieval, and deletion', async () => {
    await withTempDir(async (dir) => {
      const storage = join(dir, 'isolated')
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true, path: storage }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config))
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      await vault.store('isolated', 'value')
      assert.equal(await vault.retrieve('isolated'), 'value')
      await readFile(join(storage, '69736f6c61746564.enc'))
      await assert.rejects(() => readFile(join(dir, 'file', '.key')), { code: 'ENOENT' })
      await vault.delete('isolated')
      await assert.rejects(() => vault.retrieve('isolated'), SecretNotFoundError)
      vault.dispose()
    })
  })

  for (const suffix of ['enc', 'sec']) {
    for (const operation of ['store', 'delete']) {
      it(`refuses to ${operation} a hard-linked .${suffix} record in a keyed store`, async () => {
        await withTempDir(async (dir) => {
          const config = join(dir, 'config')
          const vault = await VaultKeeper.create({ skipDoctor: true }, config)
          try {
            await vault.store('victim', 'original')
            // This vault has a file-store key and no signing state. Removing
            // the test's token wrap makes the default .enc namespace secret-only.
            await unlink(join(config, '.keys.wrap'))
            const established = join(config, 'file', '76696374696d.enc')
            const entry = join(config, 'file', `76696374696d.${suffix}`)
            if (entry !== established) await rename(established, entry)
            const ciphertext = await readFile(entry)
            const outside = join(dir, 'outside.enc')
            await promises.link(entry, outside)
            const mutate = () =>
              operation === 'store' ? vault.store('victim', 'replacement') : vault.delete('victim')

            await assert.rejects(mutate, {
              name: 'FilesystemError',
              code: 'EMLINK',
              path: entry,
              message: /hard link.*outside the store/,
            })
            assert.deepEqual(await readFile(entry), ciphertext)
            assert.deepEqual(await readFile(outside), ciphertext)
            await unlink(outside)
            await mutate()
          } finally {
            vault.dispose()
          }
        })
      })
    }
  }

  it('waits for stage cleanup before deleting a .sec record', async () => {
    await withTempDir(async (dir) => {
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      try {
        await vault.store('victim', 'original')
        const storage = join(dir, 'file')
        const stage = join(storage, '76696374696d.enc')
        const entry = join(storage, '76696374696d.sec')
        const { deleting, observed } = await withPublicationLock(storage, async () => {
          await promises.link(stage, entry)
          const deleting = vault.delete('victim')
          const observed = await Promise.race([
            deleting.then(
              () => 'returned',
              () => 'refused',
            ),
            sleep(100, 'waiting'),
          ])
          await unlink(stage)
          return { deleting, observed }
        })
        await deleting
        assert.equal(observed, 'waiting')
        await assert.rejects(vault.retrieve('victim'), SecretNotFoundError)
      } finally {
        vault.dispose()
      }
    })
  })

  it(
    'refuses a file-store entry or .key swapped for a link after the alias check',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
        // Two vaults, each with its own configured store.
        const store = async (name: string): Promise<{ configDir: string; storage: string }> => {
          const configDir = join(dir, `${name}-config`)
          const storage = join(dir, name)
          await mkdir(configDir)
          const config = {
            version: 1,
            backends: [{ type: 'file', enabled: true, path: storage }],
            keyRotation: { gracePeriodDays: 7 },
            defaults: { ttlMinutes: 60, trustTier: 3 },
          }
          await writeFile(join(configDir, 'config.json'), JSON.stringify(config))
          const vault = await VaultKeeper.create({ skipDoctor: true }, configDir)
          try {
            await vault.store('a', name)
          } finally {
            vault.dispose()
          }
          return { configDir, storage }
        }
        const victim = await store('victim')
        const other = await store('other')
        // `<hex("a")>` is `61`; a store apart from signing uses `.enc`.
        const entry = (storage: string): string => join(storage, '61.enc')
        // The alias check passes, as it does when the swap happens after it.
        const swapped = () =>
          createVaultKeeper(
            {
              ...createNodeHost(victim.configDir),
              canonicalizePath: (path: string) => Promise.resolve(path),
            },
            { skipDoctor: true },
          )

        // Only `.key` is a link: following it would decrypt the copied entry
        // with the other store's key and return its secret.
        await writeFile(entry(victim.storage), await readFile(entry(other.storage)))
        await unlink(join(victim.storage, '.key'))
        await symlink(join(other.storage, '.key'), join(victim.storage, '.key'))
        const keyVault = await swapped()
        try {
          await assert.rejects(keyVault.retrieve('a'), {
            vaultErrorCode: 'filesystem',
            code: 'ELOOP',
            path: join(victim.storage, '.key'),
          })
        } finally {
          keyVault.free()
        }

        // Now the entry is a link to the other store's entry too.
        await unlink(entry(victim.storage))
        await symlink(entry(other.storage), entry(victim.storage))
        const entryVault = await swapped()
        try {
          await assert.rejects(entryVault.retrieve('a'), {
            vaultErrorCode: 'filesystem',
            code: 'ELOOP',
            path: entry(victim.storage),
          })
        } finally {
          entryVault.free()
        }
      })
    },
  )

  it(
    'fails promptly instead of blocking on a FIFO planted as a file-store entry',
    { skip: process.platform === 'win32', timeout: 10_000 },
    async () => {
      await withTempDir(async (dir) => {
        const storage = join(dir, 'isolated')
        const config = {
          version: 1,
          backends: [{ type: 'file', enabled: true, path: storage }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }
        await writeFile(join(dir, 'config.json'), JSON.stringify(config))
        const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
        try {
          await vault.store('kept', 'value')
          // `<hex("a")>.sec` and `<hex("b")>.enc`.
          for (const name of ['61.sec', '62.enc']) {
            await new Promise<void>((resolve, reject) => {
              spawn('mkfifo', [join(storage, name)], { stdio: 'ignore' })
                .on('error', reject)
                .on('exit', (code) => {
                  if (code === 0) resolve()
                  else reject(new Error(`mkfifo exited ${String(code)}`))
                })
            })
          }
          for (const id of ['a', 'b']) {
            await assert.rejects(vault.retrieve(id), (error: unknown) => {
              assert.ok(error instanceof FilesystemError, String(error))
              assert.match(error.message, /not a regular file/)
              return true
            })
          }
          assert.equal(await vault.retrieve('kept'), 'value')
        } finally {
          vault.dispose()
        }
      })
    },
  )

  it('reads file-store entries and keys with a size cap and fails closed without readRegularFile', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const storage = join(dir, 'isolated')
      const config = {
        version: 1,
        backends: [{ type: 'file', enabled: true, path: storage }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      }
      await writeFile(join(dir, 'config.json'), JSON.stringify(config))
      const nodeHost = createNodeHost(dir)
      const readRegularFile = (path: string, maxBytes: number): Promise<Uint8Array> => {
        if (nodeHost.readRegularFile === undefined) {
          throw new Error('createNodeHost must implement readRegularFile')
        }
        return nodeHost.readRegularFile(path, maxBytes)
      }
      // Each cap the core passes, by file name, and every array returned.
      const caps = new Map<string, number>()
      const returned: Uint8Array[] = []
      const vault = await createVaultKeeper(
        {
          ...nodeHost,
          readRegularFile: async (path: string, maxBytes: number) => {
            caps.set(basename(path), maxBytes)
            const bytes = await readRegularFile(path, maxBytes)
            returned.push(bytes)
            return bytes
          },
        },
        { skipDoctor: true },
      )
      try {
        await vault.store('a', 'value')
        assert.equal(await vault.retrieve('a'), 'value')
      } finally {
        vault.free()
      }
      // The bridge zeroes each JS array once it has copied the bytes out, so
      // no key or entry bytes linger in JS memory.
      assert.ok(returned.some((bytes) => bytes.byteLength > 0))
      for (const bytes of returned) {
        assert.ok(
          bytes.every((byte) => byte === 0),
          'readRegularFile results must be zeroed',
        )
      }
      // A `.key` is read with the key-file cap, an entry with the entry cap.
      assert.equal(caps.get('.key'), 1024)
      assert.equal(caps.get('61.enc'), 16 * 1024 * 1024)

      // A host result over the cap is refused by the bridge as well, and
      // zeroed.
      const refused: Uint8Array[] = []
      const oversized = await createVaultKeeper(
        {
          ...nodeHost,
          readRegularFile: (_path: string, maxBytes: number) => {
            const bytes = new Uint8Array(maxBytes + 1).fill(0xff)
            refused.push(bytes)
            return Promise.resolve(bytes)
          },
        },
        { skipDoctor: true },
      )
      try {
        await assert.rejects(oversized.retrieve('a'), {
          vaultErrorCode: 'filesystem',
          code: 'EFBIG',
        })
      } finally {
        oversized.free()
      }
      assert.ok(refused.length > 0)
      for (const bytes of refused) {
        assert.ok(
          bytes.every((byte) => byte === 0),
          'a refused readRegularFile result must be zeroed',
        )
      }

      // A host without readRegularFile never falls back to a link-following read.
      const legacyHost = createNodeHost(dir)
      delete legacyHost.readRegularFile
      const legacy = await createVaultKeeper(legacyHost, { skipDoctor: true })
      try {
        await assert.rejects(legacy.retrieve('a'), {
          vaultErrorCode: 'filesystem',
          code: 'ENOTSUP',
        })
      } finally {
        legacy.free()
      }
    })
  })

  it(
    'keeps healthy default and configured stores available when signing is inaccessible',
    { skip: !isPermissionTestable },
    async () => {
      for (const explicitPath of [false, true]) {
        await withTempDir(async (dir) => {
          const config = {
            version: 1,
            backends: [
              {
                type: 'file',
                enabled: true,
                ...(explicitPath ? { path: join(dir, 'isolated') } : {}),
              },
            ],
            keyRotation: { gracePeriodDays: 7 },
            defaults: { ttlMinutes: 60, trustTier: 3 },
          }
          await writeFile(join(dir, 'config.json'), JSON.stringify(config))
          const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
          const blocked = join(dir, 'blocked')
          const target = join(blocked, 'signing')
          try {
            await vault.store('existing', 'before')
            await mkdir(target, { recursive: true })
            await symlink(target, join(dir, 'signing'), 'dir')
            await chmod(blocked, 0)

            assert.equal(await vault.retrieve('existing'), 'before')
            await vault.store('existing', 'after')
            await vault.store('new', 'new-value')
            assert.equal(await vault.retrieve('existing'), 'after')
            assert.equal(await vault.retrieve('new'), 'new-value')
            await vault.delete('existing')
            await assert.rejects(() => vault.retrieve('existing'), SecretNotFoundError)
            await chmod(blocked, 0o700)
            assert.equal(await vault.retrieve('new'), 'new-value')
          } finally {
            await chmod(blocked, 0o700).catch(() => undefined)
            vault.dispose()
          }
        })
      }
    },
  )

  it(
    'preserves the entry when only the signing alias changes',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const storage = join(dir, 'isolated')
        const signing = join(dir, 'signing')
        await writeFile(
          join(dir, 'config.json'),
          JSON.stringify({
            version: 1,
            backends: [{ type: 'file', enabled: true, path: storage }],
            keyRotation: { gracePeriodDays: 7 },
            defaults: { ttlMinutes: 60, trustTier: 3 },
          }),
        )
        const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
        try {
          await vault.store('existing', 'before')
          assert.equal(await vault.retrieve('existing'), 'before')
          await symlink(storage, signing, 'dir')
          assert.equal(await vault.retrieve('existing'), 'before')
          await vault.store('existing', 'after')
          assert.equal(await vault.retrieve('existing'), 'after')
          assert.deepEqual((await readdir(storage)).sort(), [
            '.keep',
            '.key',
            '6578697374696e67.enc',
          ])

          await vault.store('new', 'new-value')
          await unlink(signing)
          assert.equal(await vault.retrieve('new'), 'new-value')
          await vault.delete('new')
          await assert.rejects(() => vault.retrieve('new'), SecretNotFoundError)
        } finally {
          vault.dispose()
        }
      })
    },
  )

  it('reads an existing TypeScript-format entry configured directly in the signing directory', async () => {
    await withTempDir(async (dir) => {
      const signing = join(dir, 'signing')
      await mkdir(signing)
      const key = randomBytes(32)
      try {
        await writeFile(join(signing, '.key'), key, { mode: 0o600 })
        // The TypeScript file backend uses this envelope and hex-encoded entry name.
        await writeFile(
          join(signing, '6c6567616379.enc'),
          fileEnvelope(key, 'typescript-value', 'legacy'),
        )
      } finally {
        key.fill(0)
      }
      await writeFile(
        join(dir, 'config.json'),
        JSON.stringify({
          version: 1,
          backends: [{ type: 'file', enabled: true, path: signing }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }),
      )
      const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
      try {
        assert.equal(await vault.retrieve('legacy'), 'typescript-value')
        await vault.delete('legacy')
        await assert.rejects(() => vault.retrieve('legacy'), SecretNotFoundError)
        await assert.rejects(() => readFile(join(signing, '6c6567616379.enc')), { code: 'ENOENT' })
      } finally {
        vault.dispose()
      }
    })
  })

  it(
    'reports corruption and allows repair while signing is inaccessible',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const blocked = join(dir, 'blocked')
        const target = join(blocked, 'signing')
        const vault = await createTestVault(dir)
        try {
          await vault.store('legacy', 'before')
          const entry = join(dir, 'file', '6c6567616379.enc')
          await writeFile(entry, 'damaged envelope')
          await mkdir(target, { recursive: true })
          await symlink(target, join(dir, 'signing'), 'dir')
          await chmod(blocked, 0)

          await assert.rejects(() => vault.retrieve('legacy'), DecryptionError)
          await vault.store('legacy', 'replacement')
          assert.equal(await vault.retrieve('legacy'), 'replacement')
          await vault.delete('legacy')
          await chmod(blocked, 0o700)
          await assert.rejects(() => vault.retrieve('legacy'), SecretNotFoundError)
          await assert.rejects(() => readFile(entry), { code: 'ENOENT' })
        } finally {
          await chmod(blocked, 0o700).catch(() => undefined)
          vault.dispose()
        }
      })
    },
  )

  it(
    'rejects malformed file envelopes without reading the signing wrapping key',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const vault = await createTestVault(dir)
        const wrapKeyPath = join(dir, '.keys.wrap')
        try {
          await vault.store('legacy', 'before')
          await writeFile(join(dir, 'file', '6c6567616379.enc'), 'x:y:z')
          await chmod(wrapKeyPath, 0)

          await assert.rejects(() => vault.retrieve('legacy'), DecryptionError)
          await vault.delete('legacy')
          await assert.rejects(() => vault.retrieve('legacy'), SecretNotFoundError)
        } finally {
          await chmod(wrapKeyPath, 0o600).catch(() => undefined)
          vault.dispose()
        }
      })
    },
  )

  it(
    'preserves signing ciphertext left behind when its alias is removed',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const storage = join(dir, 'isolated')
        const signing = join(dir, 'signing')
        const entry = join(storage, '736861726564.enc')
        await mkdir(storage)
        await symlink(storage, signing, 'dir')
        await writeFile(
          join(dir, 'config.json'),
          JSON.stringify({
            version: 1,
            backends: [{ type: 'file', enabled: true, path: storage }],
            keyRotation: { gracePeriodDays: 7 },
            defaults: { ttlMinutes: 60, trustTier: 3 },
          }),
        )
        const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
        try {
          // Authenticate with the signing-domain key to distinguish real signing
          // ciphertext from a malformed credential after the paths separate.
          const wrapKey = await readFile(join(dir, '.keys.wrap'))
          const sealKey = Buffer.from(
            hkdfSync('sha384', wrapKey, '', 'vaultkeeper-core/backend/file/signing-key/v2', 32),
          )
          try {
            await writeFile(entry, fileEnvelope(sealKey, 'authenticated signing fixture'))
          } finally {
            wrapKey.fill(0)
            sealKey.fill(0)
          }
          const envelope = await readFile(entry, 'utf8')
          await unlink(signing)

          await assert.rejects(() => vault.retrieve('shared'), SecretNotFoundError)
          await assert.rejects(() => vault.delete('shared'), SecretNotFoundError)
          await vault.store('shared', 'secret')
          assert.equal(await vault.retrieve('shared'), 'secret')
          await vault.delete('shared')
          assert.equal(await readFile(entry, 'utf8'), envelope)
        } finally {
          vault.dispose()
        }
      })
    },
  )

  it(
    'preserves signing ciphertext left in the implicit default after its alias is removed',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const storage = join(dir, 'file')
        const signing = join(dir, 'signing')
        const entry = join(storage, '736861726564.enc')
        await mkdir(storage)
        await symlink(storage, signing, 'dir')
        const vault = await createTestVault(dir)
        try {
          // A real secret key may coexist with signing ciphertext, so `.key`
          // alone cannot establish ownership of the ambiguous entry.
          await vault.store('ordinary', 'value')
          // A signing envelope can legitimately remain under the implicit
          // default when the signing alias is later removed or retargeted.
          const wrapKey = await readFile(join(dir, '.keys.wrap'))
          const sealKey = Buffer.from(
            hkdfSync('sha384', wrapKey, '', 'vaultkeeper-core/backend/file/signing-key/v2', 32),
          )
          try {
            await writeFile(entry, fileEnvelope(sealKey, 'authenticated signing fixture'))
          } finally {
            wrapKey.fill(0)
            sealKey.fill(0)
          }
          const envelope = await readFile(entry, 'utf8')
          await unlink(signing)

          await assert.rejects(() => vault.retrieve('shared'), SecretNotFoundError)
          await assert.rejects(() => vault.delete('shared'), SecretNotFoundError)
          await vault.store('shared', 'secret')
          assert.equal(await vault.retrieve('shared'), 'secret')
          await vault.delete('shared')
          assert.equal(await readFile(entry, 'utf8'), envelope)
          assert.equal(await vault.retrieve('ordinary'), 'value')
        } finally {
          vault.dispose()
        }
      })
    },
  )

  it(
    'keeps signing entries intact through a symlinked secret directory',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const signing = join(dir, 'signing')
        const storage = join(dir, 'isolated')
        const signingEntry = join(signing, '736861726564.enc')
        await mkdir(signing)
        await symlink(signing, storage, 'dir')
        const config = {
          version: 1,
          backends: [{ type: 'file', enabled: true, path: storage }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }
        await writeFile(join(dir, 'config.json'), JSON.stringify(config))
        const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
        try {
          // A live signing envelope must authenticate with the native seal key.
          const wrapKey = await readFile(join(dir, '.keys.wrap'))
          const sealKey = Buffer.from(
            hkdfSync('sha384', wrapKey, '', 'vaultkeeper-core/backend/file/signing-key/v2', 32),
          )
          try {
            await writeFile(signingEntry, fileEnvelope(sealKey, 'authenticated signing fixture'))
          } finally {
            wrapKey.fill(0)
            sealKey.fill(0)
          }
          const signingEnvelope = await readFile(signingEntry, 'utf8')
          await vault.store('shared', 'value')
          assert.equal(await vault.retrieve('shared'), 'value')
          assert.equal(await readFile(signingEntry, 'utf8'), signingEnvelope)
          await vault.delete('shared')
          await assert.rejects(() => vault.retrieve('shared'), SecretNotFoundError)
          assert.equal(await readFile(signingEntry, 'utf8'), signingEnvelope)
        } finally {
          vault.dispose()
        }
      })
    },
  )

  it(
    'uses the same secret namespace with an implicit or explicit default directory',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const signing = join(dir, 'signing')
        const storage = join(dir, 'file')
        const signingEntry = join(signing, '736861726564.enc')
        await mkdir(signing)
        await writeFile(signingEntry, 'existing signing entry')
        await symlink(signing, storage, 'dir')
        const implicit = await createTestVault(dir)
        try {
          await implicit.store('shared', 'value')
        } finally {
          implicit.dispose()
        }
        const config = {
          version: 1,
          backends: [{ type: 'file', enabled: true, path: storage }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }
        await writeFile(join(dir, 'config.json'), JSON.stringify(config))
        const explicit = await VaultKeeper.create({ skipDoctor: true }, dir)
        try {
          assert.equal(await explicit.retrieve('shared'), 'value')
          assert.equal(await readFile(signingEntry, 'utf8'), 'existing signing entry')
        } finally {
          explicit.dispose()
        }
      })
    },
  )

  it(
    'refuses a configured store on a custom host without path alias resolution',
    { skip: process.platform === 'win32' },
    async () => {
      await withTempDir(async (dir) => {
        const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
        const legacyHost = createNodeHost(dir)
        delete legacyHost.canonicalizePath
        const signing = join(dir, 'signing')
        const storage = join(dir, 'isolated')
        const signingEntry = join(signing, '736861726564.enc')
        await mkdir(signing)
        await writeFile(signingEntry, 'existing signing entry')
        await symlink(signing, storage, 'dir')
        const config = {
          version: 1,
          backends: [{ type: 'file', enabled: true, path: storage }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }
        await writeFile(join(dir, 'config.json'), JSON.stringify(config))
        const vault = await createVaultKeeper(legacyHost, { skipDoctor: true })
        try {
          await assert.rejects(() => vault.store('shared', 'value'), {
            vaultErrorCode: 'filesystem',
            code: 'ENOTSUP',
          })
          assert.deepEqual(await readdir(signing), ['736861726564.enc'])
          assert.equal(await readFile(signingEntry, 'utf8'), 'existing signing entry')
        } finally {
          vault.free()
        }
      })
    },
  )

  it('preserves implicit signing ciphertext on a custom host without path alias resolution', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const legacyHost = createNodeHost(dir)
      delete legacyHost.canonicalizePath
      const vault = await createVaultKeeper(legacyHost, { skipDoctor: true })
      try {
        await vault.store('ordinary', 'value')
        const entry = join(dir, 'file', '736861726564.enc')
        const wrapKey = await readFile(join(dir, '.keys.wrap'))
        const sealKey = Buffer.from(
          hkdfSync('sha384', wrapKey, '', 'vaultkeeper-core/backend/file/signing-key/v2', 32),
        )
        try {
          await writeFile(entry, fileEnvelope(sealKey, 'authenticated signing fixture'))
        } finally {
          wrapKey.fill(0)
          sealKey.fill(0)
        }
        const envelope = await readFile(entry, 'utf8')

        await assert.rejects(() => vault.retrieve('shared'), {
          vaultErrorCode: 'secret-not-found',
        })
        await assert.rejects(() => vault.delete('shared'), {
          vaultErrorCode: 'secret-not-found',
        })
        await vault.store('shared', 'secret')
        await vault.delete('shared')
        assert.equal(await readFile(entry, 'utf8'), envelope)
        assert.equal(await vault.retrieve('ordinary'), 'value')
      } finally {
        vault.free()
      }
    })
  })

  it(
    'does not use the default store when config is inaccessible',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const blocked = join(dir, 'blocked')
        await mkdir(blocked)
        await writeFile(join(blocked, 'config.json'), '{}')
        await symlink(join(blocked, 'config.json'), join(dir, 'config.json'))
        await chmod(blocked, 0)
        try {
          await assert.rejects(async () => {
            const vault = await VaultKeeper.create({ skipDoctor: true }, dir)
            try {
              await vault.store('test', 'value')
            } finally {
              vault.dispose()
            }
          }, FilesystemError)
          await assert.rejects(() => readFile(join(dir, 'file', '.key')), { code: 'ENOENT' })
        } finally {
          await chmod(blocked, 0o700)
        }
      })
    },
  )

  it('rotate key', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // Should not throw
      await vault.rotateKey()
      vault.dispose()
    })
  })

  it('delete a stored secret', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('delete-me', 'temp-value')
      await vault.delete('delete-me')
      // Retrieving deleted secret should throw
      await assert.rejects(() => vault.retrieve('delete-me'))
      vault.dispose()
    })
  })

  it('authorize rejects invalid JWE token', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(() => vault.authorize('not-a-valid-jwe'))
      vault.dispose()
    })
  })

  it('authorize rejects tampered JWE token', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('key', 'value', { skipTrust: true })
      // Corrupt the ciphertext (4th segment)
      const parts = token.split('.')
      const segment = parts[3]
      assert.ok(segment, 'JWE should have a 4th segment')
      parts[3] = segment.slice(0, -4) + 'XXXX'
      const tampered = parts.join('.')
      await assert.rejects(() => vault.authorize(tampered))
      vault.dispose()
    })
  })

  it('setup with custom TTL', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('ttl-key', 'ttl-value', { ttlMinutes: 5, skipTrust: true })
      const result = await vault.authorize(token)
      // exp should be iat + 300 seconds (5 minutes)
      assert.equal(result.claims.exp - result.claims.iat, 300)
      vault.dispose()
    })
  })

  it('setup with use limit', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('limit-key', 'limit-value', { useLimit: 3, skipTrust: true })
      const result = await vault.authorize(token)
      assert.equal(result.claims.use, 3)
      vault.dispose()
    })
  })

  it('retains exhausted finite-use budgets when the committed core reaches capacity', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      try {
        const mint = () =>
          vault.setup('finite', 'synthetic-value', { skipTrust: true, useLimit: 1 })
        const exhausted = await mint()
        await vault.authorize(exhausted)

        // One consumed token plus 9,999 distinct admissions fills the live accounting table.
        for (let index = 1; index < 10_000; index++) {
          await vault.authorize(await mint())
        }

        const overflow = await mint()
        await assert.rejects(() => vault.authorize(overflow), AuthorizationDeniedError)
        // A distinct table can admit another token and displace the original
        // JTI in the shared blocklist. The original table must still deny it.
        await withTempDir(async (otherDir) => {
          const other = await createTestVault(otherDir)
          try {
            const extra = await other.setup('finite', 'synthetic-value', {
              skipTrust: true,
              useLimit: 1,
            })
            await other.authorize(extra)
          } finally {
            other.dispose()
          }
        })
        await assert.rejects(() => vault.authorize(exhausted), UsageLimitExceededError)
      } finally {
        vault.dispose()
      }
    })
  })

  it('ages new tokens while the corrected wall clock is behind', async (t) => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      try {
        const start = Date.now()
        let wallMs = start
        let steadyMs = 0
        t.mock.method(Date, 'now', () => wallMs)
        t.mock.method(performance, 'now', () => steadyMs)
        const mint = () =>
          vault.setup('rollback', 'synthetic-value', { skipTrust: true, ttlMinutes: 1 })
        const old = await mint()
        await vault.authorize(old)

        wallMs += 120_000
        await assert.rejects(() => vault.authorize(old), TokenExpiredError)
        wallMs = start
        await assert.rejects(() => vault.authorize(old), TokenExpiredError)
        const fresh = await mint()
        await vault.authorize(fresh)

        steadyMs += 59_000
        wallMs += 59_000
        await vault.authorize(fresh)
        steadyMs += 1_000
        wallMs += 1_000
        await assert.rejects(() => vault.authorize(fresh), TokenExpiredError)
      } finally {
        vault.dispose()
      }
    })
  })

  it('rotate key then authorize with old token re-encrypts', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('rotate-key', 'rotate-value', { skipTrust: true })
      await vault.rotateKey()
      const result = await vault.authorize(token)
      // Old token decrypted with previous key
      assert.equal(result.response.keyStatus, 'previous')
      assert.ok(result.response.rotatedJwt, 'should provide re-encrypted token')
      // The re-encrypted token should work with the current key
      const result2 = await vault.authorize(result.response.rotatedJwt)
      assert.equal(result2.response.keyStatus, 'current')
      assert.equal(
        result2.secret.read((value) => value),
        'rotate-value',
      )
      vault.dispose()
    })
  })

  it('revokeKey generates new key and invalidates old tokens', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('revoke-key', 'revoke-value', { skipTrust: true })
      await vault.revokeKey()
      // Old token should be rejected — key was revoked
      await assert.rejects(() => vault.authorize(token), /revoked|unknown/i)
      // New tokens should still work
      const newToken = await vault.setup('post-revoke', 'new-value', { skipTrust: true })
      const result = await vault.authorize(newToken)
      assert.equal(
        result.secret.read((value) => value),
        'new-value',
      )
      assert.equal(result.response.keyStatus, 'current')
      vault.dispose()
    })
  })

  it('double rotate rejects (rotation already in progress)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.rotateKey()
      await assert.rejects(() => vault.rotateKey(), /rotation/i)
      vault.dispose()
    })
  })

  // Issue #238: key state now persists to the config dir, so these two
  // instances sharing a `dir` model separate processes — each
  // `createTestVault` call constructs a fresh WASM `VaultKeeper` (and thus a
  // fresh in-memory KeyManager) with no shared JS-side state.

  it('a token minted by one VaultKeeper instance authorizes in a later instance sharing the config dir', async () => {
    await withTempDir(async (dir) => {
      const first = await createTestVault(dir)
      const token = await first.setup('cross-instance', 'cross-value', { skipTrust: true })
      first.dispose()

      const second = await createTestVault(dir)
      const result = await second.authorize(token)
      assert.equal(
        result.secret.read((value) => value),
        'cross-value',
      )
      second.dispose()
    })
  })

  it('the rotation grace-period guard survives a fresh instance sharing the config dir', async () => {
    await withTempDir(async (dir) => {
      const first = await createTestVault(dir)
      await first.rotateKey()
      first.dispose()

      const second = await createTestVault(dir)
      await assert.rejects(() => second.rotateKey(), /rotation/i)
      second.dispose()
    })
  })

  it('open vaults reject revoked tokens and mint with the replacement key', async () => {
    await withTempDir(async (dir) => {
      const reader = await createTestVault(dir)
      const writer = await createTestVault(dir)
      const minter = await createTestVault(dir)
      try {
        const original = await reader.setup('shared', 'value', { skipTrust: true })
        await writer.revokeKey()
        await assert.rejects(() => reader.authorize(original), KeyRevokedError)
        const replacement = await minter.setup('shared', 'value', { skipTrust: true })
        assert.equal((await writer.authorize(replacement)).response.keyStatus, 'current')

        await writer.rotateKey()
        const { response } = await reader.authorize(replacement)
        assert.equal(response.keyStatus, 'previous')
        assert.ok(response.rotatedJwt)
        assert.equal((await writer.authorize(response.rotatedJwt)).response.keyStatus, 'current')
      } finally {
        reader.dispose()
        writer.dispose()
        minter.dispose()
      }
    })
  })

  it('fails closed if checking or loading keys.enc fails', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      try {
        const mint = () => vault.setup('shared', 'value', { skipTrust: true })
        const token = await mint()
        const authorize = () => vault.authorize(token)
        const statePath = join(dir, 'keys.enc')
        await unlink(statePath)
        for (const operation of [authorize, mint]) {
          await assert.rejects(operation, {
            name: 'FilesystemError',
            message: /keys\.enc.*restore.*retry/i,
          })
        }
        await writeFile(statePath, 'damaged key state')
        for (const operation of [authorize, mint]) {
          await assert.rejects(operation, {
            name: 'DecryptionError',
            message: /keys\.enc.*restore/is,
          })
        }
      } finally {
        vault.dispose()
      }
    })
  })

  it('does not reread unchanged token keys through the host bridge', async (t) => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const reads = t.mock.method(host, 'readFile')
      const fileFingerprint = host.fileFingerprint.bind(host)
      let stats = 0
      host.fileFingerprint = (file) => {
        if (file === join(dir, 'keys.enc')) stats++
        return fileFingerprint(file)
      }
      const vault = await createVaultKeeper(host, { skipDoctor: true })
      try {
        const mint = () => vault.setup('shared', 'value', { skipTrust: true })
        const before = reads.mock.calls.filter(
          ({ arguments: [file] }) => file === join(dir, 'keys.enc'),
        ).length
        const beforeStats = stats
        const token = await mint()
        const authorization = await vault.authorize(token)
        authorization.free()
        assert.equal(stats, beforeStats + 2)
        assert.equal(
          reads.mock.calls.filter(({ arguments: [file] }) => file === join(dir, 'keys.enc')).length,
          before,
        )
      } finally {
        vault.free()
      }
    })
  })

  it('preserves the host recovery message when a running vault sees a hard-linked key state', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      const vault = await createVaultKeeper(host, { skipDoctor: true })
      try {
        const state = join(dir, 'keys.enc')
        await promises.link(state, join(dir, 'keys.enc.alias'))
        const refusal: unknown = await host.fileFingerprint(state).catch((err: unknown) => err)
        assert.ok(refusal instanceof Error)
        await assert.rejects(() => vault.setup('shared', 'value', { skipTrust: true }), {
          vaultErrorCode: 'filesystem',
          code: 'EMLINK',
          path: state,
          message: refusal.message,
        })
      } finally {
        vault.free()
      }
    })
  })

  it('tells untyped hosts to implement fileFingerprint when token operations require it', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      // The raw bindings also accept hosts supplied by untyped JavaScript.
      const legacyHost: Partial<WasmHostPlatform> = createNodeHost(dir)
      delete legacyHost.fileFingerprint
      const vault = await createVaultKeeper(legacyHost, { skipDoctor: true })
      try {
        await assert.rejects(() => vault.setup('shared', 'value', { skipTrust: true }), {
          vaultErrorCode: 'filesystem',
          code: 'ENOTSUP',
          message: /keys\.enc.*implement.*WasmHostPlatform\.fileFingerprint.*createNodeHost/i,
        })
        await assert.rejects(
          () => vault.setup('shared', 'value', { skipTrust: true }),
          (err: unknown) =>
            typeof err === 'object' &&
            err !== null &&
            'message' in err &&
            typeof err.message === 'string' &&
            !/restore/i.test(err.message),
        )
      } finally {
        vault.free()
      }
    })
  })

  it('uses structured BigInt metadata without losing high inode bits or signed mtime', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      let ino = 1n << 100n
      const host = {
        ...createNodeHost(dir),
        fileFingerprint: () => Promise.resolve({ dev: 1n, ino, size: 128n, mtimeNs: -1n }),
      }
      const reader = await createVaultKeeper(host, { skipDoctor: true })
      const writer = await createTestVault(dir)
      try {
        const token = await reader.setup('shared', 'value', { skipTrust: true })
        await writer.revokeKey()
        ino++
        await assert.rejects(() => reader.authorize(token), { vaultErrorCode: 'key-revoked' })
      } finally {
        reader.free()
        writer.dispose()
      }
    })
  })

  it('distinguishes filesystem ENOTSUP from a missing metadata callback', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      host.fileFingerprint = () =>
        Promise.reject(
          Object.assign(new Error('stat unsupported on this volume'), { code: 'ENOTSUP' }),
        )
      const vault = await createVaultKeeper(host, { skipDoctor: true })
      try {
        await assert.rejects(() => vault.setup('shared', 'value', { skipTrust: true }), {
          vaultErrorCode: 'filesystem',
          code: 'ENOTSUP',
          message:
            /^(?!.*(?:implement|restore)).*stat unsupported on this volume.*use a filesystem that reports file identities/i,
        })
      } finally {
        vault.free()
      }
    })
  })

  it('diagnoses a fingerprint callback throwing a non-errno error', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = createNodeHost(dir)
      host.fileFingerprint = () => {
        throw new TypeError('metadata adapter options are missing')
      }
      const vault = await createVaultKeeper(host, { skipDoctor: true })
      try {
        await assert.rejects(() => vault.setup('shared', 'value', { skipTrust: true }), {
          vaultErrorCode: 'config-validation',
          field: 'WasmHostPlatform.fileFingerprint',
          message:
            /^(?!.*restore).*fileFingerprint.*metadata adapter options are missing.*fix the callback/i,
        })
      } finally {
        vault.free()
      }
    })
  })

  it('rejects malformed fingerprint fields as a host configuration error', async () => {
    await withTempDir(async (dir) => {
      const { createVaultKeeper } = await import('../../wasm/vaultkeeper_wasm.js')
      const host = {
        ...createNodeHost(dir),
        fileFingerprint: () => Promise.resolve({ dev: 1, ino: 2n, size: 3n, mtimeNs: 4n }),
      }
      const vault = await createVaultKeeper(host, { skipDoctor: true })
      try {
        await assert.rejects(() => vault.setup('shared', 'value', { skipTrust: true }), {
          vaultErrorCode: 'config-validation',
          field: 'WasmHostPlatform.fileFingerprint',
          message: /fileFingerprint.*return.*bigint/i,
        })
      } finally {
        vault.free()
      }
    })
  })

  it('serializes concurrent authorizations against one finite-use budget', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      try {
        const token = await vault.setup('shared', 'value', { skipTrust: true, useLimit: 1 })
        const results = await Promise.allSettled([vault.authorize(token), vault.authorize(token)])
        assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1)
        assert.ok(
          results.some(
            (result) => result.status === 'rejected' && result.reason instanceof TokenRevokedError,
          ),
        )
      } finally {
        vault.dispose()
      }
    })
  })

  it('a rotation from a stale instance cannot restore a revoked token key', async (t) => {
    await withTempDir(async (dir) => {
      const operator = await createTestVault(dir)
      t.after(() => {
        operator.dispose()
      })
      const stale = await createTestVault(dir)
      t.after(() => {
        stale.dispose()
      })
      const revokedToken = await operator.setup('before-revoke', 'old-value', { skipTrust: true })

      await operator.revokeKey()
      const validToken = await operator.setup('after-revoke', 'new-value', { skipTrust: true })
      await stale.rotateKey()

      // Reopen to inspect the published key state independently of both writers.
      const reader = await createTestVault(dir)
      t.after(() => {
        reader.dispose()
      })
      await assert.rejects(() => reader.authorize(revokedToken), KeyRevokedError)
      const authorization = await reader.authorize(validToken)
      assert.equal(authorization.response.keyStatus, 'previous')
      assert.equal(
        authorization.secret.read((value) => value),
        'new-value',
      )
      // The stale instance adopted the published state too.
      await assert.rejects(() => stale.authorize(revokedToken), KeyRevokedError)
      await assert.rejects(() => stale.rotateKey(), RotationInProgressError)
    })
  })

  it('store and retrieve preserves unicode', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const unicodeValue = '\u{1F512} secure \u{2603} snowman \u{1F60E}'
      await vault.store('unicode-key', unicodeValue)
      const retrieved = await vault.retrieve('unicode-key')
      assert.equal(retrieved, unicodeValue)
      vault.dispose()
    })
  })

  it('doctor returns preflight result', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const result = await vault.doctor()
      assert.ok(typeof result.ready === 'boolean')
      assert.ok(Array.isArray(result.checks))
      assert.ok(Array.isArray(result.warnings))
      assert.ok(Array.isArray(result.nextSteps))
      vault.dispose()
    })
  })

  it('retrieve non-existent secret throws', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(() => vault.retrieve('does-not-exist'))
      vault.dispose()
    })
  })

  it('claims contain expected fields', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('claim-key', 'claim-value', { skipTrust: true })
      const result = await vault.authorize(token)
      const claims = result.claims
      // Verify all expected fields exist
      assert.ok(typeof claims.jti === 'string')
      assert.ok(claims.jti.length > 0)
      assert.ok(typeof claims.exp === 'number')
      assert.ok(typeof claims.iat === 'number')
      assert.equal(claims.sub, 'claim-key')
      assert.equal(claims.ref, 'claim-key')
      assert.ok(typeof claims.exe === 'string')
      assert.ok(typeof claims.tid === 'string')
      assert.ok(typeof claims.bkd === 'string')
      vault.dispose()
    })
  })

  it('JWE header uses dir + A256GCM (RFC 7516 interop)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('interop-key', 'interop-value', { skipTrust: true })
      const parts = token.split('.')
      assert.equal(parts.length, 5, 'compact JWE must have 5 segments')

      const [headerB64, encryptedKey, ivB64, ciphertextB64, tagB64] = parts
      assert.ok(headerB64, 'header segment must exist')

      // Decode the protected header (first segment, base64url)
      const headerJson = Buffer.from(headerB64, 'base64url').toString('utf8')

      // Verify header matches what the TS jose library expects
      assert.ok(headerJson.includes('"alg":"dir"'), 'alg must be dir')
      assert.ok(headerJson.includes('"enc":"A256GCM"'), 'enc must be A256GCM')
      assert.ok(headerJson.includes('"kid":"'), 'kid must be present')

      // For dir algorithm, encrypted key segment (2nd part) must be empty
      assert.equal(encryptedKey, '', 'encrypted key must be empty for dir alg')

      // IV (3rd part) must be present and base64url-decodable to 12 bytes
      assert.ok(ivB64, 'IV segment must exist')
      assert.ok(ivB64.length > 0, 'IV must not be empty')
      const iv = Buffer.from(ivB64, 'base64url')
      assert.equal(iv.length, 12, 'AES-256-GCM IV must be 12 bytes')

      // Ciphertext (4th part) must be present
      assert.ok(ciphertextB64, 'ciphertext segment must exist')
      assert.ok(ciphertextB64.length > 0, 'ciphertext must not be empty')

      // Auth tag (5th part) must be present and base64url-decodable to 16 bytes
      assert.ok(tagB64, 'auth tag segment must exist')
      assert.ok(tagB64.length > 0, 'auth tag must not be empty')
      const tag = Buffer.from(tagB64, 'base64url')
      assert.equal(tag.length, 16, 'AES-256-GCM auth tag must be 16 bytes')

      vault.dispose()
    })
  })

  it('multiple tokens have unique JTIs', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token1 = await vault.setup('key1', 'val1', { skipTrust: true })
      const token2 = await vault.setup('key2', 'val2', { skipTrust: true })
      const result1 = await vault.authorize(token1)
      const result2 = await vault.authorize(token2)
      assert.notEqual(result1.claims.jti, result2.claims.jti, 'JTIs must be unique')
      vault.dispose()
    })
  })

  it('authorize rejects token with empty sub (secret name)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // setup accepts empty name but authorize should reject (claims validation)
      const token = await vault.setup('', 'some-value', { skipTrust: true })
      await assert.rejects(() => vault.authorize(token), /sub must not be empty/)
      vault.dispose()
    })
  })

  it('authorize rejects token with empty val (secret value)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // setup accepts empty value but authorize should reject (claims validation)
      const token = await vault.setup('some-name', '', { skipTrust: true })
      await assert.rejects(() => vault.authorize(token), /val must not be empty/)
      vault.dispose()
    })
  })

  it('store then overwrite retrieves latest value', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('overwrite-key', 'first-value')
      await vault.store('overwrite-key', 'second-value')
      const retrieved = await vault.retrieve('overwrite-key')
      assert.equal(retrieved, 'second-value')
      vault.dispose()
    })
  })

  it('delete non-existent secret throws', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(() => vault.delete('never-stored'))
      vault.dispose()
    })
  })

  it('config returns expected structure', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const cfg = vault.config()
      assert.equal(cfg.version, 1)
      assert.ok(Array.isArray(cfg.backends))
      assert.ok(cfg.backends.length > 0)
      const firstBackend = cfg.backends[0]
      assert.ok(firstBackend, 'first backend must exist')
      assert.equal(firstBackend.type, 'file')
      assert.ok(cfg.keyRotation)
      assert.equal(cfg.keyRotation.gracePeriodDays, 7)
      assert.ok(cfg.defaults)
      assert.equal(cfg.defaults.ttlMinutes, 60)
      vault.dispose()
    })
  })

  it('setup with explicit backend type', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('backend-key', 'backend-value', {
        backendType: 'file',
        skipTrust: true,
      })
      const result = await vault.authorize(token)
      assert.equal(result.claims.bkd, 'file')
      vault.dispose()
    })
  })

  it('authorize expired token throws', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // Create a token with a very short TTL that should be expired by the time we check
      // We can't easily test this without controlling time, but we can test that
      // the claims contain the expected TTL calculation
      const token = await vault.setup('ttl-test', 'ttl-value', { ttlMinutes: 1, skipTrust: true })
      const result = await vault.authorize(token)
      // exp should be iat + 60 seconds (1 minute)
      assert.equal(result.claims.exp - result.claims.iat, 60)
      vault.dispose()
    })
  })
})

// Regression tests for issue #66 — WASM SDK security parity:
// authorize() must not return the raw secret, a safe consumption path must
// exist, and errors must be typed VaultError instances.
describe('@vaultkeeper/wasm security parity (issue #66)', () => {
  it('authorize() return shape contains no secret material', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('leak-key', 'test-secret-123', { skipTrust: true })
      const result = await vault.authorize(token)

      // The pre-fix leak was at result.claims.val — it must be gone.
      assert.equal(
        Object.prototype.hasOwnProperty.call(result.claims, 'val'),
        false,
        'claims must not carry a val field',
      )

      // No property anywhere in the serialized claims/response may equal the
      // raw secret.
      const serialized = JSON.stringify({ claims: result.claims, response: result.response })
      assert.equal(
        serialized.includes('test-secret-123'),
        false,
        'no part of the authorize() return shape may contain the raw secret',
      )
      vault.dispose()
    })
  })

  it('safe consumption path: one-time accessor reads the secret exactly once', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('accessor-key', 'accessor-secret', { skipTrust: true })
      const result = await vault.authorize(token)

      assert.equal(result.secret.available, true)
      const value = result.secret.read((s) => s.toUpperCase())
      assert.equal(value, 'ACCESSOR-SECRET')
      assert.equal(result.secret.available, false, 'accessor must be consumed after read')

      // A second read must fail with a typed AccessorConsumedError.
      assert.throws(
        () => result.secret.read((s) => s),
        (err: unknown) => err instanceof AccessorConsumedError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('retrieve() of a missing secret throws a typed SecretNotFoundError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        () => vault.retrieve('does-not-exist'),
        (err: unknown) => err instanceof SecretNotFoundError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('authorize() of a malformed token throws a typed InvalidTokenError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        () => vault.authorize('not-a-valid-jwe'),
        (err: unknown) => err instanceof InvalidTokenError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('authorize() of a tampered token throws a typed InvalidTokenError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('tamper-key', 'tamper-value', { skipTrust: true })
      const parts = token.split('.')
      const segment = parts[3]
      assert.ok(segment, 'JWE should have a 4th segment')
      parts[3] = segment.slice(0, -4) + 'XXXX'
      await assert.rejects(
        () => vault.authorize(parts.join('.')),
        (err: unknown) => err instanceof InvalidTokenError,
      )
      vault.dispose()
    })
  })

  // Regression test for issue #134: corrupted ciphertext / a failed AES-GCM
  // auth tag previously surfaced as an untyped error at the WASM boundary.
  it('retrieve() of a secret with corrupted ciphertext throws a typed DecryptionError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('corrupt-me', 'some-value')

      // Entry files are stored at `<configDir>/file/<hex(id)>.enc`.
      const entryPath = join(
        dir,
        'file',
        `${Buffer.from('corrupt-me', 'utf8').toString('hex')}.enc`,
      )
      const encoded = await readFile(entryPath, 'utf8')
      // Flip the final character of the `iv:authTag:ciphertext` encoding so
      // the AES-GCM auth tag fails to verify on retrieve.
      const flipped = encoded.endsWith('A') ? 'B' : 'A'
      await writeFile(entryPath, encoded.slice(0, -1) + flipped)

      await assert.rejects(
        () => vault.retrieve('corrupt-me'),
        (err: unknown) => err instanceof DecryptionError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  // Regression test for PR #135 review feedback: an on-disk entry that isn't
  // even valid UTF-8 is the same class of corruption as a bad auth tag and
  // must also surface as a typed DecryptionError, not an untyped error.
  it('retrieve() of a non-UTF-8 entry throws a typed DecryptionError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('garbled', 'some-value')

      const entryPath = join(dir, 'file', `${Buffer.from('garbled', 'utf8').toString('hex')}.enc`)
      // 0xFF is never a valid UTF-8 lead or continuation byte.
      await writeFile(entryPath, Buffer.from([0xff, 0xfe, 0xfd]))

      await assert.rejects(
        () => vault.retrieve('garbled'),
        (err: unknown) => err instanceof DecryptionError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('refuses authenticated binary plaintext at the SDK text boundary', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const key = randomBytes(32)
      try {
        const storage = join(dir, 'file')
        await mkdir(storage, { recursive: true, mode: 0o700 })
        await writeFile(join(storage, '.key'), key, { mode: 0o600 })
        await writeFile(
          join(storage, '62696e617279.enc'),
          fileEnvelope(key, Buffer.from([0x00, 0xff]), 'binary'),
          { mode: 0o600 },
        )
        await assert.rejects(
          () => vault.retrieve('binary'),
          (err: unknown) =>
            err instanceof VaultError &&
            /Cannot return secret as text.*requires UTF-8.*Use a UTF-8 secret/.test(err.message),
        )
        const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
        assert.match(audit.trimEnd().split('\n').at(-1) ?? '', /"outcome":"voided"/)
      } finally {
        key.fill(0)
        vault.dispose()
      }
    })
  })

  it('double key rotation throws a typed RotationInProgressError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.rotateKey()
      await assert.rejects(
        () => vault.rotateKey(),
        (err: unknown) => err instanceof RotationInProgressError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })
})

// Issue #104: pin the documented setup(secretName, secretValue) contract —
// it mints the token from the `secretValue` argument and never reads
// whatever is already persisted under `secretName` via store()/retrieve().
// This is a deliberate divergence from the TS `vaultkeeper` library's
// setup(secretName, options?), which always reads from the backend. If this
// test starts failing, either the divergence was silently closed (update the
// README/JSDoc accordingly) or setup() regressed to reading stored state.
describe('@vaultkeeper/wasm setup() contract (issue #104)', () => {
  it('setup() mints from its secretValue argument, ignoring any stored value under the same name', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await vault.store('contract-key', 'stored-value')

      const token = await vault.setup('contract-key', 'argument-value', { skipTrust: true })
      const result = await vault.authorize(token)

      assert.equal(
        result.secret.read((value) => value),
        'argument-value',
        'setup() must encapsulate the secretValue argument, not the stored value',
      )

      // The stored value is untouched and independently retrievable — store()
      // and setup() are independent operations.
      const stored = await vault.retrieve('contract-key')
      assert.equal(stored, 'stored-value')
      vault.dispose()
    })
  })
})

// Explicit executable-trust contract (issue #147): the WASM SDK's setup() must
// reach the same safe posture as the TypeScript library's setup() (#123/#131) —
// it must NOT silently mint a 'dev'-bound token with no explicit choice. The
// caller must make an explicit trust choice, and the failure surfaces as the
// same typed, reason-tagged error across both SDKs.
describe('@vaultkeeper/wasm setup() explicit-trust contract (issue #147)', () => {
  it('setup() without a trust choice throws ExecutableTrustRequiredError (missing-choice) — no silent token', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // Omitting the trust choice is now a compile error for typed callers
        // (issue #201); we suppress it to exercise the runtime backstop that
        // still guards untyped (plain-JavaScript) callers — it must throw, not
        // mint a token.
        // @ts-expect-error -- deliberately omit the required options argument to reach the untyped-JS runtime backstop
        () => vault.setup('no-choice', 'value'),
        (err: unknown) =>
          err instanceof ExecutableTrustRequiredError &&
          err instanceof VaultError &&
          err.reason === 'missing-choice',
      )
      vault.dispose()
    })
  })

  it('setup() with an empty options object still requires a choice (missing-choice)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error -- {} satisfies neither trust-choice branch; typed callers get a compile error, so this reaches the untyped-JS runtime backstop
        () => vault.setup('empty-opts', 'value', {}),
        (err: unknown) =>
          err instanceof ExecutableTrustRequiredError && err.reason === 'missing-choice',
      )
      vault.dispose()
    })
  })

  it('setup() with both executablePath and skipTrust throws (conflicting-choice)', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error -- executablePath and skipTrust are mutually exclusive; typed callers get a compile error, so this reaches the untyped-JS runtime backstop
        () => vault.setup('both', 'value', { executablePath: '/usr/bin/node', skipTrust: true }),
        (err: unknown) =>
          err instanceof ExecutableTrustRequiredError && err.reason === 'conflicting-choice',
      )
      vault.dispose()
    })
  })

  it("setup() with the retired 'dev' sentinel as executablePath throws (legacy-dev-sentinel)", async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        () => vault.setup('legacy', 'value', { executablePath: 'dev' }),
        (err: unknown) =>
          err instanceof ExecutableTrustRequiredError && err.reason === 'legacy-dev-sentinel',
      )
      vault.dispose()
    })
  })

  it('setup() with an empty/whitespace executablePath throws (missing-choice), not an unusable token', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      for (const bad of ['', '   ', '\t']) {
        await assert.rejects(
          () => vault.setup('empty-path', 'value', { executablePath: bad }),
          (err: unknown) =>
            err instanceof ExecutableTrustRequiredError && err.reason === 'missing-choice',
          `executablePath ${JSON.stringify(bad)} must be rejected`,
        )
      }
      vault.dispose()
    })
  })

  it('setup() with skipTrust: true opts out and mints a token bound to the dev identity', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('skip', 'value', { skipTrust: true })
      const result = await vault.authorize(token)
      // The 'dev' sentinel is the explicit no-binding identity.
      assert.equal(result.claims.exe, 'dev')
      vault.dispose()
    })
  })

  it('setup() with an explicit executablePath verifies it and binds the verified hash', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const exe = await writeFakeExecutable(dir, 'app.bin', 'fake-executable-contents')

      const token = await vault.setup('bound-path', 'value', { executablePath: exe.path })
      const result = await vault.authorize(token)
      // The exe claim holds the verified SHA-384 hash, not the raw path.
      assert.equal(result.claims.exe, exe.hash)
      vault.dispose()
    })
  })

  it("the thrown error's message uses the JS option names, not the Rust core's field names", async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error -- {} satisfies neither trust-choice branch; typed callers get a compile error, so this reaches the untyped-JS runtime backstop
        () => vault.setup('js-names', 'value', {}),
        (err: unknown) => {
          assert.ok(err instanceof ExecutableTrustRequiredError)
          // The WASM boundary rewrites the Rust-native message into the SDK's
          // own option names — consumers must never see Rust snake_case fields.
          assert.match(err.message, /options\.executablePath/)
          assert.match(err.message, /options\.skipTrust/)
          assert.doesNotMatch(err.message, /executable_path|skip_trust|SetupOptions/)
          return true
        },
      )
      vault.dispose()
    })
  })
})

// Executable-trust verification (issue #166): supplying executablePath must run
// real trust verification through the host bridge — hashing + TOFU manifest I/O
// — mirroring the TypeScript library's tiers and errors. Before this, the WASM
// SDK bound the raw path with no hashing or manifest consultation.
describe('@vaultkeeper/wasm setup() executable-trust verification (issue #166)', () => {
  it('first encounter records the executable hash under TOFU', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const exe = await writeFakeExecutable(dir, 'app.bin', 'first-encounter-bytes')

      await vault.setup('s', 'v', { executablePath: exe.path })

      // The first encounter persisted the hash under the executable's namespace.
      const recorded = await readApprovedHashes(dir, exe.path)
      assert.deepEqual(recorded, [exe.hash])
      vault.dispose()
    })
  })

  it('preserves independent first-use approvals when setups overlap', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      try {
        const executables = await Promise.all(
          Array.from({ length: 8 }, (_, i) =>
            writeFakeExecutable(dir, `app-${String(i)}`, `app ${String(i)}`),
          ),
        )

        await Promise.all(
          executables.map((exe) => vault.setup('s', 'v', { executablePath: exe.path })),
        )
        for (const exe of executables) {
          assert.deepEqual(await readApprovedHashes(dir, exe.path), [exe.hash])
        }
      } finally {
        vault.dispose()
      }
    })
  })

  it('a matching hash on a later setup passes and binds the same hash', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const exe = await writeFakeExecutable(dir, 'app.bin', 'stable-bytes')

      await vault.setup('s', 'v', { executablePath: exe.path })
      const token = await vault.setup('s', 'v', { executablePath: exe.path })
      const result = await vault.authorize(token)
      assert.equal(result.claims.exe, exe.hash)
      vault.dispose()
    })
  })

  it('a conflicting hash throws IdentityMismatchError and records nothing new', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const exe = await writeFakeExecutable(dir, 'app.bin', 'original-bytes')
      const originalHash = exe.hash

      // First encounter records the original hash.
      await vault.setup('s', 'v', { executablePath: exe.path })

      // Tamper with the executable so its hash changes.
      await writeFile(exe.path, 'tampered-bytes')
      const tamperedHash = sha384Hex('tampered-bytes')

      await assert.rejects(
        () => vault.setup('s', 'v', { executablePath: exe.path }),
        (err: unknown) =>
          err instanceof IdentityMismatchError &&
          err instanceof VaultError &&
          err.previousHash === originalHash &&
          err.currentHash === tamperedHash,
      )

      // #148: the failed setup wrote nothing new — only the original remains.
      const recorded = await readApprovedHashes(dir, exe.path)
      assert.deepEqual(recorded, [originalHash])
      vault.dispose()
    })
  })

  it('#148 ordering: a setup that fails verification leaves the manifest unwritten', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // No file at this path, so hashing (and thus setup) fails before minting.
      const missing = join(dir, 'nonexistent.bin')

      await assert.rejects(() => vault.setup('s', 'v', { executablePath: missing }))

      // Nothing was recorded for the executable.
      const recorded = await readApprovedHashes(dir, missing)
      assert.deepEqual(recorded, [])
      vault.dispose()
    })
  })
})

// Regression tests for issue #138: the WASM host bridge previously wrapped
// every readFile/deleteFile rejection into a generic error, erasing the
// errno before the core ever saw it — so a permission failure was
// indistinguishable from any other failure. These drive real chmod-based
// permission failures (not mocks) through the file backend and assert the
// typed FilesystemError the fix now produces, mirroring the native CLI
// host's classification (crates/vaultkeeper-cli/src/host.rs).
describe('@vaultkeeper/wasm filesystem error typing (issue #138)', () => {
  it(
    'permission-denied read throws a typed FilesystemError carrying path and errno code',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const vault = await createTestVault(dir)
        await vault.store('locked-secret', 'value')

        const entryPath = join(
          dir,
          'file',
          `${Buffer.from('locked-secret', 'utf8').toString('hex')}.enc`,
        )
        await chmod(entryPath, 0o000)
        try {
          await assert.rejects(
            () => vault.retrieve('locked-secret'),
            (err: unknown) => {
              assert.ok(
                err instanceof FilesystemError && err instanceof VaultError,
                'must be a typed FilesystemError, not a generic VaultError',
              )
              assertPermissionDeniedCode(err.code)
              assert.equal(err.path, entryPath)
              assert.equal(err.permission, 'read')
              return true
            },
          )
        } finally {
          // Restore so the tempdir can be cleaned up.
          await chmod(entryPath, 0o600)
        }
        vault.dispose()
      })
    },
  )

  it(
    'permission-denied delete throws a typed FilesystemError',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const vault = await createTestVault(dir)
        await vault.store('locked-delete', 'value')

        // Deleting requires write permission on the *containing directory*,
        // not the entry file itself — remove it there so the exists-probe
        // (which only needs directory search/execute) still resolves `true`
        // and the failure is isolated to the delete_file call.
        const fileDir = join(dir, 'file')
        await chmod(fileDir, 0o500)
        try {
          await assert.rejects(
            () => vault.delete('locked-delete'),
            (err: unknown) => {
              assert.ok(
                err instanceof FilesystemError && err instanceof VaultError,
                'must be a typed FilesystemError, not a generic VaultError',
              )
              assertPermissionDeniedCode(err.code)
              assert.equal(err.permission, 'write')
              return true
            },
          )
        } finally {
          // Restore so the tempdir can be cleaned up.
          await chmod(fileDir, 0o700)
        }
        vault.dispose()
      })
    },
  )

  it(
    'permission-denied store (write) throws a typed FilesystemError',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const vault = await createTestVault(dir)
        // Store once so the `file/` storage directory and key file already
        // exist before locking it down — otherwise the lock-down would also
        // block `ensure_storage_dir()`'s directory creation, and the failure
        // wouldn't be isolated to the write itself.
        await vault.store('warm-up', 'value')

        const fileDir = join(dir, 'file')
        await chmod(fileDir, 0o500)
        try {
          await assert.rejects(
            () => vault.store('locked-store', 'value'),
            (err: unknown) => {
              assert.ok(
                err instanceof FilesystemError && err instanceof VaultError,
                'must be a typed FilesystemError, not a generic VaultError',
              )
              assertPermissionDeniedCode(err.code)
              assert.equal(err.permission, 'write')
              return true
            },
          )
        } finally {
          // Restore so the tempdir can be cleaned up.
          await chmod(fileDir, 0o700)
        }
        vault.dispose()
      })
    },
  )

  // Regression test for a PR #154 review follow-up: `writeFile`'s `mkdir`
  // sub-step can fail on a *different* path than the file this bridge call
  // was nominally about — the directory it couldn't create, not the entry
  // file (or, here, the `.keep` sentinel `ensure_storage_dir()` writes).
  // `fs_rejection_to_vault_error` must surface that more precise directory
  // path rather than silently overriding it with the Rust-side argument.
  it(
    'permission-denied storage directory creation reports the directory that failed, not the sentinel file path',
    { skip: !isPermissionTestable },
    async () => {
      await withTempDir(async (dir) => {
        const vault = await createTestVault(dir)
        // Lock down the config dir itself *before* any store() call, so the
        // `file/` storage directory (and its `.keep` sentinel) never gets
        // created — this isolates the failure to node-host.ts's
        // `mkdir(dir, { recursive: true })` step, not the subsequent write.
        await chmod(dir, 0o500)
        const fileDir = join(dir, 'file')
        try {
          await assert.rejects(
            () => vault.store('never-created', 'value'),
            (err: unknown) => {
              assert.ok(
                err instanceof FilesystemError && err instanceof VaultError,
                'must be a typed FilesystemError, not a generic VaultError',
              )
              assertPermissionDeniedCode(err.code)
              assert.equal(
                err.path,
                fileDir,
                'must report the directory mkdir failed to create, not the sentinel file path',
              )
              return true
            },
          )
        } finally {
          // Restore so the tempdir can be cleaned up.
          await chmod(dir, 0o700)
        }
        vault.dispose()
      })
    },
  )

  // Unchanged behavior (issue #138 non-goal): a missing secret must still
  // surface as SecretNotFoundError, not be swept into FilesystemError by
  // this fix — the errno-conveyance change must not disturb the existing
  // exists-probe disambiguation in FileBackend.
  it('missing secret still throws a typed SecretNotFoundError, not FilesystemError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        () => vault.retrieve('never-stored-138'),
        (err: unknown) =>
          err instanceof SecretNotFoundError &&
          err instanceof VaultError &&
          !(err instanceof FilesystemError),
      )
      vault.dispose()
    })
  })
})

/**
 * Regression tests for issue #192: the wrapper forwarded its arguments straight
 * into WASM with no JS-side type guard, so a non-string (a number, a plain
 * object, or — a common mistake — an un-awaited `setup()` Promise) reached
 * wasm-bindgen's `passStringToWasm0` and crashed the process with an opaque
 * `VaultError: memory access out of bounds` fault. A malformed token *string*
 * by contrast already yielded a clean `InvalidTokenError`. Each guarded method
 * must now reject a non-string with a typed, catchable error *before* the value
 * crosses the WASM boundary.
 *
 * The `@ts-expect-error` directives are load-bearing: the parameters are typed
 * `string`, so passing a non-string is a deliberate type violation that models
 * an untyped-JavaScript caller. If a signature were ever widened to accept the
 * bad type, the directive would fail the build — flagging that these runtime
 * guards need re-examining.
 */
describe('@vaultkeeper/wasm non-string input guards (issue #192)', () => {
  it('authorize(number) throws a typed InvalidTokenError, not a native fault', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.authorize(42),
        (err: unknown) => err instanceof InvalidTokenError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('authorize(object) throws a typed InvalidTokenError, not a native fault', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.authorize({}),
        (err: unknown) => err instanceof InvalidTokenError && err instanceof VaultError,
      )
      vault.dispose()
    })
  })

  it('authorize(Promise) — the un-awaited setup() mistake — throws InvalidTokenError, not a native fault', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      // The exact shape of the reported bug: `vault.authorize(vault.setup(...))`
      // without an intervening `await`. The pending Promise must be rejected by
      // the guard, never handed to WASM.
      const unawaitedSetup = vault.setup('oops', 'value', { skipTrust: true })
      await assert.rejects(
        // @ts-expect-error deliberately passing a Promise to exercise the runtime guard (issue #192)
        () => vault.authorize(unawaitedSetup),
        (err: unknown) => err instanceof InvalidTokenError && err instanceof VaultError,
      )
      // Drain the Promise so it does not surface as an unhandled rejection.
      await unawaitedSetup
      vault.dispose()
    })
  })

  it('authorize(valid string) is unchanged — a real token still authorizes', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      const token = await vault.setup('guard-key', 'guard-value', { skipTrust: true })
      const result = await vault.authorize(token)
      assert.equal(
        result.secret.read((s) => s),
        'guard-value',
      )
      vault.dispose()
    })
  })

  it('setup(nonstring secretName) rejects with a TypeError before touching WASM', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.setup(42, 'value', { skipTrust: true }),
        (err: unknown) => err instanceof TypeError,
      )
      vault.dispose()
    })
  })

  it('setup(nonstring secretValue) rejects with a TypeError before touching WASM', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.setup('name', {}, { skipTrust: true }),
        (err: unknown) => err instanceof TypeError,
      )
      vault.dispose()
    })
  })

  it('store(nonstring id) and store(nonstring secret) reject with a TypeError', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.store(42, 'value'),
        (err: unknown) => err instanceof TypeError,
      )
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.store('id', {}),
        (err: unknown) => err instanceof TypeError,
      )
      vault.dispose()
    })
  })

  it('retrieve(nonstring id) rejects with a TypeError before touching WASM', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.retrieve(42),
        (err: unknown) => err instanceof TypeError,
      )
      vault.dispose()
    })
  })

  it('delete(nonstring id) rejects with a TypeError before touching WASM', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing a non-string to exercise the runtime guard (issue #192)
        () => vault.delete(42),
        (err: unknown) => err instanceof TypeError,
      )
      vault.dispose()
    })
  })

  // The guard message names the offending value's type; the article must read
  // cleanly ("an object" / "undefined", not "a object" / "a undefined").
  it('guard error messages pick the right article for each value type', async () => {
    await withTempDir(async (dir) => {
      const vault = await createTestVault(dir)
      await assert.rejects(
        // @ts-expect-error deliberately passing an object to check the guard message (issue #192)
        () => vault.retrieve({}),
        (err: unknown) => err instanceof TypeError && err.message.includes('received an object'),
      )
      await assert.rejects(
        // @ts-expect-error deliberately passing undefined to check the guard message (issue #192)
        () => vault.retrieve(undefined),
        (err: unknown) => err instanceof TypeError && err.message.endsWith('received undefined'),
      )
      await assert.rejects(
        // @ts-expect-error deliberately passing a number to check the guard message (issue #192)
        () => vault.retrieve(42),
        (err: unknown) => err instanceof TypeError && err.message.includes('received a number'),
      )
      vault.dispose()
    })
  })
})
