/**
 * Integration tests for cross-process key persistence (issue #59).
 *
 * Each `VaultKeeper.init({ configDir })` below models a separate CLI process:
 * it loads its configuration from the shared config directory (no injected
 * `config`/`backend`), so key material is persisted to and reloaded from disk.
 * A token minted by one instance must authorize in a later instance, the
 * rotation grace-period guard must survive across instances, and a revoked key
 * must surface `KeyRevokedError` — not a generic failure.
 *
 * Uses the real Node crypto file backend under isolated temp directories; dev
 * mode is used for identity so no trust manifest or real executable is needed.
 *
 * @see https://github.com/mike-north/vaultkeeper/issues/59
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import { VaultKeeper } from '../../src/vault.js'
import { registerBuiltinBackends } from '../../src/backend/register-builtins.js'
import {
  DecryptionError,
  FilesystemError,
  KeyRevokedError,
  RotationInProgressError,
} from '../../src/errors.js'
import { publishFile, publishKeyFile } from '../../src/util/publish-file.js'
import { createToken } from '../../src/jwe/token.js'
import type { VaultClaims } from '../../src/types.js'
import { decodeProtectedHeader } from 'jose'

vi.mock('node:fs/promises', async (original) => ({
  ...(await original<typeof fs>()),
}))
vi.mock('node:os', async (original) => ({ ...(await original<typeof os>()) }))

/** Hold both operations after the real filesystem reports absence. */
async function overlapMissingReads(paths: string[]): Promise<void> {
  const real = await vi.importActual<typeof fs>('node:fs/promises')
  const gates = new Map(
    paths.map((file) => {
      let release: () => void = () => undefined
      const promise = new Promise<void>((resolve) => {
        release = resolve
      })
      return [file, { promise, release, seen: 0 }]
    }),
  )
  // Key files are read through one handle (see readFileThroughHandle), so
  // absence surfaces from `open`.
  vi.spyOn(fs, 'open').mockImplementation(async (file, flags, mode) => {
    try {
      return await real.open(file, flags, mode)
    } catch (err) {
      const gate = typeof file === 'string' ? gates.get(file) : undefined
      if (gate !== undefined && err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        gate.seen++
        if (gate.seen === 2) gate.release()
        await gate.promise
      }
      throw err
    }
  })
}

const SECRET_NAME = 'API_KEY'
const SECRET_VALUE = 's3cr3t-value'

let configDir = ''
let secretsDir = ''

async function writeConfig(gracePeriodDays: number): Promise<void> {
  const config = {
    version: 1,
    backends: [{ type: 'file', enabled: true, path: secretsDir }],
    keyRotation: { gracePeriodDays },
    defaults: { ttlMinutes: 60, trustTier: 3 },
    developmentMode: { executables: ['dev'] },
  }
  await fs.writeFile(path.join(configDir, 'config.json'), JSON.stringify(config), {
    mode: 0o600,
  })
}

/** A fresh vault built from the shared config dir — models a new process. */
function newProcess(): Promise<VaultKeeper> {
  return VaultKeeper.init({ skipDoctor: true, configDir })
}

beforeEach(async () => {
  registerBuiltinBackends()
  configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-persist-cfg-'))
  secretsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-persist-secrets-'))
  await writeConfig(7)
})

afterEach(async () => {
  vi.restoreAllMocks()
  await fs.rm(configDir, { recursive: true, force: true })
  await fs.rm(secretsDir, { recursive: true, force: true })
})

describe('cross-process token reuse (criterion 2)', () => {
  it('authorizes a token minted by an earlier instance in a later instance', async () => {
    const minter = await newProcess()
    await minter.store(SECRET_NAME, SECRET_VALUE)
    const jwe = await minter.setup(SECRET_NAME, { skipTrust: true })

    // A brand-new instance (fresh KeyManager) reloads the persisted keys.
    const authorizer = await newProcess()
    const { token, vaultResponse } = await authorizer.authorize(jwe)
    expect(vaultResponse.keyStatus).toBe('current')

    let secret: string | undefined
    authorizer.getSecret(token).read((buf) => {
      secret = buf.toString('utf8')
    })
    expect(secret).toBe(SECRET_VALUE)
  })

  it('persists a keys.enc file under the config dir', async () => {
    await newProcess()
    const entries = await fs.readdir(configDir)
    expect(entries).toContain('keys.enc')
  })
})

describe('cross-process rotation guard (criterion 5)', () => {
  it('rejects a second rotation while the previous rotation is still in grace', async () => {
    const first = await newProcess()
    await first.rotateKey()

    // A separate instance sees the persisted grace period and refuses to rotate.
    const second = await newProcess()
    await expect(second.rotateKey()).rejects.toBeInstanceOf(RotationInProgressError)
  })
})

describe('same-process rotation (issue #382)', () => {
  it('authorizes a pre-rotation token as previous while setup and authorize overlap', async () => {
    const vault = await newProcess()
    await vault.store(SECRET_NAME, SECRET_VALUE)
    const oldJwe = await vault.setup(SECRET_NAME, { skipTrust: true })
    const oldKid = decodeProtectedHeader(oldJwe).kid

    // Overlap the rotation with token work on the same instance: in-flight
    // crypto must not see the displaced key wiped underneath it.
    const [, during] = await Promise.all([
      vault.rotateKey(),
      vault.authorize(oldJwe),
      vault.setup(SECRET_NAME, { skipTrust: true }),
    ])
    expect(['current', 'previous']).toContain(during.vaultResponse.keyStatus)

    const [after, newJwe] = await Promise.all([
      vault.authorize(oldJwe),
      vault.setup(SECRET_NAME, { skipTrust: true }),
    ])
    expect(after.vaultResponse.keyStatus).toBe('previous')
    let secret: string | undefined
    vault.getSecret(after.token).read((buf) => {
      secret = buf.toString('utf8')
    })
    expect(secret).toBe(SECRET_VALUE)
    expect((await vault.authorize(newJwe)).vaultResponse.keyStatus).toBe('current')

    // Displaced buffers are wiped, never used as keys: a token sealed under
    // an all-zero key for either kid must not authorize.
    const now = Math.floor(Date.now() / 1000)
    const claims = {
      jti: 'forged',
      exp: now + 3600,
      iat: now,
      sub: SECRET_NAME,
      exe: 'dev',
      use: null,
      tid: 3,
      ref: SECRET_NAME,
    } satisfies VaultClaims
    const newKid = decodeProtectedHeader(newJwe).kid
    for (const kid of [oldKid, newKid]) {
      expect(kid).toBeTypeOf('string')
      const forged = await createToken(new Uint8Array(32), claims, { kid: kid ?? '' })
      await expect(vault.authorize(forged)).rejects.toThrow()
    }
  })
})

describe('bootstrap over unusable key state (issue #383)', () => {
  async function stateFiles(): Promise<Buffer[]> {
    return Promise.all(['keys.enc', '.keys.wrap'].map((f) => fs.readFile(path.join(configDir, f))))
  }

  it('refuses a mismatched wrapping key and leaves both files byte-for-byte unchanged', async () => {
    const vault = await newProcess()
    await vault.store(SECRET_NAME, SECRET_VALUE)
    const jwe = await vault.setup(SECRET_NAME, { skipTrust: true })
    await fs.writeFile(path.join(configDir, '.keys.wrap'), Buffer.alloc(32, 0x5a), { mode: 0o600 })
    const before = await stateFiles()

    const error: unknown = await newProcess().catch((err: unknown) => err)
    expect(error).toBeInstanceOf(DecryptionError)
    expect(error instanceof Error ? error.message : '').toContain('will not replace it')
    expect(await stateFiles()).toEqual(before)

    // The instance opened before the damage still holds the original keys.
    expect((await vault.authorize(jwe)).vaultResponse.keyStatus).toBe('current')
  })

  it.skipIf(process.platform === 'win32')(
    'refuses a FIFO at keys.enc instead of blocking or replacing it',
    async () => {
      await newProcess()
      const statePath = path.join(configDir, 'keys.enc')
      await fs.unlink(statePath)
      await promisify(execFile)('mkfifo', [statePath])

      await expect(newProcess()).rejects.toThrow(/not a regular file/)
      expect((await fs.lstat(statePath)).isFIFO()).toBe(true)
    },
  )
})

describe('revoked-key error accuracy (criterion 4)', () => {
  it('surfaces KeyRevokedError when authorizing a token whose key was revoked', async () => {
    const minter = await newProcess()
    await minter.store(SECRET_NAME, SECRET_VALUE)
    const jwe = await minter.setup(SECRET_NAME, { skipTrust: true })

    // Revoke in a second process: the minting key is discarded and replaced.
    const revoker = await newProcess()
    await revoker.revokeKey()

    // A third process cannot resolve the revoked kid — the error is specific.
    const authorizer = await newProcess()
    await expect(authorizer.authorize(jwe)).rejects.toBeInstanceOf(KeyRevokedError)
  })
})

describe('token keys in an open vault', () => {
  /** Seed the shared store and return a reader already using the original key. */
  async function openReader() {
    const writer = await newProcess()
    await writer.store(SECRET_NAME, SECRET_VALUE)
    const reader = await newProcess()
    const mint = () => reader.setup(SECRET_NAME, { skipTrust: true })
    return { reader, writer, mint, original: await mint() }
  }

  it('adopts a revocation on the first mint and refuses the revoked token', async () => {
    const { reader, writer, mint, original } = await openReader()
    await writer.revokeKey()

    const replacement = await mint()
    expect(decodeProtectedHeader(replacement).kid).not.toBe(decodeProtectedHeader(original).kid)
    await expect(writer.authorize(replacement)).resolves.toMatchObject({
      vaultResponse: { keyStatus: 'current' },
    })
    await expect(reader.authorize(original)).rejects.toThrow(/key.*revoked.*new token/i)
  })

  it.skipIf(process.platform !== 'darwin')(
    'reloads a replacement key state published without inherited ACLs',
    async () => {
      const { reader, writer, mint, original } = await openReader()
      const run = promisify(execFile)
      await run('/bin/chmod', [
        '+a',
        'everyone allow read,file_inherit,directory_inherit',
        configDir,
      ])
      await writer.revokeKey()

      const state = path.join(configDir, 'keys.enc')
      expect((await fs.stat(state)).mode & 0o777).toBe(0o600)
      const { stdout } = await run('/bin/ls', ['-led', state])
      expect(stdout).not.toMatch(/\n\s*\d+:/u)

      const replacement = await mint()
      expect(decodeProtectedHeader(replacement).kid).not.toBe(decodeProtectedHeader(original).kid)
      await expect(writer.authorize(replacement)).resolves.toMatchObject({
        vaultResponse: { keyStatus: 'current' },
      })
      await expect(reader.authorize(original)).rejects.toBeInstanceOf(KeyRevokedError)
    },
  )

  it('recognizes an atomic replacement with the same size and mtime and honors grace', async () => {
    const { writer } = await openReader()
    await writer.revokeKey()
    const original = await writer.setup(SECRET_NAME, { skipTrust: true })
    const state = path.join(configDir, 'keys.enc')
    // Successive revocations each hold one key and a single-digit generation.
    // Give both files the same mtime so only file identity distinguishes them.
    const fixedTime = new Date('2025-01-01T00:00:00Z')
    await fs.utimes(state, fixedTime, fixedTime)
    const reader = await newProcess()
    const before = await fs.stat(state)
    await writer.revokeKey()
    await fs.utimes(state, fixedTime, fixedTime)
    const after = await fs.stat(state)
    expect(after.size).toBe(before.size)
    expect(after.mtimeMs).toBe(before.mtimeMs)
    await expect(reader.authorize(original)).rejects.toBeInstanceOf(KeyRevokedError)

    const graceToken = await writer.setup(SECRET_NAME, { skipTrust: true })
    await writer.rotateKey()
    const { vaultResponse } = await reader.authorize(graceToken)
    expect(vaultResponse.keyStatus).toBe('previous')
    expect(vaultResponse.rotatedJwt).toBeTypeOf('string')
    expect(decodeProtectedHeader(vaultResponse.rotatedJwt ?? '').kid).toBe(
      decodeProtectedHeader(await writer.setup(SECRET_NAME, { skipTrust: true })).kid,
    )
  })

  it('refuses both operations when checking or loading the store fails', async () => {
    const { reader, mint, original } = await openReader()
    const state = path.join(configDir, 'keys.enc')
    await fs.rename(state, `${state}.saved`)
    for (const operation of [() => reader.authorize(original), mint]) {
      const failure = await operation().catch((error: unknown) => error)
      expect(failure).toBeInstanceOf(FilesystemError)
      expect(failure).toHaveProperty('message', expect.stringMatching(/keys\.enc.*restore.*retry/i))
    }
    await fs.writeFile(state, 'damaged key state')
    for (const operation of [() => reader.authorize(original), mint]) {
      const failure = await operation().catch((error: unknown) => error)
      expect(failure).toBeInstanceOf(DecryptionError)
      expect(failure).toHaveProperty('message', expect.stringMatching(/keys\.enc.*restore/is))
    }
  })

  it('stats the unchanged store once per operation and does not reopen it', async () => {
    const { reader, mint, original } = await openReader()
    const state = path.join(configDir, 'keys.enc')
    const stat = vi.spyOn(fs, 'stat')
    const open = vi.spyOn(fs, 'open')
    await reader.authorize(original)
    await mint()
    expect(stat.mock.calls.filter(([file]) => file === state)).toHaveLength(2)
    expect(open.mock.calls.filter(([file]) => file === state)).toHaveLength(0)
  })

  it('keeps the verified snapshot when a mutation is refused before publishing', async () => {
    const { reader, writer, mint } = await openReader()
    await writer.rotateKey()
    await mint()
    await expect(reader.rotateKey()).rejects.toBeInstanceOf(RotationInProgressError)

    const state = path.join(configDir, 'keys.enc')
    const open = vi.spyOn(fs, 'open')
    await mint()
    expect(open.mock.calls.filter(([file]) => file === state)).toHaveLength(0)
  })
})

describe('overlapping first use', () => {
  it.skipIf(process.platform === 'win32')(
    'refuses key bytes when the filesystem does not apply the required mode',
    async () => {
      const real = await vi.importActual<typeof fs>('node:fs/promises')
      const dest = path.join(configDir, 'unsafe.key')
      vi.spyOn(fs, 'open').mockImplementation(async (...args) => {
        const file = await real.open(...args)
        if (args[1] === 'wx') {
          await file.chmod(0o644)
          vi.spyOn(file, 'chmod').mockResolvedValue(undefined)
          vi.spyOn(file, 'writeFile').mockRejectedValue(
            new Error('key bytes reached a non-private stage'),
          )
        }
        return file
      })
      const result = await publishKeyFile(dest, Buffer.alloc(32), 'test key', 'atomic').catch(
        (error: unknown) => error,
      )
      expect(result).toBeInstanceOf(FilesystemError)
      expect(result).toHaveProperty('message', expect.stringContaining('owner-only mode'))
      expect(await fs.readdir(configDir)).toEqual(['config.json'])
    },
  )

  it('does not change POSIX permissions on Windows', async () => {
    vi.spyOn(os, 'platform').mockReturnValue('win32')
    const real = await vi.importActual<typeof fs>('node:fs/promises')
    let chmodCalled = false
    vi.spyOn(fs, 'open').mockImplementation(async (...args) => {
      const handle = await real.open(...args)
      vi.spyOn(handle, 'chmod').mockImplementation(() => {
        chmodCalled = true
        return Promise.resolve()
      })
      return handle
    })
    await publishFile(path.join(configDir, 'test-file'), 'content', 'test file')
    expect(chmodCalled).toBe(false)
  })
  it.skipIf(process.platform === 'win32')(
    'reopens owner-readable files under a restrictive umask',
    async () => {
      await fs.mkdir(path.join(configDir, 'file'))
      await fs.writeFile(
        path.join(configDir, 'config.json'),
        JSON.stringify({
          version: 1,
          backends: [{ type: 'file', enabled: true, path: path.join(configDir, 'file') }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }),
      )
      const fixture = fileURLToPath(
        new URL('../../scripts/restrictive-umask-test.mjs', import.meta.url),
      )
      await promisify(execFile)(process.execPath, [fixture, configDir])
    },
  )
  // Without a pre-created `file/`, the backend creates it under the umask.
  // `0o400` would leave it `0o300`, which a non-root owner cannot list, so
  // the sealed-record scan would refuse the very first store.
  it.skipIf(process.platform === 'win32')(
    'creates a listable store directory under a restrictive umask',
    async () => {
      const storeDir = path.join(configDir, 'file')
      await fs.writeFile(
        path.join(configDir, 'config.json'),
        JSON.stringify({
          version: 1,
          backends: [{ type: 'file', enabled: true, path: storeDir }],
          keyRotation: { gracePeriodDays: 7 },
          defaults: { ttlMinutes: 60, trustTier: 3 },
        }),
      )
      const fixture = fileURLToPath(
        new URL('../../scripts/restrictive-umask-test.mjs', import.meta.url),
      )
      await promisify(execFile)(process.execPath, [fixture, configDir])
      expect((await fs.stat(storeDir)).mode & 0o777).toBe(0o700)
    },
  )
  it.skipIf(process.platform === 'win32')(
    'preserves a dangling state symlink without creating a wrapping key',
    async () => {
      const state = path.join(configDir, 'keys.enc')
      await fs.symlink('missing-target', state)
      await expect(newProcess()).rejects.toMatchObject({ name: 'FilesystemError' })
      expect(await fs.readlink(state)).toBe('missing-target')
      await expect(fs.lstat(path.join(configDir, '.keys.wrap'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    },
  )

  it('adopts state published between a missing read and the existence probe', async () => {
    await newProcess()
    const state = path.join(configDir, 'keys.enc')
    const real = await vi.importActual<typeof fs>('node:fs/promises')
    let missed = false
    vi.spyOn(fs, 'open').mockImplementation(async (file, flags, mode) => {
      if (file === state && !missed) {
        missed = true
        const error = new Error('simulated missing read')
        Object.assign(error, { code: 'ENOENT' })
        throw error
      }
      return real.open(file, flags, mode)
    })
    await expect(newProcess()).resolves.toBeInstanceOf(VaultKeeper)
    expect(missed).toBe(true)
  })
  it('reopens both records and authorizes both tokens after concurrent first writes', async () => {
    await overlapMissingReads([
      path.join(configDir, 'keys.enc'),
      path.join(configDir, '.keys.wrap'),
    ])
    const [first, second] = await Promise.all([newProcess(), newProcess()])
    const records = ['first', 'second']
    const writes = await Promise.allSettled([
      first.store('first', 'first'),
      second.store('second', 'second'),
    ])
    for (const [index, result] of writes.entries()) {
      if (result.status === 'rejected') {
        expect(result.reason).toMatchObject({ code: 'EEXIST', permission: 'lock' })
        const vault = [first, second].at(index)
        const id = records.at(index)
        if (vault === undefined || id === undefined) throw new Error('missing writer')
        await vault.store(id, id)
      }
    }
    const tokens = await Promise.all([
      first.setup('first', { skipTrust: true }),
      second.setup('second', { skipTrust: true }),
    ])

    const reopened = await newProcess()
    for (const [index, jwe] of tokens.entries()) {
      const { token } = await reopened.authorize(jwe)
      reopened.getSecret(token).read((secret) => {
        expect(secret.toString('utf8')).toBe(records[index])
      })
    }
  })

  it('reopens both successful file records after concurrent master-key creation', async () => {
    const first = await newProcess()
    const second = await newProcess()
    const writes = await Promise.allSettled([
      first.store('first', 'one'),
      second.store('second', 'two'),
    ])
    for (const [index, result] of writes.entries()) {
      if (result.status === 'rejected') {
        expect(result.reason).toMatchObject({ code: 'EEXIST', permission: 'lock' })
        if (index === 0) await first.store('first', 'one')
        else await second.store('second', 'two')
      }
    }

    const reopened = await newProcess()
    const records: [string, string][] = [
      ['first', 'one'],
      ['second', 'two'],
    ]
    for (const [id, value] of records) {
      const { token } = await reopened.authorize(await reopened.setup(id, { skipTrust: true }))
      reopened.getSecret(token).read((secret) => {
        expect(secret.toString('utf8')).toBe(value)
      })
    }
  })

  it('cleans up staging after publication fails and allows a fresh retry', async () => {
    vi.spyOn(fs, 'link').mockRejectedValueOnce(
      new DecryptionError('Injected publication failure', configDir),
    )
    await expect(newProcess()).rejects.toMatchObject({ name: 'FilesystemError' })
    expect(await fs.readdir(configDir)).toEqual(['config.json'])
    await newProcess()
    expect((await fs.readdir(configDir)).sort()).toEqual(['.keys.wrap', 'config.json', 'keys.enc'])
  })

  it('does not recreate a missing master key when reading a record', async () => {
    const vault = await newProcess()
    await vault.store(SECRET_NAME, SECRET_VALUE)
    const master = path.join(secretsDir, '.key')
    await fs.unlink(master)

    await expect(vault.setup(SECRET_NAME, { skipTrust: true })).rejects.toThrow(DecryptionError)
    await expect(fs.stat(master)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('does not recreate a missing wrapping key when opening persisted token state', async () => {
    await newProcess()
    const wrap = path.join(configDir, '.keys.wrap')
    await fs.unlink(wrap)

    await expect(newProcess()).rejects.toThrow(DecryptionError)
    await expect(fs.stat(wrap)).rejects.toMatchObject({ code: 'ENOENT' })
  })
})
