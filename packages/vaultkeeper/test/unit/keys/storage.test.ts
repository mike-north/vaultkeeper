/**
 * Unit tests for persisted KeyManager state (`keys/storage.ts`).
 *
 * Verifies the acceptance-criteria contract for issue #59:
 * - key material persists across "processes" (independent load calls),
 * - it is encrypted at rest (never written as plaintext JSON),
 * - the on-disk files are owner-only (mode 0600),
 * - an expired grace period is dropped on load,
 * - a tampered/corrupt envelope degrades to "no state" rather than crashing.
 *
 * @see https://github.com/mike-north/vaultkeeper/issues/59
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { FilesystemError } from '../../../src/errors.js'
import {
  initializeKeyState,
  loadKeyState,
  mutateKeyManager,
  reloadKeyState,
  saveKeyState,
  statKeyState,
} from '../../../src/keys/storage.js'
import { KeyManager } from '../../../src/keys/manager.js'
import { encryptGcm } from '../../../src/util/at-rest.js'
import type { KeyMaterial, KeyStateSnapshot } from '../../../src/keys/types.js'

const renameBarrier = vi.hoisted(() => ({
  enabled: false,
  pending: new Array<{ source: string; release: (fail?: boolean) => void }>(),
}))

// Faults apply only to the next exclusively created key-state staging file.
const stageFault = vi.hoisted(() => ({
  write: false,
  close: false,
  path: '',
  writeError: Object.assign(new Error('disk full'), { code: 'ENOSPC' }),
  closeError: Object.assign(new Error('close failed'), { code: 'EIO' }),
}))

// Exercise the native limit on macOS and model it elsewhere so CI covers the same boundary.
const pathLimit = vi.hoisted(() => ({ enabled: false }))

/** Reject paths that cannot fit in macOS's 1,024-byte buffer with a terminating NUL. */
function checkPathLimit(...paths: fs.PathLike[]): void {
  if (pathLimit.enabled && paths.some((file) => Buffer.byteLength(String(file)) >= 1024)) {
    throw Object.assign(new Error('path too long'), { code: 'ENAMETOOLONG' })
  }
}

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>()
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>): Promise<fs.FileHandle> => {
      checkPathLimit(args[0])
      const handle = await actual.open(...args)
      const isLock = String(args[0]).endsWith('keys.enc.lock')
      if (args[1] === 'wx' && !isLock && (stageFault.write || stageFault.close)) {
        stageFault.path = String(args[0])
        if (stageFault.write) {
          vi.spyOn(handle, 'writeFile').mockImplementation(async () => {
            await handle.write('partial')
            throw stageFault.writeError
          })
        }
        if (stageFault.close) {
          const close = handle.close.bind(handle)
          vi.spyOn(handle, 'close').mockImplementation(async () => {
            await close()
            throw stageFault.closeError
          })
        }
      }
      return handle
    },
    link: async (...args: Parameters<typeof actual.link>): Promise<void> => {
      checkPathLimit(...args)
      await actual.link(...args)
    },
    rename: async (...args: Parameters<typeof actual.rename>): Promise<void> => {
      checkPathLimit(...args)
      // Hold only key-state publications. The lock's own release renames
      // `keys.enc.lock` aside before removing it, and must not be held.
      const isLockRename = path.basename(String(args[0])).startsWith('keys.enc.lock')
      if (renameBarrier.enabled && !isLockRename) {
        const fail = await new Promise<boolean>((resolve) => {
          renameBarrier.pending.push({
            source: String(args[0]),
            release: (fail = false) => {
              resolve(fail)
            },
          })
        })
        if (fail) {
          await actual.rename(args[0], path.join(String(args[1]), 'missing', 'keys.enc'))
          return
        }
      }
      await actual.rename(...args)
    },
  }
})

const CREATED_AT = new Date('2024-01-15T10:30:00.000Z')

function makeKey(id: string, byte: number): KeyMaterial {
  return { id, key: new Uint8Array(32).fill(byte), createdAt: CREATED_AT }
}

/** Replace an existing store's key material through the locked update path. */
async function replaceKeyState(configDir: string, snapshot: KeyStateSnapshot): Promise<void> {
  await mutateKeyManager(configDir, new KeyManager(false), (manager) => {
    manager.hydrate(snapshot)
  })
}

/** Fill the path budget with components below the filesystem's per-name limit. */
function directoryAtByteLength(base: string, targetLength: number): string {
  let target = base
  while (Buffer.byteLength(target) < targetLength) {
    const remaining = targetLength - Buffer.byteLength(target) - 1
    const length = remaining === 201 ? 199 : Math.min(remaining, 200)
    target = path.join(target, 'a'.repeat(length))
  }
  expect(Buffer.byteLength(target)).toBe(targetLength)
  return target
}

let dir: string

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-keystore-'))
})

afterEach(async () => {
  stageFault.write = false
  stageFault.close = false
  stageFault.path = ''
  pathLimit.enabled = false
  await fs.rm(dir, { recursive: true, force: true })
})

it('refuses to reuse a fingerprint once another name points to the token state inode', async () => {
  const state = path.join(dir, 'keys.enc')
  const alias = path.join(dir, 'keys.enc.alias')
  await fs.writeFile(state, 'key state')
  const fingerprint = await statKeyState(dir)
  await fs.link(state, alias)
  const error: unknown = await statKeyState(dir).catch((err: unknown) => err)
  expect(error).toBeInstanceOf(FilesystemError)
  expect(error).toMatchObject({ code: 'EMLINK' })
  const message = error instanceof Error ? error.message : ''
  expect(message).toMatch(/keys\.enc.*hard link.*outside the store.*remove the extra/)
  expect(message).toContain(process.platform === 'win32' ? 'fsutil hardlink list' : '-samefile')
  expect(message).not.toContain('..')
  expect(message).not.toContain('Restore access to keys.enc')
  await fs.unlink(alias)
  await expect(statKeyState(dir)).resolves.toEqual(fingerprint)
})

it('preserves the wrapping key path and its single recovery instruction when reloading state', async () => {
  await saveKeyState(dir, { current: makeKey('current', 1) })
  const wrap = path.join(dir, '.keys.wrap')
  await fs.link(wrap, path.join(dir, 'wrap.alias'))
  const original: unknown = await loadKeyState(dir).catch((err: unknown) => err)
  const reloaded: unknown = await reloadKeyState(dir).catch((err: unknown) => err)
  expect(reloaded).toBeInstanceOf(FilesystemError)
  expect(reloaded).toMatchObject({ code: 'EMLINK', path: wrap })
  expect(reloaded instanceof Error ? reloaded.message : '').toBe(
    original instanceof Error ? original.message : '',
  )
})

describe('saveKeyState / loadKeyState round-trip', () => {
  it.each([
    { targetLength: 1004, state: 'fresh' },
    { targetLength: 1004, state: 'corrupt' },
    { targetLength: 1009, state: 'fresh' },
    { targetLength: 1009, state: 'corrupt' },
    { targetLength: 1009, state: 'interrupted repair' },
  ])(
    'saves and reloads a $state store in a $targetLength-byte config directory',
    async ({ targetLength, state }) => {
      // Resolve the temp root's symlinks so kernel path expansion does not add bytes.
      const target = directoryAtByteLength(await fs.realpath(dir), targetLength)
      const wrapPath = path.join(target, '.keys.wrap')
      const candidate = Buffer.alloc(32, 0x42)
      if (state !== 'fresh') {
        await fs.mkdir(target, { recursive: true })
        await fs.writeFile(wrapPath, Buffer.alloc(1))
      }
      if (state === 'interrupted repair') {
        await fs.writeFile(`${wrapPath}.r`, candidate, { mode: 0o600 })
      }
      const snapshot = { current: makeKey('k-boundary', 0x42) }
      pathLimit.enabled = process.platform !== 'darwin'
      await saveKeyState(target, snapshot)
      expect(await loadKeyState(target)).toEqual(snapshot)
      expect((await fs.readFile(wrapPath)).byteLength).toBe(32)
      expect((await fs.readdir(target)).sort()).toEqual(['.keys.wrap', 'keys.enc'])
      if (state === 'interrupted repair') {
        expect(await fs.readFile(wrapPath)).toEqual(candidate)
      }
    },
  )
  it.each([
    { write: true, code: 'ENOSPC', cause: stageFault.writeError },
    { write: false, code: 'EIO', cause: stageFault.closeError },
  ])(
    'preserves the primary staging error when write failure is $write',
    async ({ write, code, cause }) => {
      const initial = { current: makeKey('k-initial', 0x10) }
      await saveKeyState(dir, initial)
      stageFault.write = write
      stageFault.close = true

      const result = await replaceKeyState(dir, { current: makeKey('k-next', 0x11) }).catch(
        (error: unknown) => error,
      )
      expect(result).toBeInstanceOf(FilesystemError)
      expect(result).toMatchObject({
        name: 'FilesystemError',
        code,
        cause,
        path: stageFault.path,
      })
      if (process.platform === 'darwin') {
        const stageDir = path.dirname(stageFault.path)
        expect(path.dirname(stageDir)).toBe(dir)
        expect(path.basename(stageFault.path)).toBe('c')
        await expect(fs.stat(stageDir)).rejects.toMatchObject({ code: 'ENOENT' })
      } else {
        expect(path.dirname(stageFault.path)).toBe(dir)
        expect(path.basename(stageFault.path)).toMatch(/^\.[A-Za-z0-9_-]{12}$/)
      }
      await expect(fs.stat(stageFault.path)).rejects.toMatchObject({ code: 'ENOENT' })
      expect(await loadKeyState(dir)).toEqual(initial)
    },
  )
  it('persists the current key so a later load resolves the same id and bytes', async () => {
    const current = makeKey('k-1-aaaa', 0x11)
    await saveKeyState(dir, { current })

    const loaded = await loadKeyState(dir)
    expect(loaded?.current.id).toBe('k-1-aaaa')
    expect(loaded?.current.createdAt.toISOString()).toBe(CREATED_AT.toISOString())
    expect(Buffer.from(loaded?.current.key ?? new Uint8Array()).toString('hex')).toBe(
      Buffer.from(current.key).toString('hex'),
    )
  })

  // The file store refuses a linked key (issue #422), but KeyManager's
  // `.keys.wrap` keeps following links, as Rust does.
  it.skipIf(process.platform === 'win32')(
    'still loads key state through a symlinked .keys.wrap',
    async () => {
      const snapshot = { current: makeKey('k-link', 0x33) }
      await saveKeyState(dir, snapshot)
      const wrapPath = path.join(dir, '.keys.wrap')
      const target = path.join(dir, 'elsewhere.wrap')
      await fs.rename(wrapPath, target)
      await fs.symlink(target, wrapPath)

      expect(await loadKeyState(dir)).toEqual(snapshot)
      await replaceKeyState(dir, { current: makeKey('k-next', 0x44) })
      expect((await fs.lstat(wrapPath)).isSymbolicLink()).toBe(true)
      expect((await loadKeyState(dir))?.current.id).toBe('k-next')
    },
  )

  it('returns undefined when no state file exists yet', async () => {
    expect(await loadKeyState(dir)).toBeUndefined()
  })

  it('persists the previous key and grace expiry while the grace period is active', async () => {
    const snapshot: KeyStateSnapshot = {
      current: makeKey('k-2-bbbb', 0x22),
      previous: makeKey('k-1-aaaa', 0x11),
      gracePeriodExpiresAt: Date.now() + 60_000,
    }
    await saveKeyState(dir, snapshot)

    const loaded = await loadKeyState(dir)
    expect(loaded?.previous?.id).toBe('k-1-aaaa')
    expect(loaded?.gracePeriodExpiresAt).toBe(snapshot.gracePeriodExpiresAt)
  })

  it('makes a concurrent update wait for the lock instead of staging alongside', async () => {
    const initial = { current: makeKey('k-initial', 0x10) }
    const first = { current: makeKey('k-first', 0x11) }
    const second = { current: makeKey('k-second', 0x22) }
    await saveKeyState(dir, initial)

    renameBarrier.enabled = true
    const saves: Promise<void>[] = []
    try {
      saves.push(replaceKeyState(dir, first))
      await vi.waitFor(() => {
        expect(renameBarrier.pending).toHaveLength(1)
      })
      saves.push(replaceKeyState(dir, second))
      // The second writer is waiting on keys.enc.lock, not staged.
      await new Promise((resolve) => setTimeout(resolve, 100))
      expect(renameBarrier.pending).toHaveLength(1)
      expect(await loadKeyState(dir)).toEqual(initial)

      renameBarrier.pending[0]?.release()
      await saves[0]
      expect(await loadKeyState(dir)).toEqual(first)
      await vi.waitFor(() => {
        expect(renameBarrier.pending).toHaveLength(2)
      })
      renameBarrier.pending[1]?.release()
      await saves[1]
      expect(await loadKeyState(dir)).toEqual(second)
      for (const stage of renameBarrier.pending) {
        await expect(fs.stat(stage.source)).rejects.toMatchObject({ code: 'ENOENT' })
      }
      await expect(fs.stat(path.join(dir, 'keys.enc.lock'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    } finally {
      renameBarrier.enabled = false
      for (const stage of renameBarrier.pending.splice(0)) stage.release()
      await Promise.allSettled(saves)
    }
  })

  it('cleans up a failed rename, keeps the old state and releases the lock', async () => {
    const initial = { current: makeKey('k-initial', 0x10) }
    const next = { current: makeKey('k-next', 0x11) }
    await saveKeyState(dir, initial)

    renameBarrier.enabled = true
    const save = replaceKeyState(dir, next).catch((error: unknown) => error)
    try {
      await vi.waitFor(() => {
        expect(renameBarrier.pending).toHaveLength(1)
      })
      const failedStage = renameBarrier.pending[0]
      failedStage?.release(true)
      expect(await save).toBeInstanceOf(FilesystemError)
      await expect(fs.stat(failedStage?.source ?? '')).rejects.toMatchObject({ code: 'ENOENT' })
      expect(await loadKeyState(dir)).toEqual(initial)
      await expect(fs.stat(path.join(dir, 'keys.enc.lock'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    } finally {
      renameBarrier.enabled = false
      for (const stage of renameBarrier.pending.splice(0)) stage.release()
      await save
    }
  })
})

describe('grace-period expiry on load', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2024-01-15T10:00:00.000Z'))
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('drops the previous key once the persisted grace period has elapsed', async () => {
    const snapshot: KeyStateSnapshot = {
      current: makeKey('k-2-bbbb', 0x22),
      previous: makeKey('k-1-aaaa', 0x11),
      gracePeriodExpiresAt: Date.now() + 5_000,
    }
    await saveKeyState(dir, snapshot)

    // Advance past the grace period, then load in the "next process".
    vi.setSystemTime(new Date('2024-01-15T10:00:06.000Z'))
    const loaded = await loadKeyState(dir)
    expect(loaded?.current.id).toBe('k-2-bbbb')
    expect(loaded?.previous).toBeUndefined()
    expect(loaded?.gracePeriodExpiresAt).toBeUndefined()
  })
})

describe('encryption at rest and file permissions', () => {
  it('writes the state as an iv:authTag:ciphertext envelope, not plaintext', async () => {
    const current = makeKey('k-secret-id', 0x33)
    await saveKeyState(dir, { current })

    const raw = await fs.readFile(path.join(dir, 'keys.enc'), 'utf8')
    // The key id and base64 key bytes must not appear in cleartext.
    expect(raw).not.toContain('k-secret-id')
    expect(raw).not.toContain(Buffer.from(current.key).toString('base64'))
    // Envelope shape: three base64 segments separated by colons.
    expect(raw.split(':')).toHaveLength(3)
  })

  it('writes the state file and wrapping key owner-only (0600)', async () => {
    // File-mode bits are POSIX-only; skip the assertion on Windows.
    if (process.platform === 'win32') return
    await saveKeyState(dir, { current: makeKey('k-1-aaaa', 0x11) })

    const stateMode = (await fs.stat(path.join(dir, 'keys.enc'))).mode & 0o777
    const wrapMode = (await fs.stat(path.join(dir, '.keys.wrap'))).mode & 0o777
    expect(stateMode).toBe(0o600)
    expect(wrapMode).toBe(0o600)
  })
})

describe('corrupt / tampered state fails closed', () => {
  it('rejects a non-envelope (garbage) state file', async () => {
    await saveKeyState(dir, { current: makeKey('k-1-aaaa', 0x11) })
    await fs.writeFile(path.join(dir, 'keys.enc'), 'not-an-envelope', 'utf8')
    await expect(loadKeyState(dir)).rejects.toMatchObject({ name: 'DecryptionError' })
  })

  it('says how to recover from an unusable keys.enc', async () => {
    await saveKeyState(dir, { current: makeKey('k-1-aaaa', 0x11) })
    const statePath = path.join(dir, 'keys.enc')
    await fs.writeFile(statePath, 'not-an-envelope', 'utf8')
    const error: unknown = await loadKeyState(dir).catch((err: unknown) => err)
    expect(error).toMatchObject({ name: 'DecryptionError', path: statePath })
    const message = error instanceof Error ? error.message : ''
    expect(message).toContain('will not replace it')
    expect(message).toContain('together with the signing/ identities sealed under .keys.wrap')
    expect(message).toContain('from the same backup')
    expect(message).toContain('delete keys.enc to start a fresh key state')
    expect(await fs.readFile(statePath, 'utf8')).toBe('not-an-envelope')
  })

  it('rejects when the ciphertext fails authentication (tampered)', async () => {
    await saveKeyState(dir, { current: makeKey('k-1-aaaa', 0x11) })
    const statePath = path.join(dir, 'keys.enc')
    const envelope = await fs.readFile(statePath, 'utf8')
    const [iv, tag, ct] = envelope.split(':')
    // Flip the ciphertext so GCM authentication fails on decrypt.
    const tampered = Buffer.from(ct ?? '', 'base64')
    if (tampered.length > 0) tampered[0] ^= 0xff
    await fs.writeFile(statePath, `${iv ?? ''}:${tag ?? ''}:${tampered.toString('base64')}`, 'utf8')
    await expect(loadKeyState(dir)).rejects.toMatchObject({ name: 'DecryptionError' })
  })

  it('leaves an invalid wrapping key unchanged', async () => {
    const current = makeKey('k-old-aaaa', 0x11)
    await saveKeyState(dir, { current })
    const wrapPath = path.join(dir, '.keys.wrap')
    await fs.writeFile(wrapPath, Buffer.alloc(7, 0xab), { mode: 0o600 })

    await expect(loadKeyState(dir)).rejects.toMatchObject({ name: 'DecryptionError' })
    await expect(saveKeyState(dir, { current })).rejects.toMatchObject({ name: 'DecryptionError' })
    expect(await fs.readFile(wrapPath)).toEqual(Buffer.alloc(7, 0xab))
  })
})

// Issue #383: existing state that cannot be used is never treated as absent.
// Every rejection says how to recover and leaves both files byte-for-byte as
// they were.
describe('unusable existing state is preserved (issue #383)', () => {
  const statePath = (): string => path.join(dir, 'keys.enc')
  const wrapPath = (): string => path.join(dir, '.keys.wrap')

  /** Each file's bytes, or its type when it is not a regular file (never opened). */
  async function snapshotFiles(): Promise<(Buffer | string)[]> {
    return Promise.all(
      [statePath(), wrapPath()].map(async (file) => {
        const stat = await fs.lstat(file).catch(() => undefined)
        if (stat === undefined) return 'absent'
        if (!stat.isFile()) return stat.isFIFO() ? 'fifo' : 'other'
        return fs.readFile(file)
      }),
    )
  }

  /**
   * `initName`: a non-regular `.keys.wrap` is refused by initialization as a
   * FilesystemError, before the existing keys.enc is even considered.
   */
  async function expectRecoverable(reason: RegExp, initName = 'DecryptionError'): Promise<void> {
    const before = await snapshotFiles()
    const error: unknown = await loadKeyState(dir).catch((err: unknown) => err)
    expect(error).toMatchObject({ name: 'DecryptionError', path: statePath() })
    const message = error instanceof Error ? error.message : ''
    expect(message).toMatch(reason)
    expect(message).toContain('from the same backup')
    await expect(
      initializeKeyState(dir, { current: makeKey('k-fresh', 0x77) }),
    ).rejects.toMatchObject({ name: initName })
    expect(await snapshotFiles()).toEqual(before)
  }

  async function sealRaw(json: string): Promise<void> {
    const wrap = await fs.readFile(wrapPath())
    await fs.writeFile(statePath(), encryptGcm(wrap, json), 'utf8')
  }

  beforeEach(async () => {
    await saveKeyState(dir, { current: makeKey('k-1-aaaa', 0x11) })
  })

  it('rejects a wrapping key that does not authenticate keys.enc', async () => {
    await fs.writeFile(wrapPath(), crypto.randomBytes(32), { mode: 0o600 })
    await expectRecoverable(/cannot be authenticated/)
  })

  it('rejects a missing wrapping key and does not create one', async () => {
    await fs.unlink(wrapPath())
    await expectRecoverable(/Missing key material at .*\.keys\.wrap/)
    await expect(fs.lstat(wrapPath())).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('rejects a truncated wrapping key', async () => {
    await fs.writeFile(wrapPath(), Buffer.alloc(16, 0xab), { mode: 0o600 })
    await expectRecoverable(/expected 32 bytes at .*\.keys\.wrap/)
  })

  it('rejects an authenticated snapshot whose previous key is invalid', async () => {
    const valid = Buffer.alloc(32, 0x22).toString('base64')
    await sealRaw(
      JSON.stringify({
        version: 1,
        current: { id: 'k-2', key: valid, createdAt: CREATED_AT.toISOString() },
        previous: { id: 'k-1', key: 'AAAA', createdAt: CREATED_AT.toISOString() },
        gracePeriodExpiresAt: Date.now() + 60_000,
      }),
    )
    await expectRecoverable(/Invalid previous token key/)
  })

  // An expired previous key can no longer verify anything: it is dropped
  // unparsed, as the Rust core drops it, rather than bricking the store.
  it('drops an invalid previous key whose grace period has expired', async () => {
    const valid = Buffer.alloc(32, 0x22).toString('base64')
    await sealRaw(
      JSON.stringify({
        version: 1,
        current: { id: 'k-2', key: valid, createdAt: CREATED_AT.toISOString() },
        previous: { id: 'k-1', key: 'AAAA', createdAt: 'not a date' },
        gracePeriodExpiresAt: Date.now() - 1,
      }),
    )
    const loaded = await loadKeyState(dir)
    expect(loaded?.current.id).toBe('k-2')
    expect(loaded?.previous).toBeUndefined()
    expect(loaded?.gracePeriodExpiresAt).toBeUndefined()
  })

  it('rejects a previous key without a grace expiry', async () => {
    const valid = Buffer.alloc(32, 0x22).toString('base64')
    await sealRaw(
      JSON.stringify({
        version: 1,
        current: { id: 'k-2', key: valid, createdAt: CREATED_AT.toISOString() },
        previous: { id: 'k-1', key: valid, createdAt: CREATED_AT.toISOString() },
      }),
    )
    await expectRecoverable(/previous and gracePeriodExpiresAt must appear together/)
  })

  it('rejects a grace expiry without a previous key', async () => {
    const valid = Buffer.alloc(32, 0x22).toString('base64')
    await sealRaw(
      JSON.stringify({
        version: 1,
        current: { id: 'k-2', key: valid, createdAt: CREATED_AT.toISOString() },
        gracePeriodExpiresAt: Date.now() + 60_000,
      }),
    )
    await expectRecoverable(/previous and gracePeriodExpiresAt must appear together/)
  })

  it.skipIf(process.platform === 'win32')(
    'rejects a non-regular keys.enc without blocking on it',
    async () => {
      const { execFileSync } = await import('node:child_process')
      await fs.unlink(statePath())
      execFileSync('mkfifo', [statePath()])
      await expectRecoverable(/not a regular file/)
      expect((await fs.lstat(statePath())).isFIFO()).toBe(true)
    },
  )

  it.skipIf(process.platform === 'win32')(
    'rejects a FIFO in place of the wrapping key without blocking on it',
    async () => {
      const { execFileSync } = await import('node:child_process')
      await fs.unlink(wrapPath())
      execFileSync('mkfifo', [wrapPath()])
      const error: unknown = await loadKeyState(dir).catch((err: unknown) => err)
      expect(error).toMatchObject({ name: 'DecryptionError', path: statePath() })
      expect((await fs.lstat(wrapPath())).isFIFO()).toBe(true)
    },
  )

  it('rejects a keys.enc directory as unusable rather than absent', async () => {
    await fs.unlink(statePath())
    await fs.mkdir(statePath())
    await expect(loadKeyState(dir)).rejects.toThrow(/not a regular file.*signing\/ identities/)
    expect((await fs.lstat(statePath())).isDirectory()).toBe(true)
  })

  // Character devices behind a followed link: /dev/zero would never end if
  // read, so this also proves the handle is checked before any read.
  it.skipIf(process.platform === 'win32').each(['/dev/null', '/dev/zero'])(
    'rejects a .keys.wrap link to %s without reading it',
    async (device) => {
      await fs.unlink(wrapPath())
      await fs.symlink(device, wrapPath())
      await expectRecoverable(/not a regular file/, 'FilesystemError')
      expect(await fs.readlink(wrapPath())).toBe(device)
    },
  )

  it('rejects an oversized .keys.wrap as malformed key material', async () => {
    await fs.writeFile(wrapPath(), Buffer.alloc(64 * 1024, 0xab), { mode: 0o600 })
    await expectRecoverable(/expected 32 bytes at .*\.keys\.wrap/)
  })
})

// Issue #383: with no keys.enc yet, a `.keys.wrap` path occupied by something
// other than a regular file is not malformed key material to repair: refuse it
// and leave it in place, as an unusable keys.enc is refused.
describe.skipIf(process.platform === 'win32')('first run over a non-regular .keys.wrap', () => {
  const wrapPath = (): string => path.join(dir, '.keys.wrap')

  it('refuses a FIFO without blocking on it or replacing it', async () => {
    const { execFileSync } = await import('node:child_process')
    execFileSync('mkfifo', [wrapPath()])
    await expect(
      initializeKeyState(dir, { current: makeKey('k-fresh', 0x77) }),
    ).rejects.toMatchObject({ name: 'FilesystemError', message: /not a regular file/ })
    expect((await fs.lstat(wrapPath())).isFIFO()).toBe(true)
    await expect(fs.lstat(path.join(dir, 'keys.enc'))).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('refuses a link to a character device without replacing it', async () => {
    await fs.symlink('/dev/null', wrapPath())
    await expect(
      initializeKeyState(dir, { current: makeKey('k-fresh', 0x77) }),
    ).rejects.toMatchObject({ name: 'FilesystemError' })
    expect(await fs.readlink(wrapPath())).toBe('/dev/null')
    await expect(fs.lstat(path.join(dir, 'keys.enc'))).rejects.toMatchObject({ code: 'ENOENT' })
  })
})

// `.keys.wrap` seals keys.enc, the Rust core's legacy `signing/*.enc`
// identities, and its current `signing/*.sig` identities in the same config
// directory. Initialization must never replace or recreate it underneath them
// (parity with the Rust core's open_key_for_write_unless_sealed).
describe('initializeKeyState never replaces a wrapping key under sealed records', () => {
  it.each([
    { wrap: 'malformed', record: 'keys.enc' },
    { wrap: 'malformed', record: path.join('signing', 'enrolled.enc') },
    { wrap: 'missing', record: 'keys.enc' },
    { wrap: 'missing', record: path.join('signing', 'enrolled.enc') },
    // Every current native enrollment uses `.sig`.
    { wrap: 'missing', record: path.join('signing', 'enrolled.sig') },
  ])('refuses a $wrap wrapping key while $record exists', async ({ wrap, record }) => {
    const wrapPath = path.join(dir, '.keys.wrap')
    await fs.mkdir(path.join(dir, 'signing'), { recursive: true })
    // A directory entry must be an envelope to be sealed under any key.
    const sealed = record === 'keys.enc' ? 'sealed' : encryptGcm(crypto.randomBytes(32), 'sealed')
    await fs.writeFile(path.join(dir, record), sealed, { mode: 0o600 })
    if (wrap === 'malformed') await fs.writeFile(wrapPath, Buffer.alloc(7, 0xab), { mode: 0o600 })

    const error: unknown = await initializeKeyState(dir, { current: makeKey('k-new', 0x22) }).catch(
      (err: unknown) => err,
    )
    expect(error).toMatchObject({ name: 'DecryptionError', path: wrapPath })
    const message = error instanceof Error ? error.message : ''
    expect(message).toContain(
      wrap === 'malformed' ? 'Refusing to replace it' : 'Refusing to create a new key',
    )
    expect(message).toContain('sealed records depend on it')
    expect(message).toContain('to abandon them, delete the records sealed under it')
    expect(message).toContain(path.join(dir, 'keys.enc'))
    expect(message).toContain(path.join(dir, 'signing', '*.enc'))
    if (wrap === 'malformed') {
      expect(await fs.readFile(wrapPath)).toEqual(Buffer.alloc(7, 0xab))
    } else {
      await expect(fs.stat(wrapPath)).rejects.toMatchObject({ code: 'ENOENT' })
    }
    await expect(fs.stat(`${wrapPath}.r`)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('does not count a file-store secret sealed under its own key in a shared signing dir', async () => {
    // A configured file store can share `signing/`; its `.enc` secrets are
    // sealed under `signing/.key`, not `.keys.wrap`.
    const signingDir = path.join(dir, 'signing')
    await fs.mkdir(signingDir, { recursive: true })
    const storeKey = crypto.randomBytes(32)
    await fs.writeFile(path.join(signingDir, '.key'), storeKey, { mode: 0o600 })
    await fs.writeFile(path.join(signingDir, 'secret.enc'), encryptGcm(storeKey, 'value'), {
      mode: 0o600,
    })
    const snapshot = { current: makeKey('k-new', 0x22) }
    expect(await initializeKeyState(dir, snapshot)).toEqual(snapshot)
    expect(await loadKeyState(dir)).toEqual(snapshot)

    // An envelope that does not authenticate under it still fails closed.
    const other = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-signing-'))
    try {
      await fs.mkdir(path.join(other, 'signing'))
      await fs.writeFile(path.join(other, 'signing', '.key'), storeKey, { mode: 0o600 })
      await fs.writeFile(
        path.join(other, 'signing', 'identity.enc'),
        encryptGcm(crypto.randomBytes(32), 'identity'),
        { mode: 0o600 },
      )
      await expect(initializeKeyState(other, snapshot)).rejects.toThrow(
        'Refusing to create a new key',
      )
    } finally {
      await fs.rm(other, { recursive: true, force: true })
    }
  })

  it('does not count a signing entry that is not an envelope', async () => {
    await fs.mkdir(path.join(dir, 'signing'), { recursive: true })
    await fs.writeFile(path.join(dir, 'signing', 'garbage.enc'), 'not an envelope', {
      mode: 0o600,
    })
    const snapshot = { current: makeKey('k-new', 0x22) }
    expect(await initializeKeyState(dir, snapshot)).toEqual(snapshot)
  })

  it('still repairs a malformed wrapping key with nothing sealed under it', async () => {
    const wrapPath = path.join(dir, '.keys.wrap')
    await fs.writeFile(wrapPath, Buffer.alloc(7, 0xab), { mode: 0o600 })
    const snapshot = { current: makeKey('k-new', 0x22) }
    expect(await initializeKeyState(dir, snapshot)).toEqual(snapshot)
    expect((await fs.readFile(wrapPath)).byteLength).toBe(32)
    expect(await loadKeyState(dir)).toEqual(snapshot)
  })
})

// Regression: issue #228. The first `store` persists key state before any
// secret is written, so `saveKeyState` is the code path that creates the config
// directory. When its parent is read-only, `fs.mkdir` fails with EACCES; that
// failure previously propagated as a raw Node error and the CLI leaked
// `EACCES: … mkdir '<path>'`. It must now surface as a typed FilesystemError
// (permission 'create', errno code preserved) so the CLI can render it cleanly.
describe('saveKeyState wraps a config-dir creation failure as a typed FilesystemError (issue #228)', () => {
  // chmod-500 only denies mkdir on POSIX, and not for root (which bypasses
  // permission bits) — mirror the CLI UAT guard.
  const canTestDirPermissions =
    process.platform !== 'win32' &&
    !(typeof process.getuid === 'function' && process.getuid() === 0)

  it.skipIf(!canTestDirPermissions)(
    'throws FilesystemError (not a raw EACCES) when the parent dir is read-only',
    async () => {
      const parent = path.join(dir, 'ro')
      await fs.mkdir(parent, { recursive: true })
      await fs.chmod(parent, 0o500)
      const target = path.join(parent, 'sub')

      try {
        await expect(saveKeyState(target, { current: makeKey('k-1-aaaa', 0x11) })).rejects.toEqual(
          expect.objectContaining({
            name: 'FilesystemError',
            path: target,
            permission: 'create',
            code: 'EACCES',
          }),
        )
      } finally {
        // Restore write permission so afterEach can remove the temp tree.
        await fs.chmod(parent, 0o755).catch(() => undefined)
      }
    },
  )
})
