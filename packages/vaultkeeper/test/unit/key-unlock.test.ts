import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { FileBackend } from '../../src/backend/file-backend.js'
import { authenticatesUnderKeyFile, entryIdFromPath } from '../../src/util/at-rest.js'
import { BackendLockedError, DecryptionError } from '../../src/errors.js'
import {
  decodeKeyFile,
  clearKeyCache,
  encodeKeyFile,
  isWrappedKeyFile,
  type KeyUnlock,
} from '../../src/util/key-unlock.js'

const cheap = (passphrase: string | undefined, allowPlainKey = false): KeyUnlock => ({
  passphrase,
  allowPlainKey,
  memoryKib: 8,
  iterations: 1,
})

describe('wrapped key file', () => {
  it('round-trips and hides the key', () => {
    const key = Buffer.alloc(32, 7)
    const file = encodeKeyFile(key, 'k', cheap('correct horse'))
    expect(isWrappedKeyFile(file)).toBe(true)
    expect(file.includes(key)).toBe(false)
    expect(decodeKeyFile(file, 'k', cheap('correct horse')).equals(key)).toBe(true)
  })

  it('never answers a cached key for another passphrase or an altered file', () => {
    const file = encodeKeyFile(Buffer.alloc(32, 1), 'k', cheap('right'))
    expect(decodeKeyFile(file, 'k', cheap('right')).equals(Buffer.alloc(32, 1))).toBe(true)
    expect(() => decodeKeyFile(file, 'k', cheap('wrong'))).toThrow(BackendLockedError)
    const altered = Buffer.from(file)
    const at = altered.byteLength - 6
    altered[at] = altered[at] === 0x41 ? 0x42 : 0x41
    expect(() => decodeKeyFile(altered, 'k', cheap('right'))).toThrow()
  })

  it('derives once for repeated reads of the same file', () => {
    const heavy: KeyUnlock = { ...cheap('p'), memoryKib: 65536, iterations: 3 }
    const file = encodeKeyFile(Buffer.alloc(32, 2), 'k', heavy)
    clearKeyCache()
    const time = (): number => {
      const start = process.hrtime.bigint()
      decodeKeyFile(file, 'k', heavy)
      return Number(process.hrtime.bigint() - start) / 1e6
    }
    const first = time()
    const rest = time() + time() + time()
    // A derivation at this cost takes far longer than three cache hits.
    expect(rest).toBeLessThan(first / 4)
  })

  it('treats a wrong or missing passphrase as locked, not malformed', () => {
    const file = encodeKeyFile(Buffer.alloc(32, 1), 'k', cheap('right'))
    expect(() => decodeKeyFile(file, 'k', cheap('wrong'))).toThrow(BackendLockedError)
    expect(() => decodeKeyFile(file, 'k', cheap(undefined))).toThrow(BackendLockedError)
  })

  it('detects altered parameters', () => {
    const file = encodeKeyFile(Buffer.alloc(32, 1), 'k', cheap('p'))
    const altered = Buffer.from(file.toString().replace(':8:1:1:', ':8:2:1:'))
    expect(() => decodeKeyFile(altered, 'k', cheap('p'))).toThrow(BackendLockedError)
  })

  it('rejects out-of-range parameters before deriving', () => {
    const planted = Buffer.from(
      'vkkey1:argon2id:4294967295:1:1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AA==',
    )
    expect(() => decodeKeyFile(planted, 'k', cheap('p'))).toThrow(DecryptionError)
  })

  it('refuses plain keys unless the development opt-in is set', () => {
    const key = Buffer.alloc(32, 3)
    expect(() => decodeKeyFile(key, 'k', cheap(undefined))).toThrow(BackendLockedError)
    expect(() => encodeKeyFile(key, 'k', cheap(undefined))).toThrow(BackendLockedError)
    expect(decodeKeyFile(key, 'k', cheap(undefined, true)).equals(key)).toBe(true)
    expect(() => decodeKeyFile(Buffer.alloc(5), 'k', cheap(undefined, true))).toThrow(
      DecryptionError,
    )
  })

  it('shares its wire format with the Rust core', () => {
    // Produced by crates/vaultkeeper-core (cost 8 KiB, 1 pass), passphrase "interop", key 0x09*32.
    const file = Buffer.from(INTEROP_FILE)
    expect(decodeKeyFile(file, 'k', cheap('interop')).equals(Buffer.alloc(32, 9))).toBe(true)
  })
})

describe('FileBackend unlock', () => {
  let dir: string
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-unlock-'))
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '')
    vi.stubEnv('VAULTKEEPER_KDF_COST', '8,1')
  })
  afterEach(async () => {
    vi.unstubAllEnvs()
    await fs.rm(dir, { recursive: true, force: true })
  })

  it('wraps the store key under the passphrase and reopens only with it', async () => {
    vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'correct horse')
    const backend = new FileBackend(dir)
    await backend.store('a', 'value')
    const stored = await fs.readFile(path.join(dir, '.key'))
    expect(isWrappedKeyFile(stored)).toBe(true)
    expect(await new FileBackend(dir).retrieve('a')).toBe('value')

    vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'wrong')
    await expect(new FileBackend(dir).retrieve('a')).rejects.toBeInstanceOf(BackendLockedError)
    vi.stubEnv('VAULTKEEPER_PASSPHRASE', '')
    await expect(new FileBackend(dir).store('b', 'v')).rejects.toBeInstanceOf(BackendLockedError)
    // The development flag does not open a passphrase-protected key.
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '1')
    await expect(new FileBackend(dir).retrieve('a')).rejects.toBeInstanceOf(BackendLockedError)
  })

  it('refuses plain keys while a passphrase is set, even with the development flag', () => {
    expect(() =>
      decodeKeyFile(Buffer.alloc(32, 3), 'k', {
        passphrase: 'p',
        allowPlainKey: true,
        memoryKib: 8,
        iterations: 1,
      }),
    ).toThrow(BackendLockedError)
  })

  it('proves record ownership through a wrapped key', async () => {
    vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'correct horse')
    const backend = new FileBackend(dir)
    await backend.store('a', 'value')
    const entry = (await fs.readdir(dir)).find((name) => name.endsWith('.enc'))
    expect(entry).toBeDefined()
    const encoded = await fs.readFile(path.join(dir, entry ?? ''), 'utf8')
    const id = entryIdFromPath(entry ?? '')
    expect(await authenticatesUnderKeyFile(path.join(dir, '.key'), encoded, id)).toBe(true)
    vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'wrong')
    await expect(
      authenticatesUnderKeyFile(path.join(dir, '.key'), encoded, id),
    ).rejects.toBeInstanceOf(BackendLockedError)
  })

  it('refuses to create a plain key without the development flag', async () => {
    await expect(new FileBackend(dir).store('a', 'v')).rejects.toBeInstanceOf(BackendLockedError)
    await expect(fs.stat(path.join(dir, '.key'))).rejects.toThrow()
  })

  it('uses a plain key only with the development flag', async () => {
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '1')
    await new FileBackend(dir).store('a', 'v')
    expect((await fs.readFile(path.join(dir, '.key'))).byteLength).toBe(32)
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '')
    await expect(new FileBackend(dir).retrieve('a')).rejects.toBeInstanceOf(BackendLockedError)
  })
})

const INTEROP_FILE =
  'vkkey1:argon2id:8:1:1:HOn1Rh3nW/BqvSvM3Caflg==:Dh0BhgQebpZ4R2w/:UfTo6vEek7tI4a6hcH1uQyeqzvpHF9llUb42G7JGrrrwiqeEo4jA+E2AHuzR4ekT'
