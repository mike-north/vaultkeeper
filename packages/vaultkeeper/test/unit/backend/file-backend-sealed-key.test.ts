/**
 * The file store's master key (`.key`) seals every `*.enc` secret and every
 * `signing-keys/*.enc` identity. A write must never replace or recreate it
 * while such a record exists: that would make the record permanently
 * undecryptable. Parity with the Rust core's `open_key_for_write_unless_sealed`
 * (crates/vaultkeeper-core/src/util/persistent_key.rs).
 */
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { DecryptionError } from '../../../src/errors.js'

let storageDir: string
let keyPath: string

beforeEach(async () => {
  storageDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-sealed-')))
  keyPath = path.join(storageDir, '.key')
})

afterEach(async () => {
  await fs.rm(storageDir, { recursive: true, force: true })
})

async function storeError(backend: FileBackend): Promise<unknown> {
  return backend.store('b', 'second').catch((err: unknown) => err)
}

describe('FileBackend never replaces a master key under sealed records', () => {
  it('writing refuses to replace a malformed master key under existing records', async () => {
    const backend = new FileBackend(storageDir)
    await backend.store('a', 'first')
    const original = await fs.readFile(keyPath)
    await fs.appendFile(keyPath, '\n')

    const error = await storeError(backend)
    expect(error).toBeInstanceOf(DecryptionError)
    expect(error).toMatchObject({ path: keyPath })
    const message = error instanceof Error ? error.message : ''
    expect(message).toContain('expected 32 bytes')
    expect(message).toContain('Refusing to replace it because sealed records depend on it')
    expect(message).toContain('or, to abandon them, delete the records sealed under it')
    expect(message).toContain(path.join(storageDir, '*.enc'))
    expect(message).toContain(path.join(storageDir, 'signing-keys', '*.enc'))
    expect(message).toContain('they cannot be decrypted without this key')
    expect(await fs.readFile(keyPath)).toEqual(Buffer.concat([original, Buffer.from('\n')]))
    await expect(fs.stat(path.join(storageDir, '.k.r'))).rejects.toMatchObject({
      code: 'ENOENT',
    })
    expect(await backend.exists('b')).toBe(false)

    // Restoring the original key recovers the existing record.
    await fs.writeFile(keyPath, original, { mode: 0o600 })
    expect(await backend.retrieve('a')).toBe('first')
  })

  it('writing refuses to recreate a missing master key under existing records', async () => {
    const backend = new FileBackend(storageDir)
    await backend.store('a', 'first')
    const original = await fs.readFile(keyPath)
    await fs.unlink(keyPath)

    const error = await storeError(backend)
    expect(error).toBeInstanceOf(DecryptionError)
    expect(error instanceof Error ? error.message : '').toContain(
      'Missing key material. Refusing to create a new key',
    )
    await expect(fs.stat(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })

    await fs.writeFile(keyPath, original, { mode: 0o600 })
    expect(await backend.retrieve('a')).toBe('first')
  })

  it('counts signing identities as records sealed under the master key', async () => {
    const backend = new FileBackend(storageDir)
    await backend.generateSigningKey('signing-key:id', 'ML-DSA-87')
    await fs.writeFile(keyPath, Buffer.alloc(31))

    expect(await storeError(backend)).toBeInstanceOf(DecryptionError)
    expect(await fs.readFile(keyPath)).toEqual(Buffer.alloc(31))
  })

  it('fails closed when a record directory cannot be listed', async () => {
    // A non-directory makes readdir fail with ENOTDIR even for root.
    await fs.writeFile(path.join(storageDir, 'signing-keys'), 'occupied')
    await fs.writeFile(keyPath, Buffer.alloc(31))

    const error = await storeError(new FileBackend(storageDir))
    expect(error).toBeInstanceOf(DecryptionError)
    expect(error instanceof Error ? error.message : '').toContain('could not be listed')
    expect(await fs.readFile(keyPath)).toEqual(Buffer.alloc(31))
  })

  it('still creates or repairs the key while nothing is sealed under it', async () => {
    const backend = new FileBackend(storageDir)
    await fs.writeFile(keyPath, Buffer.alloc(31))
    await backend.store('a', 'first')
    expect((await fs.readFile(keyPath)).byteLength).toBe(32)
    expect(await backend.retrieve('a')).toBe('first')

    const fresh = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-sealed-fresh-'))
    try {
      const other = new FileBackend(fresh)
      await other.store('a', 'first')
      expect(await other.retrieve('a')).toBe('first')
    } finally {
      await fs.rm(fresh, { recursive: true, force: true })
    }
  })
})
