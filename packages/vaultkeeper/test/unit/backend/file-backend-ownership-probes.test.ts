/**
 * Regression coverage for file-entry ownership probes.
 *
 * Ownership checks need only AES-GCM authentication. They must not call the
 * string-returning secret decryption API, because doing so materializes an
 * immutable JavaScript string containing protected plaintext that cannot be
 * zeroed after the classification decision.
 */

import { describe, it, expect, vi } from 'vitest'
import * as crypto from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const decryptGcmSpy = vi.hoisted(() => vi.fn())
/** Every wrapping-key buffer handed to the backend, to check it is zeroed. */
const issuedKeys = vi.hoisted(() => new Array<Buffer>())
/** Paths whose no-follow read fails with EACCES, modeling an unreadable file as root. */
const deniedReads = vi.hoisted(() => new Set<string>())

vi.mock('../../../src/util/at-rest.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/util/at-rest.js')>()
  const { toFilesystemError } = await import('../../../src/errors.js')
  decryptGcmSpy.mockImplementation(actual.decryptGcm)
  return {
    ...actual,
    decryptGcm: decryptGcmSpy,
    readRegularFile: (...args: Parameters<typeof actual.readRegularFile>) => {
      if (deniedReads.has(args[0])) {
        const denied = Object.assign(new Error('Permission denied'), { code: 'EACCES' })
        return Promise.reject(toFilesystemError(denied, args[1], args[0], 'read'))
      }
      return actual.readRegularFile(...args)
    },
    openWrapKeyUnlessSealed: async (...args: Parameters<typeof actual.openWrapKeyUnlessSealed>) => {
      const key = await actual.openWrapKeyUnlessSealed(...args)
      issuedKeys.push(key)
      return key
    },
    readWrapKey: async (...args: Parameters<typeof actual.readWrapKey>) => {
      const key = await actual.readWrapKey(...args)
      issuedKeys.push(key)
      return key
    },
  }
})

import { FileBackend } from '../../../src/backend/file-backend.js'
import { decryptGcm, encryptEntry, encryptGcm } from '../../../src/util/at-rest.js'
import { encodeKeyFile } from '../../../src/util/key-unlock.js'
import { withPublicationLock } from '../../../src/util/publication-lock.js'
import { DecryptionError, FilesystemError, SecretNotFoundError } from '../../../src/errors.js'

describe('FileBackend ownership probes', () => {
  it('does not use string-returning decryption for exists, list, or delete classification', async () => {
    const storageDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-probe-'))
    const backend = new FileBackend(storageDir)

    try {
      await backend.store('shared', 'secret-ownership-sentinel')

      decryptGcmSpy.mockClear()
      await expect(backend.exists('shared')).resolves.toBe(true)
      expect(decryptGcmSpy).not.toHaveBeenCalled()

      decryptGcmSpy.mockClear()
      await expect(backend.list()).resolves.toEqual(['shared'])
      expect(decryptGcmSpy).not.toHaveBeenCalled()

      decryptGcmSpy.mockClear()
      await expect(backend.delete('shared')).resolves.toBeUndefined()
      expect(decryptGcmSpy).not.toHaveBeenCalled()
    } finally {
      await fs.rm(storageDir, { recursive: true, force: true })
    }
  })

  const derivations = [
    ['current ML-DSA', 'sha384', 'vaultkeeper-core/backend/file/signing-key/v2'],
    ['legacy Ed25519 (v1)', 'sha256', 'vaultkeeper-core/backend/file/signing-key/v1'],
  ] as const

  it.each(derivations)(
    'does not use string-returning decryption to classify %s native signing ciphertext',
    async (_label, digest, info) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-native-probe-'))
      const storageDir = path.join(configDir, 'signing')
      await fs.mkdir(storageDir, { recursive: true })
      const wrapKey = crypto.randomBytes(32)
      const sealKey = Buffer.from(
        crypto.hkdfSync(digest, wrapKey, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
      )
      const entry = path.join(storageDir, `${hexId('shared')}.enc`)
      await fs.writeFile(path.join(configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
      await fs.writeFile(entry, encryptGcm(sealKey, 'private-key-sentinel'), { mode: 0o600 })
      const backend = new FileBackend(storageDir, configDir)

      try {
        decryptGcmSpy.mockClear()
        await expect(backend.exists('shared')).resolves.toBe(false)
        expect(decryptGcmSpy).not.toHaveBeenCalled()
      } finally {
        wrapKey.fill(0)
        sealKey.fill(0)
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )

  // Mirrors Rust `detached_signing_envelope_stays_outside_secret_namespace`
  // (and its v1 variant): a native signing envelope left in a configured
  // store that is not the signing directory is never listed, overwritten, or
  // deleted as a secret, whichever HKDF derivation sealed it.
  it.each(derivations)(
    'store, list, and delete leave a detached %s signing envelope intact',
    async (_label, digest, info) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-native-detached-'))
      const storageDir = path.join(configDir, 'isolated')
      await fs.mkdir(storageDir, { recursive: true })
      const wrapKey = crypto.randomBytes(32)
      const sealKey = Buffer.from(
        crypto.hkdfSync(digest, wrapKey, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
      )
      const entry = path.join(storageDir, `${hexId('shared')}.enc`)
      const secretOnly = path.join(storageDir, `${hexId('shared')}.sec`)
      const envelope = encryptGcm(sealKey, 'private-key-sentinel')
      await fs.writeFile(path.join(configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
      await fs.writeFile(entry, envelope, { mode: 0o600 })
      const backend = new FileBackend(storageDir, configDir)

      try {
        decryptGcmSpy.mockClear()
        await expect(backend.list()).resolves.toEqual([])
        await expect(backend.delete('shared')).rejects.toBeInstanceOf(SecretNotFoundError)
        expect(decryptGcmSpy).not.toHaveBeenCalled()

        await backend.store('shared', 'secret')
        await expect(fs.readFile(entry, 'utf8')).resolves.toBe(envelope)
        await expect(fs.access(secretOnly)).resolves.toBeUndefined()
        await expect(backend.retrieve('shared')).resolves.toBe('secret')
        await expect(backend.list()).resolves.toEqual(['shared'])

        await backend.delete('shared')
        await expect(fs.access(secretOnly)).rejects.toMatchObject({ code: 'ENOENT' })
        await expect(fs.readFile(entry, 'utf8')).resolves.toBe(envelope)
        await expect(backend.list()).resolves.toEqual([])
      } finally {
        wrapKey.fill(0)
        sealKey.fill(0)
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )
})

describe('FileBackend ownership mirrors the Rust layout rules', () => {
  it('writes .sec in a store that resolves to <configDir>/signing', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-layout-'))
    const signingDir = path.join(configDir, 'signing')
    const alias = path.join(configDir, 'alias')
    await fs.mkdir(signingDir, { recursive: true })
    await fs.symlink(signingDir, alias)
    const backend = new FileBackend(alias, configDir)
    // The store key exists: with it missing, an unproven entry would block
    // creating it (see the sealed-record tests below).
    await backend.store('bootstrap', 'value')
    await fs.writeFile(path.join(configDir, '.keys.wrap'), crypto.randomBytes(32))
    // A damaged or wrap-less established entry may still be a signing identity.
    const unknown = path.join(signingDir, `${hexId('damaged')}.enc`)
    const unknownEnvelope = encryptGcm(crypto.randomBytes(32), 'unknown-owner')
    await fs.writeFile(unknown, unknownEnvelope, { mode: 0o600 })

    try {
      // A new id never takes the established name that native signing
      // enrollment may publish concurrently.
      await backend.store('fresh', 'value')
      await expect(fs.access(path.join(signingDir, `${hexId('fresh')}.sec`))).resolves.toBe(
        undefined,
      )
      await expect(fs.access(path.join(signingDir, `${hexId('fresh')}.enc`))).rejects.toMatchObject(
        { code: 'ENOENT' },
      )
      await expect(backend.retrieve('fresh')).resolves.toBe('value')

      await backend.store('damaged', 'replacement')
      await expect(fs.readFile(unknown, 'utf8')).resolves.toBe(unknownEnvelope)
      await expect(backend.retrieve('damaged')).resolves.toBe('replacement')
      await backend.delete('damaged')
      await expect(fs.access(unknown)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(
        fs.access(path.join(signingDir, `${hexId('damaged')}.sec`)),
      ).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('preserves both entries in the shared layout when .keys.wrap is unreadable', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-delete-'))
    const signingDir = path.join(configDir, 'signing')
    await fs.mkdir(signingDir, { recursive: true })
    const backend = new FileBackend(signingDir, configDir)
    await backend.store('bootstrap', 'value')
    const reserved = path.join(signingDir, `${hexId('ident')}.enc`)
    const reservedEnvelope = encryptGcm(crypto.randomBytes(32), 'unknown-owner')
    await fs.writeFile(reserved, reservedEnvelope, { mode: 0o600 })

    try {
      await backend.store('ident', 'secret')
      // A directory cannot be read as a key, even by a privileged process.
      await fs.mkdir(path.join(configDir, '.keys.wrap'))

      await expect(backend.delete('ident')).rejects.toThrow(/Cannot classify.*signing.*key.*retry/i)
      await expect(backend.retrieve('ident')).resolves.toBe('secret')
      await expect(fs.readFile(reserved, 'utf8')).resolves.toBe(reservedEnvelope)
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it.each([
    undefined,
    Buffer.from('invalid'),
    Buffer.from('vkkey1:argon2id:bad'),
    Buffer.from('vkkey1:argon2id:8:1:1:!!!:!:!'),
    Buffer.from('vkkey1:argon2id:8:1:1:AA==:AA==:AA=='),
  ])(
    'preserves a usable signing identity when the wrapping key is missing or malformed (%s)',
    async (replacement) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-missing-signing-wrap-'))
      const signingDir = path.join(configDir, 'signing')
      const wrapPath = path.join(configDir, '.keys.wrap')
      const prefix = path.join(signingDir, hexId('shared'))
      const key = crypto.randomBytes(32)
      const seal = Buffer.from(
        crypto.hkdfSync(
          'sha384',
          key,
          Buffer.alloc(0),
          'vaultkeeper-core/backend/file/signing-key/v2',
          32,
        ),
      )
      const pair = crypto.generateKeyPairSync('ml-dsa-87')
      const pem = pair.privateKey.export({ format: 'pem', type: 'pkcs8' })
      const envelope = encryptGcm(seal, pem)
      const backend = new FileBackend(signingDir, configDir)
      try {
        await fs.mkdir(signingDir)
        await fs.writeFile(wrapPath, key)
        await fs.writeFile(`${prefix}.enc`, envelope)
        await backend.store('shared', 'replacement')
        if (replacement === undefined) await fs.unlink(wrapPath)
        else await fs.writeFile(wrapPath, replacement)
        const error: unknown = await backend.delete('shared').then(
          () => undefined,
          (caught: unknown) => caught,
        )
        expect(error).toBeInstanceOf(FilesystemError)
        if (error instanceof FilesystemError)
          expect(error.message).toMatch(/restore.*\.keys\.wrap/i)
        await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
        await expect(backend.retrieve('shared')).resolves.toBe('replacement')
        await fs.writeFile(wrapPath, key)
        const restored = await fs.readFile(wrapPath)
        const restoredSeal = Buffer.from(
          crypto.hkdfSync(
            'sha384',
            restored,
            Buffer.alloc(0),
            'vaultkeeper-core/backend/file/signing-key/v2',
            32,
          ),
        )
        const recovered = decryptGcm(restoredSeal, await fs.readFile(`${prefix}.enc`, 'utf8'))
        restored.fill(0)
        restoredSeal.fill(0)
        const signature = crypto.sign(
          null,
          Buffer.from('message'),
          crypto.createPrivateKey(recovered),
        )
        expect(crypto.verify(null, Buffer.from('message'), pair.publicKey, signature)).toBe(true)
      } finally {
        key.fill(0)
        seal.fill(0)
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )

  it('requires the correct passphrase to preserve a wrapped signing identity during delete', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-wrapped-delete-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const wrapKey = Buffer.alloc(32, 9)
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        wrapKey,
        Buffer.alloc(0),
        'vaultkeeper-core/backend/file/signing-key/v2',
        32,
      ),
    )
    const envelope = encryptGcm(sealKey, 'private-key-sentinel')
    const backend = new FileBackend(signingDir, configDir)
    try {
      await fs.mkdir(signingDir)
      await fs.writeFile(
        path.join(configDir, '.keys.wrap'),
        encodeKeyFile(wrapKey, 'wrap', {
          passphrase: 'correct',
          allowPlainKey: false,
          memoryKib: 8,
          iterations: 1,
        }),
      )
      await fs.writeFile(`${prefix}.enc`, envelope)
      vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'correct')
      vi.stubEnv('VAULTKEEPER_KDF_COST', '8,1')
      await backend.store('shared', 'replacement')
      for (const passphrase of ['', 'wrong']) {
        vi.stubEnv('VAULTKEEPER_PASSPHRASE', passphrase)
        await expect(backend.delete('shared')).rejects.toThrow(
          /Cannot classify.*signing.*key.*retry/i,
        )
        await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
        await expect(fs.access(`${prefix}.sec`)).resolves.toBeUndefined()
      }
      vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'correct')
      await backend.delete('shared')
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
      await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      vi.unstubAllEnvs()
      wrapKey.fill(0)
      sealKey.fill(0)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('deletes a replacement without reading the signing key when no older entry exists', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-no-older-entry-'))
    const signingDir = path.join(configDir, 'signing')
    const backend = new FileBackend(signingDir, configDir)
    try {
      await backend.store('shared', 'replacement')
      await fs.mkdir(path.join(configDir, '.keys.wrap'))
      await backend.delete('shared')
      await expect(
        fs.access(path.join(signingDir, `${hexId('shared')}.sec`)),
      ).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it.each(['secret', 'malformed', 'non-utf8'])(
    'deletes %s without a wrapping key',
    async (kind) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-unambiguous-delete-'))
      const signingDir = path.join(configDir, 'signing')
      const prefix = path.join(signingDir, hexId('shared'))
      const backend = new FileBackend(signingDir, configDir)
      try {
        await backend.store('shared', 'replacement')
        const key = await fs.readFile(path.join(signingDir, '.key'))
        const old =
          kind === 'secret'
            ? Buffer.from(encryptEntry(key, 'shared', 'old'))
            : kind === 'malformed'
              ? Buffer.from('not an envelope')
              : Buffer.from([0xff, 0xfe])
        key.fill(0)
        await fs.writeFile(`${prefix}.enc`, old)
        await fs.mkdir(path.join(configDir, '.keys.wrap'))
        await backend.delete('shared')
        await expect(fs.access(`${prefix}.enc`)).rejects.toMatchObject({ code: 'ENOENT' })
        await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
      } finally {
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )

  it('preserves an identity proven by a repair key while the active key is absent', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-repair-proof-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const key = crypto.randomBytes(32)
    const seal = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        key,
        Buffer.alloc(0),
        'vaultkeeper-core/backend/file/signing-key/v2',
        32,
      ),
    )
    const envelope = encryptGcm(seal, 'identity')
    const backend = new FileBackend(signingDir, configDir)
    try {
      await fs.mkdir(signingDir)
      await backend.store('bootstrap', 'value')
      await fs.writeFile(`${prefix}.enc`, envelope)
      await backend.store('shared', 'replacement')
      await fs.writeFile(path.join(configDir, '.keys.wrap.r'), key)
      await backend.delete('shared')
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
      await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      key.fill(0)
      seal.fill(0)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('retains a leniently encoded envelope when the signing key is unavailable', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-lenient-envelope-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const backend = new FileBackend(signingDir, configDir)
    try {
      await backend.store('shared', 'replacement')
      const envelope = `${encryptGcm(crypto.randomBytes(32), 'identity')}\n`
      await fs.writeFile(`${prefix}.enc`, envelope)
      await expect(backend.delete('shared')).rejects.toThrow(/Restore \.keys\.wrap/)
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
      await expect(backend.retrieve('shared')).resolves.toBe('replacement')
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('names an invalid repair key and preserves an ambiguous entry', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-invalid-repair-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const backend = new FileBackend(signingDir, configDir)
    try {
      await backend.store('shared', 'replacement')
      const envelope = encryptGcm(crypto.randomBytes(32), 'unknown')
      await fs.writeFile(`${prefix}.enc`, envelope)
      await fs.writeFile(path.join(configDir, '.keys.wrap'), crypto.randomBytes(32))
      await fs.writeFile(path.join(configDir, '.keys.wrap.r'), 'invalid')
      await expect(backend.delete('shared')).rejects.toThrow(
        /\.keys\.wrap\.r.*Restore \.keys\.wrap/,
      )
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
      await expect(backend.retrieve('shared')).resolves.toBe('replacement')
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  // An earlier store key must not make a deleted legacy value readable again.
  it('cannot revive a deleted shared-layout secret by restoring its old key', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-restore-'))
    const signingDir = path.join(configDir, 'signing')
    const keyPath = path.join(signingDir, '.key')
    const prefix = path.join(signingDir, hexId('shared'))
    const backend = new FileBackend(signingDir, configDir)
    const oldKey = Buffer.alloc(32, 42)
    const currentKey = Buffer.alloc(32, 27)

    try {
      await fs.mkdir(signingDir)
      await fs.writeFile(path.join(configDir, '.keys.wrap'), crypto.randomBytes(32))
      await fs.writeFile(keyPath, oldKey, { mode: 0o600 })
      const stale = encryptEntry(oldKey, 'shared', 'old value')
      await fs.writeFile(`${prefix}.enc`, stale, { mode: 0o600 })
      await expect(backend.retrieve('shared')).resolves.toBe('old value')

      await fs.writeFile(keyPath, currentKey, { mode: 0o600 })
      await backend.store('shared', 'replacement')
      await expect(backend.retrieve('shared')).resolves.toBe('replacement')
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(stale)

      await backend.delete('shared')
      await fs.writeFile(keyPath, oldKey, { mode: 0o600 })
      await expect(backend.retrieve('shared')).rejects.toBeInstanceOf(SecretNotFoundError)
      await expect(fs.access(`${prefix}.enc`)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      oldKey.fill(0)
      currentKey.fill(0)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  // Unclassifiable bytes permit cleanup only under the ID being deleted.
  it('removes only the matching damaged entry in the shared layout', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-damaged-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const unrelated = path.join(signingDir, `${hexId('shared2')}.enc`)
    const backend = new FileBackend(signingDir, configDir)
    const damaged = 'damaged envelope'

    try {
      await backend.store('shared', 'replacement')
      await fs.writeFile(`${prefix}.enc`, damaged, { mode: 0o600 })
      await fs.writeFile(unrelated, damaged, { mode: 0o600 })

      await backend.delete('shared')
      await expect(fs.access(`${prefix}.enc`)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.readFile(unrelated, 'utf8')).resolves.toBe(damaged)
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  // Native identities and secret replacements can share an identifier.
  it('preserves the same-name native signing identity when deleting a shared-layout secret', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-identity-'))
    const signingDir = path.join(configDir, 'signing')
    const prefix = path.join(signingDir, hexId('shared'))
    const backend = new FileBackend(signingDir, configDir)
    const wrapKey = Buffer.alloc(32, 9)
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        wrapKey,
        Buffer.alloc(0),
        'vaultkeeper-core/backend/file/signing-key/v2',
        32,
      ),
    )

    try {
      const { privateKey } = crypto.generateKeyPairSync('ml-dsa-87')
      const envelope = encryptGcm(sealKey, privateKey.export({ format: 'pem', type: 'pkcs8' }))
      await fs.mkdir(signingDir)
      await fs.writeFile(path.join(configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
      await fs.writeFile(`${prefix}.enc`, envelope, { mode: 0o600 })
      await backend.store('shared', 'secret')
      await expect(backend.retrieve('shared')).resolves.toBe('secret')

      await backend.delete('shared')
      await expect(fs.access(`${prefix}.sec`)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.readFile(`${prefix}.enc`, 'utf8')).resolves.toBe(envelope)
    } finally {
      wrapKey.fill(0)
      sealKey.fill(0)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('keeps an unauthenticated .enc and writes .sec while a .keys.wrap.r repair is pending', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-repair-layout-'))
    const storageDir = path.join(configDir, 'isolated')
    const backend = new FileBackend(storageDir, configDir)
    await backend.store('bootstrap', 'value')
    await fs.writeFile(path.join(configDir, '.keys.wrap.r'), crypto.randomBytes(32), {
      mode: 0o600,
    })
    const entry = path.join(storageDir, `${hexId('shared')}.enc`)
    const envelope = encryptGcm(crypto.randomBytes(32), 'maybe-candidate-owned')
    await fs.writeFile(entry, envelope, { mode: 0o600 })

    try {
      await backend.store('shared', 'secret')
      await expect(fs.readFile(entry, 'utf8')).resolves.toBe(envelope)
      await expect(
        fs.access(path.join(storageDir, `${hexId('shared')}.sec`)),
      ).resolves.toBeUndefined()
      await expect(backend.retrieve('shared')).resolves.toBe('secret')
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('deletes a corrupt .enc that has no .sec replacement', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-corrupt-delete-'))
    const storageDir = path.join(configDir, 'isolated')
    const backend = new FileBackend(storageDir, configDir)
    const entry = path.join(storageDir, `${hexId('legacy')}.enc`)

    try {
      await backend.store('legacy', 'initial')
      await fs.writeFile(entry, encryptGcm(crypto.randomBytes(32), 'corruption'), {
        mode: 0o600,
      })
      await expect(backend.retrieve('legacy')).rejects.toBeInstanceOf(DecryptionError)

      await expect(backend.delete('legacy')).resolves.toBeUndefined()
      await expect(fs.access(entry)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(backend.exists('legacy')).resolves.toBe(false)
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })
})

describe('FileBackend classification outside shared or repair-pending layouts', () => {
  async function configuredStore(): Promise<{
    configDir: string
    storageDir: string
    backend: FileBackend
  }> {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-classify-'))
    const storageDir = path.join(configDir, 'isolated')
    return { configDir, storageDir, backend: new FileBackend(storageDir, configDir) }
  }

  it('enumerates, checks, and deletes entries without reading .key', async () => {
    const { configDir, storageDir, backend } = await configuredStore()
    const keyPath = path.join(storageDir, '.key')
    try {
      await backend.store('alpha', 'value')
      deniedReads.add(keyPath)
      await expect(backend.exists('alpha')).resolves.toBe(true)
      await expect(backend.list()).resolves.toEqual(['alpha'])
      await expect(backend.delete('alpha')).resolves.toBeUndefined()
      await expect(backend.exists('alpha')).resolves.toBe(false)
    } finally {
      deniedReads.delete(keyPath)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('keeps authenticated secrets usable when the signing wrapping key is unreadable', async () => {
    const { configDir, storageDir, backend } = await configuredStore()
    try {
      await backend.store('alpha', 'value')
      const foreign = path.join(storageDir, `${hexId('foreign')}.enc`)
      await fs.writeFile(foreign, encryptGcm(crypto.randomBytes(32), 'x'), { mode: 0o600 })
      // A directory cannot be read as a key, even by a privileged process.
      await fs.mkdir(path.join(configDir, '.keys.wrap'))

      await expect(backend.retrieve('alpha')).resolves.toBe('value')
      await expect(backend.exists('alpha')).resolves.toBe(true)
      await expect(backend.list()).resolves.toEqual(['alpha'])
      await backend.store('alpha', 'updated')
      await expect(backend.retrieve('alpha')).resolves.toBe('updated')
      await backend.delete('alpha')
      // Ownership the store's key cannot prove still fails closed.
      await expect(backend.retrieve('foreign')).rejects.toBeInstanceOf(FilesystemError)
      await expect(fs.access(foreign)).resolves.toBeUndefined()
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('diagnoses and removes a malformed entry without consulting wrapping keys', async () => {
    const { configDir, storageDir, backend } = await configuredStore()
    const entry = path.join(storageDir, `${hexId('legacy')}.enc`)
    try {
      await backend.store('legacy', 'initial')
      await fs.writeFile(entry, 'x:y:z', { mode: 0o600 })
      await fs.mkdir(path.join(configDir, '.keys.wrap'))

      await expect(backend.retrieve('legacy')).rejects.toBeInstanceOf(DecryptionError)
      await backend.delete('legacy')
      await expect(backend.exists('legacy')).resolves.toBe(false)
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('lists an id with a leading U+FEFF as itself', async () => {
    const { configDir, backend } = await configuredStore()
    try {
      await backend.store('\uFEFFshared', 'bom')
      await backend.store('shared', 'plain')
      const listed = await backend.list()
      expect(listed.sort()).toEqual(['shared', '\uFEFFshared'].sort())
      for (const id of listed) {
        await expect(backend.retrieve(id)).resolves.toBe(id === 'shared' ? 'plain' : 'bom')
      }
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('protects default-config signing state when only a storage path is given', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-default-config-'))
    const signingDir = path.join(configDir, 'signing')
    await fs.mkdir(signingDir, { recursive: true })
    const identity = path.join(signingDir, `${hexId('ident')}.enc`)
    const wrapKey = Buffer.alloc(32, 9)
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        wrapKey,
        Buffer.alloc(0),
        'vaultkeeper-core/backend/file/signing-key/v2',
        32,
      ),
    )
    vi.stubEnv('VAULTKEEPER_CONFIG_DIR', configDir)
    try {
      const { BackendRegistry } = await import('../../../src/backend/registry.js')
      await import('../../../src/backend/register-builtins.js')
      const backend = BackendRegistry.create('file', {
        type: 'file',
        enabled: true,
        path: signingDir,
      })
      await backend.store('bootstrap', 'value')
      const identityEnvelope = encryptGcm(sealKey, 'private-key-sentinel')
      await fs.writeFile(path.join(configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
      await fs.writeFile(identity, identityEnvelope, { mode: 0o600 })
      await backend.store('ident', 'secret')
      await expect(fs.readFile(identity, 'utf8')).resolves.toBe(identityEnvelope)
      await backend.delete('ident')
      await expect(fs.readFile(identity, 'utf8')).resolves.toBe(identityEnvelope)
    } finally {
      wrapKey.fill(0)
      sealKey.fill(0)
      vi.unstubAllEnvs()
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })
})

describe('FileBackend ownership predicate is shared by every operation', () => {
  // Mirrors Rust `configured_store_delete_preserves_replacement_while_older_copy_is_reserved`.
  it('deletes the older .enc and then .sec once a pending repair candidate is gone', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-repair-delete-'))
    const storageDir = path.join(configDir, 'isolated')
    const backend = new FileBackend(storageDir, configDir)
    const established = path.join(storageDir, `${hexId('shared')}.enc`)
    const isolated = path.join(storageDir, `${hexId('shared')}.sec`)
    const candidate = path.join(configDir, '.keys.wrap.r')

    try {
      await backend.store('shared', 'original')
      await fs.writeFile(established, encryptGcm(crypto.randomBytes(32), 'stale'), {
        mode: 0o600,
      })
      await fs.writeFile(candidate, crypto.randomBytes(32), { mode: 0o600 })

      await backend.store('shared', 'replacement')
      await expect(fs.access(isolated)).resolves.toBeUndefined()

      await expect(backend.delete('shared')).rejects.toBeInstanceOf(DecryptionError)
      await expect(backend.retrieve('shared')).resolves.toBe('replacement')
      await expect(fs.access(isolated)).resolves.toBeUndefined()

      await fs.unlink(candidate)
      await expect(backend.delete('shared')).resolves.toBeUndefined()
      await expect(backend.exists('shared')).resolves.toBe(false)
      await expect(fs.access(established)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.access(isolated)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('treats an unauthenticated .enc in the live signing directory as not-a-secret without creating key state', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-shared-read-'))
    const signingDir = path.join(configDir, 'signing')
    await fs.mkdir(signingDir, { recursive: true })
    await fs.writeFile(
      path.join(signingDir, `${hexId('unknown')}.enc`),
      encryptGcm(crypto.randomBytes(32), 'unknown-owner'),
      { mode: 0o600 },
    )
    const backend = new FileBackend(signingDir, configDir)

    try {
      await expect(backend.retrieve('unknown')).rejects.toBeInstanceOf(SecretNotFoundError)
      await expect(backend.exists('unknown')).resolves.toBe(false)
      await expect(backend.list()).resolves.toEqual([])
      // A read must not create `<configDir>/signing/.key`.
      await expect(fs.access(path.join(signingDir, '.key'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('treats an unauthenticated .enc as not-a-secret while a repair candidate may own it', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-repair-read-'))
    const storageDir = path.join(configDir, 'isolated')
    await fs.mkdir(storageDir, { recursive: true })
    await fs.writeFile(path.join(configDir, '.keys.wrap.r'), crypto.randomBytes(32), {
      mode: 0o600,
    })
    await fs.writeFile(
      path.join(storageDir, `${hexId('unknown')}.enc`),
      encryptGcm(crypto.randomBytes(32), 'maybe-candidate-owned'),
      { mode: 0o600 },
    )
    const backend = new FileBackend(storageDir, configDir)

    try {
      await expect(backend.retrieve('unknown')).rejects.toBeInstanceOf(SecretNotFoundError)
      await expect(backend.exists('unknown')).resolves.toBe(false)
      await expect(backend.list()).resolves.toEqual([])
      await expect(fs.access(path.join(storageDir, '.key'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('zeroes the wrapping key after retrieving a .sec entry', async () => {
    const storageDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-sec-zero-'))
    const backend = new FileBackend(storageDir)
    try {
      await backend.store('isolated', 'value')
      await fs.rename(
        path.join(storageDir, `${hexId('isolated')}.enc`),
        path.join(storageDir, `${hexId('isolated')}.sec`),
      )
      issuedKeys.length = 0
      await expect(backend.retrieve('isolated')).resolves.toBe('value')
      expect(issuedKeys.length).toBeGreaterThan(0)
      for (const key of issuedKeys) {
        expect(key.every((byte) => byte === 0)).toBe(true)
      }
    } finally {
      await fs.rm(storageDir, { recursive: true, force: true })
    }
  })
})

describe.skipIf(process.platform === 'win32')('FileBackend refuses linked entries', () => {
  /** A configured store beside a config dir holding a native signing identity. */
  async function plantSigningState(): Promise<{
    configDir: string
    storageDir: string
    identity: string
    identityBytes: Buffer
    wrap: string
    wrapBytes: Buffer
  }> {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-linked-'))
    const storageDir = path.join(configDir, 'custom')
    await fs.mkdir(path.join(configDir, 'signing'), { recursive: true })
    await fs.mkdir(storageDir, { recursive: true })
    const wrap = path.join(configDir, '.keys.wrap')
    const wrapBytes = crypto.randomBytes(32)
    await fs.writeFile(wrap, wrapBytes, { mode: 0o600 })
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        wrapBytes,
        Buffer.alloc(0),
        Buffer.from('vaultkeeper-core/backend/file/signing-key/v2', 'utf8'),
        32,
      ),
    )
    const identity = path.join(configDir, 'signing', `${hexId('ident')}.enc`)
    await fs.writeFile(identity, encryptGcm(sealKey, 'private-key-sentinel'), { mode: 0o600 })
    sealKey.fill(0)
    return {
      configDir,
      storageDir,
      identity,
      identityBytes: await fs.readFile(identity),
      wrap,
      wrapBytes,
    }
  }

  it.each([
    ['.sec linked to a signing identity', 'victim', '.sec', 'identity'],
    ['.enc linked to the signing wrapping key', 'other', '.enc', 'wrap'],
  ] as const)('refuses a %s', async (_label, id, suffix, target) => {
    const state = await plantSigningState()
    const link = path.join(state.storageDir, `${hexId(id)}${suffix}`)
    await fs.symlink(target === 'identity' ? state.identity : state.wrap, link)
    const backend = new FileBackend(state.storageDir, state.configDir)

    try {
      await expect(backend.store(id, 'attacker-chosen')).rejects.toMatchObject({
        name: FilesystemError.name,
        code: 'ELOOP',
      })
      await expect(backend.retrieve(id)).rejects.toBeInstanceOf(FilesystemError)
      await expect(backend.exists(id)).rejects.toBeInstanceOf(FilesystemError)
      await expect(backend.list()).resolves.toEqual([])
      expect((await fs.lstat(link)).isSymbolicLink()).toBe(true)
      await expect(fs.readFile(state.identity)).resolves.toEqual(state.identityBytes)
      await expect(fs.readFile(state.wrap)).resolves.toEqual(state.wrapBytes)
    } finally {
      await fs.rm(state.configDir, { recursive: true, force: true })
    }
  })

  it('refuses a .k.r repair candidate linked to the signing wrapping key', async () => {
    const state = await plantSigningState()
    const keyPath = path.join(state.storageDir, '.key')
    // A wrong-length key sends the next write through key repair, which would
    // adopt whatever the shared repair candidate holds.
    await fs.writeFile(keyPath, Buffer.alloc(7), { mode: 0o600 })
    const candidate = path.join(state.storageDir, '.k.r')
    await fs.symlink(state.wrap, candidate)
    const backend = new FileBackend(state.storageDir, state.configDir)

    try {
      await expect(backend.store('victim', 'value')).rejects.toMatchObject({
        name: FilesystemError.name,
        code: 'ELOOP',
      })
      expect(await fs.readFile(keyPath)).not.toEqual(state.wrapBytes)
      expect((await fs.lstat(candidate)).isSymbolicLink()).toBe(true)
      await expect(fs.readFile(state.wrap)).resolves.toEqual(state.wrapBytes)
    } finally {
      await fs.rm(state.configDir, { recursive: true, force: true })
    }
  })

  it('refuses a .key linked to the signing wrapping key', async () => {
    const state = await plantSigningState()
    await fs.symlink(state.wrap, path.join(state.storageDir, '.key'))
    const backend = new FileBackend(state.storageDir, state.configDir)

    try {
      await expect(backend.store('victim', 'value')).rejects.toMatchObject({
        name: FilesystemError.name,
        code: 'ELOOP',
      })
      await expect(fs.readFile(state.wrap)).resolves.toEqual(state.wrapBytes)
    } finally {
      await fs.rm(state.configDir, { recursive: true, force: true })
    }
  })

  it('refuses a FIFO entry without blocking on it', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-fifo-'))
    const storageDir = path.join(configDir, 'custom')
    await fs.mkdir(storageDir, { recursive: true })
    const { execFileSync } = await import('node:child_process')
    execFileSync('mkfifo', [path.join(storageDir, `${hexId('pipe')}.enc`)])
    const backend = new FileBackend(storageDir, configDir)

    try {
      await expect(backend.retrieve('pipe')).rejects.toMatchObject({
        name: FilesystemError.name,
        code: 'ELOOP',
      })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it.each(['store', 'delete'])(
    'refuses to %s a hard-linked .sec record in an already-keyed store',
    async (operation) => {
      const configDir = await fs.realpath(
        await fs.mkdtemp(path.join(os.tmpdir(), 'vk-hardlinked-sec-')),
      )
      try {
        const storageDir = path.join(configDir, 'store')
        const backend = new FileBackend(storageDir, configDir)
        await backend.store('victim', 'original')
        const entry = path.join(storageDir, `${hexId('victim')}.sec`)
        const outside = path.join(configDir, 'outside.enc')
        await fs.rename(path.join(storageDir, `${hexId('victim')}.enc`), entry)
        const ciphertext = await fs.readFile(entry)
        await fs.link(entry, outside)
        const mutate = () =>
          operation === 'store' ? backend.store('victim', 'replacement') : backend.delete('victim')

        const result: unknown = await mutate().catch((error: unknown) => error)
        expect(result).toBeInstanceOf(FilesystemError)
        expect(result).toMatchObject({ code: 'EMLINK', path: entry })
        expect(result instanceof Error ? result.message : '').toContain('outside the store')
        expect(await fs.readFile(entry)).toEqual(ciphertext)
        expect(await fs.readFile(outside)).toEqual(ciphertext)
        await fs.unlink(outside)
        await expect(mutate()).resolves.toBeUndefined()
      } finally {
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )

  it('waits for stage cleanup before updating a .sec record', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-live-sec-'))
    try {
      const backend = new FileBackend(dir)
      await backend.store('victim', 'original')
      const stage = path.join(dir, `${hexId('victim')}.enc`)
      const entry = path.join(dir, `${hexId('victim')}.sec`)
      const { writing, observed } = await withPublicationLock(dir, async () => {
        await fs.link(stage, entry)
        const writing = backend.store('victim', 'replacement')
        const observed = await Promise.race([
          writing.then(
            () => 'returned',
            () => 'refused',
          ),
          sleep(100, 'waiting'),
        ])
        await fs.unlink(stage)
        return { writing, observed }
      })
      await writing
      expect(observed).toBe('waiting')
      await expect(backend.retrieve('victim')).resolves.toBe('replacement')
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it('refuses to read or overwrite a hard-linked established entry', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-hardlinked-'))
    const storageDir = path.join(configDir, 'custom')
    await fs.mkdir(storageDir, { recursive: true })
    const outside = path.join(configDir, 'victim-target')
    await fs.writeFile(outside, 'not a secret envelope')
    const entry = path.join(storageDir, `${hexId('victim')}.enc`)
    await fs.link(outside, entry)
    const backend = new FileBackend(storageDir, configDir)

    try {
      await expect(backend.retrieve('victim')).rejects.toMatchObject({ code: 'EMLINK' })
      await expect(backend.store('victim', 'value')).rejects.toMatchObject({ code: 'EMLINK' })
      await expect(fs.stat(entry)).resolves.toMatchObject({ nlink: 2 })
      await expect(fs.readFile(outside, 'utf8')).resolves.toBe('not a secret envelope')
      await fs.unlink(entry)
      await backend.store('victim', 'value')
      await expect(backend.retrieve('victim')).resolves.toBe('value')
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })
})

describe('FileBackend never mints a key under its existing sealed secrets', () => {
  it('refuses to recreate a configured store key under a .sec record', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-sec-sealed-'))
    const signingDir = path.join(configDir, 'signing')
    const backend = new FileBackend(signingDir, configDir)
    try {
      // The shared layout writes the secret-only name.
      await backend.store('record', 'secret')
      const record = path.join(signingDir, `${hexId('record')}.sec`)
      await expect(fs.access(record)).resolves.toBeUndefined()
      const keyPath = path.join(signingDir, '.key')
      await fs.unlink(keyPath)

      await expect(backend.store('another', 'value')).rejects.toThrow(
        /Refusing to create a new key.*\.sec/u,
      )
      await expect(fs.access(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  // Mirrors Rust `unauthenticated_established_entry_blocks_key_creation_in_every_layout`.
  it('counts an unauthenticated .enc as a secret in every layout', async () => {
    const envelope = encryptGcm(crypto.randomBytes(32), 'unknown-owner')
    // Failing to authenticate under a missing key proves nothing, so even in
    // the live signing directory it may be a secret sealed under that key.
    for (const name of ['isolated', 'signing']) {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-unknown-enc-'))
      const storageDir = path.join(configDir, name)
      await fs.mkdir(storageDir, { recursive: true })
      const unknown = path.join(storageDir, `${hexId('unknown')}.enc`)
      await fs.writeFile(unknown, envelope, { mode: 0o600 })
      const backend = new FileBackend(storageDir, configDir)
      try {
        await expect(backend.store('fresh', 'value')).rejects.toBeInstanceOf(DecryptionError)
        await expect(fs.access(path.join(storageDir, '.key'))).rejects.toMatchObject({
          code: 'ENOENT',
        })
        await expect(fs.readFile(unknown, 'utf8')).resolves.toBe(envelope)
      } finally {
        await fs.rm(configDir, { recursive: true, force: true })
      }
    }
  })

  // Mirrors Rust `stale_repair_candidate_does_not_hide_secrets_from_key_repair`.
  // A stale `.keys.wrap.r` makes ownership classification reserve any `.enc`
  // that does not authenticate under the store key; while that key is missing
  // or malformed, nothing does, so that must not hide real secrets.
  it.each([
    ['file', 'missing'],
    ['file', 'malformed'],
    ['isolated', 'missing'],
    ['isolated', 'malformed'],
  ] as const)(
    'refuses to recreate a %s store key that is %s while a stale .keys.wrap.r exists',
    async (name, damage) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-stale-repair-'))
      const storageDir = path.join(configDir, name)
      const backend = new FileBackend(storageDir, configDir)
      try {
        await backend.store('record', 'secret')
        const keyPath = path.join(storageDir, '.key')
        const original = await fs.readFile(keyPath)
        await fs.writeFile(path.join(configDir, '.keys.wrap.r'), crypto.randomBytes(32), {
          mode: 0o600,
        })
        // A trailing newline makes the key malformed but recoverable.
        const damaged = Buffer.concat([original, Buffer.from('\n')])
        if (damage === 'malformed') {
          await fs.writeFile(keyPath, damaged, { mode: 0o600 })
        } else {
          await fs.unlink(keyPath)
        }

        await expect(backend.store('another', 'value')).rejects.toThrow(
          damage === 'malformed' ? /Refusing to replace it/u : /Refusing to create a new key/u,
        )
        if (damage === 'malformed') {
          await expect(fs.readFile(keyPath)).resolves.toEqual(damaged)
        } else {
          await expect(fs.access(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })
        }
      } finally {
        await fs.rm(configDir, { recursive: true, force: true })
      }
    },
  )

  // Mirrors Rust `legacy_secret_in_shared_signing_directory_blocks_key_creation`.
  it('refuses to create a key under a legacy .enc secret in the shared signing directory', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-legacy-shared-'))
    const storageDir = path.join(configDir, 'signing')
    await fs.mkdir(storageDir, { recursive: true })
    const legacy = path.join(storageDir, `${hexId('legacy')}.enc`)
    await fs.writeFile(legacy, encryptGcm(crypto.randomBytes(32), 'secret'), { mode: 0o600 })
    const backend = new FileBackend(storageDir, configDir)
    try {
      await expect(backend.store('fresh', 'value')).rejects.toThrow(
        /Refusing to create a new key.*\.enc/u,
      )
      await expect(fs.access(path.join(storageDir, '.key'))).rejects.toMatchObject({
        code: 'ENOENT',
      })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  // The decryptor accepts a trailing newline and unpadded base64, so such a
  // record still depends on the key even though it is not a strict envelope.
  it('counts a leniently encoded record as sealed under the key', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-lenient-record-'))
    const storageDir = path.join(configDir, 'isolated')
    const backend = new FileBackend(storageDir, configDir)
    try {
      await backend.store('record', 'secret')
      const record = path.join(storageDir, `${hexId('record')}.enc`)
      const strict = await fs.readFile(record, 'utf8')
      const lenient = `${strict.replace(/=+/gu, '')}\n`
      await fs.writeFile(record, lenient, { mode: 0o600 })
      await expect(backend.retrieve('record')).resolves.toBe('secret')
      const keyPath = path.join(storageDir, '.key')
      await fs.unlink(keyPath)

      await expect(backend.store('another', 'value')).rejects.toThrow(
        /Refusing to create a new key/u,
      )
      await expect(fs.access(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('does not count a proven native signing identity as sealed under the store key', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-proven-signing-'))
    const storageDir = path.join(configDir, 'signing')
    await fs.mkdir(storageDir, { recursive: true })
    const wrapKey = crypto.randomBytes(32)
    const sealKey = Buffer.from(
      crypto.hkdfSync(
        'sha384',
        wrapKey,
        Buffer.alloc(0),
        Buffer.from('vaultkeeper-core/backend/file/signing-key/v2', 'utf8'),
        32,
      ),
    )
    const identity = path.join(storageDir, `${hexId('identity')}.enc`)
    const envelope = encryptGcm(sealKey, 'private-key-sentinel')
    await fs.writeFile(path.join(configDir, '.keys.wrap'), wrapKey, { mode: 0o600 })
    await fs.writeFile(identity, envelope, { mode: 0o600 })
    const backend = new FileBackend(storageDir, configDir)
    try {
      await backend.store('fresh', 'value')
      await expect(backend.retrieve('fresh')).resolves.toBe('value')
      await expect(fs.readFile(identity, 'utf8')).resolves.toBe(envelope)
    } finally {
      wrapKey.fill(0)
      sealKey.fill(0)
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })
})

function hexId(id: string): string {
  return Buffer.from(id, 'utf8').toString('hex')
}
