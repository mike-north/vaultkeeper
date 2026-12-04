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

const decryptGcmSpy = vi.hoisted(() => vi.fn())

vi.mock('../../../src/util/at-rest.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/util/at-rest.js')>()
  decryptGcmSpy.mockImplementation(actual.decryptGcm)
  return { ...actual, decryptGcm: decryptGcmSpy }
})

import { FileBackend } from '../../../src/backend/file-backend.js'
import { encryptGcm } from '../../../src/util/at-rest.js'
import { DecryptionError, SecretNotFoundError } from '../../../src/errors.js'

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
    // A damaged or wrap-less established entry may still be a signing identity.
    const unknown = path.join(signingDir, `${hexId('damaged')}.enc`)
    const unknownEnvelope = encryptGcm(crypto.randomBytes(32), 'unknown-owner')
    await fs.writeFile(unknown, unknownEnvelope, { mode: 0o600 })
    const backend = new FileBackend(alias, configDir)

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
      await expect(fs.readFile(unknown, 'utf8')).resolves.toBe(unknownEnvelope)
      await expect(
        fs.access(path.join(signingDir, `${hexId('damaged')}.sec`)),
      ).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })

  it('keeps an unauthenticated .enc and writes .sec while a .keys.wrap.r repair is pending', async () => {
    const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-repair-layout-'))
    const storageDir = path.join(configDir, 'isolated')
    await fs.mkdir(storageDir, { recursive: true })
    await fs.writeFile(path.join(configDir, '.keys.wrap.r'), crypto.randomBytes(32), {
      mode: 0o600,
    })
    const entry = path.join(storageDir, `${hexId('shared')}.enc`)
    const envelope = encryptGcm(crypto.randomBytes(32), 'maybe-candidate-owned')
    await fs.writeFile(entry, envelope, { mode: 0o600 })
    const backend = new FileBackend(storageDir, configDir)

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

function hexId(id: string): string {
  return Buffer.from(id, 'utf8').toString('hex')
}
