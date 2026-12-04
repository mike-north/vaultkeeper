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

  it.each([
    ['current ML-DSA', 'sha384', 'vaultkeeper-core/backend/file/signing-key/v2'],
    ['legacy Ed25519', 'sha256', 'vaultkeeper-core/backend/file/signing-key/v1'],
  ])(
    'does not use string-returning decryption to classify %s native signing ciphertext',
    async (_label, digest, info) => {
      const configDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-native-probe-'))
      const storageDir = path.join(configDir, 'signing')
      await fs.mkdir(storageDir, { recursive: true })
      const wrapKey = crypto.randomBytes(32)
      const sealKey = Buffer.from(
        crypto.hkdfSync(digest, wrapKey, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
      )
      const entry = path.join(storageDir, `${Buffer.from('shared', 'utf8').toString('hex')}.enc`)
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
})
