/**
 * Unit tests for YubikeyBackend.
 *
 * The YubiKey HMAC-SHA1 challenge-response and all filesystem I/O are mocked
 * so tests run without hardware. Crypto operations use the real Node.js `crypto`
 * module to validate AES-256-GCM correctness.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import * as crypto from 'node:crypto'
import type { Dirent } from 'node:fs'
import * as path from 'node:path'
import type { ExecCommandResult } from '../../../src/util/exec.js'

vi.mock('../../../src/util/exec.js', () => ({
  execCommand: vi.fn(),
  execCommandFull: vi.fn(),
}))

const { openStage, writeStage, chmodStage, syncStage, closeStage, readInventoryDir } = vi.hoisted(
  () => ({
    openStage: vi.fn<
      (
        filename: string,
        flags: string,
        mode: number,
      ) => Promise<{
        writeFile: (content: string) => Promise<void>
        chmod: (mode: number) => Promise<void>
        sync: () => Promise<void>
        close: () => Promise<void>
      }>
    >(),
    writeStage: vi.fn<(_content: string) => Promise<void>>(),
    chmodStage: vi.fn<(_mode: number) => Promise<void>>(),
    syncStage: vi.fn<() => Promise<void>>(),
    closeStage: vi.fn<() => Promise<void>>(),
    readInventoryDir:
      vi.fn<(path: string, options: { withFileTypes: true }) => Promise<Dirent[]>>(),
  }),
)

vi.mock('node:fs/promises', () => ({
  mkdir: vi.fn(),
  access: vi.fn(),
  open: openStage,
  stat: vi.fn(() => Promise.resolve({ isFile: () => true })),
  rename: vi.fn(),
  unlink: vi.fn(),
  readFile: vi.fn(),
  readdir: readInventoryDir,
}))

import * as fs from 'node:fs/promises'
import { execCommandFull } from '../../../src/util/exec.js'
import { YubikeyBackend } from '../../../src/backend/yubikey-backend.js'
import {
  SecretNotFoundError,
  PluginNotFoundError,
  DeviceNotPresentError,
  DecryptionError,
  SetupError,
  ExecError,
} from '../../../src/errors.js'

const mockExecCommandFull = vi.mocked(execCommandFull)
const mockFs = vi.mocked(fs)

/** Model names returned by readdir for ordinary encrypted record files. */
function regularEntries(...names: string[]): Dirent[] {
  return names.map((name) => ({
    name,
    path: '',
    parentPath: '',
    isFile: () => true,
    isDirectory: () => false,
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isSymbolicLink: () => false,
    isFIFO: () => false,
    isSocket: () => false,
  }))
}

function makeResult(exitCode: number, stdout = '', stderr = ''): ExecCommandResult {
  return { exitCode, stdout, stderr }
}

/**
 * Set up the standard ykman availability mocks:
 * - `ykman --version` → success
 * - `ykman list` → device present
 */
function mockDeviceAvailable(): void {
  mockExecCommandFull
    .mockResolvedValueOnce(makeResult(0, 'ykman 5.4.0'))
    .mockResolvedValueOnce(makeResult(0, 'YubiKey 5 NFC'))
}

/**
 * Set up ykman mock to return a challenge-response hex string.
 * The hex string must be a valid hex-encoded buffer for HKDF to work.
 */
function mockChallengeResponse(hexResponse: string): void {
  mockExecCommandFull.mockResolvedValueOnce(makeResult(0, hexResponse))
}

/**
 * A stable 40-hex-char fake HMAC-SHA1 response for test reproducibility.
 * (20 bytes = 40 hex chars, matching real ykman output.)
 */
const FAKE_HMAC_RESPONSE = 'deadbeefcafe01234567deadbeefcafe01234567'

/**
 * Produce a valid GCM-encrypted blob for `plaintext` using the same key
 * derivation the backend uses, so retrieve tests can feed a realistic file.
 */
function makeEncryptedBlob(plaintext: string | Buffer, id: string): string {
  // Replicate the backend's key derivation inline.
  const ikm = Buffer.from(FAKE_HMAC_RESPONSE, 'hex')
  const info = Buffer.from(`vaultkeeper-yubikey:${id}`, 'utf8')
  const keyMaterial = crypto.hkdfSync('sha384', ikm, Buffer.alloc(0), info, 32)
  const key = Buffer.from(keyMaterial)

  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })
  const encrypted = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()])
  const authTag = cipher.getAuthTag()

  return [
    '2',
    iv.toString('base64'),
    authTag.toString('base64'),
    encrypted.toString('base64'),
  ].join(':')
}

describe('YubikeyBackend', () => {
  let backend: YubikeyBackend

  beforeEach(() => {
    backend = new YubikeyBackend()
    vi.clearAllMocks()
    openStage.mockReset().mockResolvedValue({
      writeFile: writeStage,
      chmod: chmodStage,
      sync: syncStage,
      close: closeStage,
    })
    writeStage.mockResolvedValue(undefined)
    chmodStage.mockResolvedValue(undefined)
    syncStage.mockResolvedValue(undefined)
    closeStage.mockResolvedValue(undefined)
  })

  // ---------------------------------------------------------------------------
  // isAvailable
  // ---------------------------------------------------------------------------

  describe('isAvailable', () => {
    it('should return true when ykman is installed and device is connected', async () => {
      mockExecCommandFull
        .mockResolvedValueOnce(makeResult(0, 'YubiKey Manager (ykman) version: 5.4.0'))
        .mockResolvedValueOnce(makeResult(0, 'YubiKey 5 NFC (5.4.3) [OTP+FIDO+CCID] Serial: 12345'))

      const result = await backend.isAvailable()
      expect(result).toBe(true)
    })

    it('should return false when ykman is not installed', async () => {
      mockExecCommandFull.mockRejectedValue(new Error('command not found: ykman'))

      const result = await backend.isAvailable()
      expect(result).toBe(false)
    })

    it('should return false when no device is connected', async () => {
      mockExecCommandFull
        .mockResolvedValueOnce(makeResult(0, 'ykman 5.4.0'))
        .mockResolvedValueOnce(makeResult(0, '')) // empty list

      const result = await backend.isAvailable()
      expect(result).toBe(false)
    })
  })

  // ---------------------------------------------------------------------------
  // store
  // ---------------------------------------------------------------------------

  describe('store', () => {
    it('should perform challenge-response and write a GCM-encrypted file', async () => {
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)

      mockFs.mkdir.mockResolvedValue(undefined)

      await backend.store('my-secret', 'secret-value')

      // The challenge should include the secret id encoded as hex.
      expect(mockExecCommandFull).toHaveBeenCalledWith('ykman', [
        'otp',
        'calculate',
        '2',
        expect.any(String),
      ])

      expect(writeStage).toHaveBeenCalledTimes(1)
      expect(closeStage).toHaveBeenCalledTimes(1)
      // The private stage is fsynced before its rename publishes it.
      expect(syncStage).toHaveBeenCalledTimes(1)
      const synced = syncStage.mock.invocationCallOrder[0] ?? Infinity
      expect(synced).toBeLessThan(mockFs.rename.mock.invocationCallOrder[0] ?? -Infinity)

      // Verify the encrypted payload written to the secret file is a valid
      // versioned GCM blob (2:<iv>:<authTag>:<ciphertext>).
      const stagePath = openStage.mock.calls[0]?.[0]
      expect(openStage).toHaveBeenCalledWith(stagePath, 'wx', 0o600)
      expect(mockFs.rename).toHaveBeenCalledWith(stagePath, expect.stringMatching(/\.enc$/))
      const writtenContent = writeStage.mock.calls[0]?.[0]
      expect(typeof writtenContent).toBe('string')
      if (typeof writtenContent === 'string') {
        const parts = writtenContent.split(':')
        expect(parts[0]).toBe('2') // version prefix
        expect(parts).toHaveLength(4) // 2:iv:authTag:ciphertext
      }
    })

    it('should NOT invoke openssl — encryption is pure Node.js crypto', async () => {
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.mkdir.mockResolvedValue(undefined)
      mockFs.readFile.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      await backend.store('my-secret', 'secret-value')

      // execCommandFull should only have been called for ykman, never for openssl.
      const opensslCall = mockExecCommandFull.mock.calls.find(([cmd]) => cmd === 'openssl')
      expect(opensslCall).toBeUndefined()
    })

    it('does not remove a stage after an exclusive open failure', async () => {
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      const error = Object.assign(new Error('stage open failed'), { code: 'EACCES' })
      openStage.mockRejectedValueOnce(error)

      await expect(backend.store('z', 'value')).rejects.toMatchObject({ code: 'EACCES' })
      expect(mockFs.unlink).not.toHaveBeenCalled()
      expect(mockFs.rename).not.toHaveBeenCalled()
    })

    it('retries a stage collision and only writes through the acquired handle', async () => {
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      openStage.mockRejectedValueOnce(Object.assign(new Error('occupied'), { code: 'EEXIST' }))
      // An unreadable index hint is left alone, so only the record is staged.
      mockFs.readFile.mockRejectedValue(Object.assign(new Error('denied'), { code: 'EACCES' }))

      await backend.store('z', 'value')
      expect(openStage).toHaveBeenCalledTimes(2)
      expect(writeStage).toHaveBeenCalledTimes(1)
      expect(mockFs.rename).toHaveBeenCalledWith(
        openStage.mock.calls[1]?.[0],
        expect.stringMatching(/7a\.enc$/),
      )
      expect(mockFs.unlink).not.toHaveBeenCalled()
    })

    it('should throw PluginNotFoundError when ykman is not installed', async () => {
      mockExecCommandFull.mockRejectedValue(new Error('command not found'))

      await expect(backend.store('my-secret', 'value')).rejects.toBeInstanceOf(PluginNotFoundError)
    })

    it('should throw DeviceNotPresentError when no device is connected', async () => {
      mockExecCommandFull
        .mockReset()
        .mockResolvedValueOnce(makeResult(0, 'ykman 5.4.0')) // isAvailable: ykman --version
        .mockResolvedValueOnce(makeResult(0, '')) // ykman list → empty → isAvailable false
        .mockResolvedValueOnce(makeResult(0, 'ykman 5.4.0')) // requireDevice: hasYkman check

      await expect(backend.store('my-secret', 'value')).rejects.toBeInstanceOf(
        DeviceNotPresentError,
      )
    })

    // Regression: issue #60 — BackendConfig.path was silently ignored.
    it('should honor a custom storage path from config', async () => {
      const customDir = path.join(path.sep, 'custom', 'yubikey', 'dir')
      const customBackend = new YubikeyBackend(customDir)
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.mkdir.mockResolvedValue(undefined)
      mockFs.readFile.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      await customBackend.store('my-secret', 'secret-value')

      expect(mockFs.mkdir).toHaveBeenCalledWith(
        customDir,
        expect.objectContaining({ recursive: true }),
      )
      expect(mockFs.rename).toHaveBeenCalledWith(
        openStage.mock.calls[0]?.[0],
        path.join(customDir, '6d792d736563726574.enc'),
      )
    })
  })

  // ---------------------------------------------------------------------------
  // retrieve
  // ---------------------------------------------------------------------------

  describe('retrieve', () => {
    it('refuses authenticated non-UTF-8 bytes without revealing them', async () => {
      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(
        makeEncryptedBlob(Buffer.from([115, 101, 99, 114, 101, 116, 255]), 'id'),
      )
      const error: unknown = await backend.retrieve('id').catch((err: unknown) => err)
      expect(error).toBeInstanceOf(DecryptionError)
      expect(error).toHaveProperty('message', expect.stringMatching(/UTF-8.*binary/i))
      expect(String(error)).not.toContain('secret')
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      mockDeviceAvailable()

      mockFs.access.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      await expect(backend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('should decrypt and return the secret (roundtrip with real GCM)', async () => {
      const id = 'my-secret'
      const plaintext = 'hunter2'
      const blob = makeEncryptedBlob(plaintext, id)

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)

      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(blob)

      const result = await backend.retrieve(id)
      expect(result).toBe(plaintext)
    })

    it('should reject a tampered ciphertext (auth tag validation)', async () => {
      const id = 'tampered-secret'
      const blob = makeEncryptedBlob('original', id)

      // Corrupt the ciphertext bytes by flipping a bit in the raw binary before
      // re-encoding. The blob format is 2:iv:authTag:ciphertext.
      const lastColon = blob.lastIndexOf(':')
      const ciphertextB64 = blob.slice(lastColon + 1)
      const ciphertextBytes = Buffer.from(ciphertextB64, 'base64')
      // XOR the first byte to ensure the ciphertext differs from what the auth
      // tag covers — GCM must reject this.
      ciphertextBytes[0] = (ciphertextBytes[0] ?? 0) ^ 0xff
      const corruptedBlob = blob.slice(0, lastColon + 1) + ciphertextBytes.toString('base64')

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(corruptedBlob)

      await expect(backend.retrieve(id)).rejects.toThrow(/GCM authentication failed/)
    })

    // Regression: issue #127 — a tampered ciphertext previously rejected with
    // a plain `Error`, breaking instanceof-based handling. It must now
    // reject with a typed DecryptionError naming the entry's path.
    it('rejects a tampered ciphertext with a typed DecryptionError', async () => {
      const id = 'tampered-secret-2'
      const blob = makeEncryptedBlob('original', id)
      const lastColon = blob.lastIndexOf(':')
      const ciphertextB64 = blob.slice(lastColon + 1)
      const ciphertextBytes = Buffer.from(ciphertextB64, 'base64')
      ciphertextBytes[0] = (ciphertextBytes[0] ?? 0) ^ 0xff
      const corruptedBlob = blob.slice(0, lastColon + 1) + ciphertextBytes.toString('base64')

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(corruptedBlob)

      try {
        await backend.retrieve(id)
        expect.unreachable('retrieve should have rejected')
      } catch (err) {
        if (!(err instanceof DecryptionError)) {
          throw err
        }
        // Entry paths are hex-encoded from the secret id (see getEntryPath),
        // so assert on the shape rather than the literal id substring.
        expect(err.path).toMatch(/[0-9a-f]+\.enc$/)
      }
    })

    it('should give a clear error for a legacy AES-256-CBC encrypted file', async () => {
      // A legacy file does not start with a numeric version prefix — simulate
      // binary openssl enc output (e.g. "Salted__...") or any non-versioned content.
      const legacyContent = 'Salted__somebinarycbcdata'

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(legacyContent)

      await expect(backend.retrieve('legacy-secret')).rejects.toThrow(/legacy format.*AES-256-CBC/)
    })

    // Regression: issue #127 — this previously rejected with a plain
    // `Error`, breaking instanceof-based handling. It must now reject with a
    // typed DecryptionError.
    it('rejects a legacy AES-256-CBC file with a typed DecryptionError', async () => {
      const legacyContent = 'Salted__somebinarycbcdata'

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(legacyContent)

      await expect(backend.retrieve('legacy-secret')).rejects.toBeInstanceOf(DecryptionError)
    })

    it('refuses a version 1 (HKDF-SHA-256) file with re-store guidance', async () => {
      const retiredBlob = '1:aXY=:dGFn:Y2lwaGVydGV4dA=='

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(retiredBlob)

      const error: unknown = await backend.retrieve('retired-secret').catch((e: unknown) => e)
      expect(error).toBeInstanceOf(DecryptionError)
      expect(error).toHaveProperty(
        'message',
        expect.stringMatching(/version 1 .*no longer supported.*store it again/),
      )
    })

    it('should give a clear "unsupported version" error for a future format version', async () => {
      // Regression: previously any non-current version was treated as "legacy
      // CBC". A file starting with a numeric version that is not FORMAT_VERSION
      // should instead produce an "unsupported version" error so users know to
      // upgrade vaultkeeper rather than being told to migrate from CBC.
      const futureVersionBlob = '42:aXY=:dGFn:Y2lwaGVydGV4dA=='

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(futureVersionBlob)

      await expect(backend.retrieve('future-secret')).rejects.toThrow(/[Uu]nsupported.*version.*42/)
    })

    // Regression: issue #127 — this previously rejected with a plain
    // `Error`, breaking instanceof-based handling. It must now reject with a
    // typed DecryptionError.
    it('rejects an unsupported future format version with a typed DecryptionError', async () => {
      const futureVersionBlob = '42:aXY=:dGFn:Y2lwaGVydGV4dA=='

      mockDeviceAvailable()
      mockChallengeResponse(FAKE_HMAC_RESPONSE)
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(futureVersionBlob)

      await expect(backend.retrieve('future-secret')).rejects.toBeInstanceOf(DecryptionError)
    })

    it('should give a clear error for an invalid HMAC response (not 40 hex chars)', async () => {
      // Regression: a truncated or malformed ykman response should produce a
      // descriptive error from deriveKey rather than silently generating a bad key.
      const id = 'my-secret'
      const blob = makeEncryptedBlob('value', id)

      mockDeviceAvailable()
      // Return a response that is only 8 hex chars — far too short.
      mockChallengeResponse('deadbeef')
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(blob)

      await expect(backend.retrieve(id)).rejects.toThrow(/Invalid YubiKey HMAC response/)
    })

    // Regression: issue #127 — an invalid HMAC response previously rejected
    // with a plain `Error`, breaking instanceof-based handling. It must now
    // reject with a typed SetupError naming the ykman dependency.
    it('rejects an invalid HMAC response with a typed SetupError', async () => {
      const id = 'my-secret-2'
      const blob = makeEncryptedBlob('value', id)

      mockDeviceAvailable()
      mockChallengeResponse('deadbeef')
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(blob)

      try {
        await backend.retrieve(id)
        expect.unreachable('retrieve should have rejected')
      } catch (err) {
        if (!(err instanceof SetupError)) {
          throw err
        }
        expect(err.dependency).toBe('ykman')
      }
    })

    // Regression: issue #127 — a failed ykman challenge-response command
    // (non-zero exit) previously rejected with a plain `Error`, breaking
    // instanceof-based handling. It must now reject with a typed ExecError.
    it('rejects with a typed ExecError when the ykman challenge-response command fails', async () => {
      const id = 'my-secret-3'

      mockDeviceAvailable()
      mockExecCommandFull.mockResolvedValueOnce(makeResult(1, '', 'device removed mid-operation'))
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValue(makeEncryptedBlob('value', id))

      try {
        await backend.retrieve(id)
        expect.unreachable('retrieve should have rejected')
      } catch (err) {
        if (!(err instanceof ExecError)) {
          throw err
        }
        expect(err.command).toBe('ykman')
        expect(err.message).toContain('device removed mid-operation')
      }
    })
  })

  // ---------------------------------------------------------------------------
  // delete
  // ---------------------------------------------------------------------------

  describe('delete', () => {
    it('should unlink the file when it exists', async () => {
      mockDeviceAvailable()

      mockFs.unlink.mockResolvedValue(undefined)
      mockFs.readFile.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      await backend.delete('my-secret')

      expect(mockFs.unlink).toHaveBeenCalledWith(expect.stringContaining('.enc'))
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      mockDeviceAvailable()

      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.unlink.mockRejectedValue(noFileError)

      await expect(backend.delete('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })
  })

  // ---------------------------------------------------------------------------
  // exists
  // ---------------------------------------------------------------------------

  describe('exists', () => {
    it('should return true when encrypted file exists (no device needed)', async () => {
      mockFs.access.mockResolvedValue(undefined)

      const result = await backend.exists('my-secret')
      expect(result).toBe(true)
    })

    it('should return false when encrypted file does not exist', async () => {
      mockFs.access.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      const result = await backend.exists('missing')
      expect(result).toBe(false)
    })

    it.each(['EACCES', 'ELOOP', 'EIO'])(
      'surfaces %s as a typed FilesystemError instead of reporting absence',
      async (code) => {
        mockFs.access.mockRejectedValue(Object.assign(new Error(code), { code }))

        await expect(backend.exists('locked')).rejects.toMatchObject({
          name: 'FilesystemError',
          code,
        })
      },
    )
  })

  describe('list', () => {
    it('needs readable metadata only for records with lossy legacy names', async () => {
      mockFs.readFile.mockImplementation((file) => {
        if (typeof file === 'string' && file.endsWith('metadata.json')) {
          return Promise.reject(new Error('injected metadata failure'))
        }
        return Promise.resolve(Buffer.from('1:::'))
      })
      readInventoryDir.mockResolvedValue(regularEntries('616c706861.enc'))
      await expect(new YubikeyBackend().list()).resolves.toEqual(['alpha'])
      expect(mockFs.readFile).not.toHaveBeenCalledWith(
        expect.stringContaining('metadata.json'),
        'utf8',
      )
      readInventoryDir.mockResolvedValue(regularEntries('616c706861.enc', 'efbfbd.enc'))
      // The ambiguous record is reported without hiding the identifiable one.
      await expect(new YubikeyBackend().list()).rejects.toMatchObject({
        name: 'InventoryIncompleteError',
        ids: ['alpha'],
        paths: [expect.stringMatching(/efbfbd\.enc$/)],
      })
      expect(mockFs.readFile).toHaveBeenCalledWith(expect.stringContaining('metadata.json'), 'utf8')
    })
    it('should return all entry keys from encrypted filenames', async () => {
      mockFs.readFile.mockImplementation(() => Promise.resolve(Buffer.from('1:::')))
      readInventoryDir.mockResolvedValue(
        regularEntries('6d792d736563726574.enc', '616e6f746865722d736563726574.enc'),
      )

      const result = await backend.list()
      expect(result).toEqual(['my-secret', 'another-secret'])
    })

    it('should return empty array when storage directory does not exist', async () => {
      readInventoryDir.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      const result = await backend.list()
      expect(result).toEqual([])
    })

    it('should return empty array when directory has no entries', async () => {
      readInventoryDir.mockResolvedValue([])

      const result = await backend.list()
      expect(result).toEqual([])
    })
  })
})
