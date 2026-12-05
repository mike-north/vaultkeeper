import { describe, it, expect, vi, beforeEach } from 'vitest'
import { statSync } from 'node:fs'
import * as path from 'node:path'
import * as os from 'node:os'

/**
 * Records every write through a handle returned by the mocked `open`, keyed by
 * the opened path. Entry stages and wrapping-key stages both publish through
 * exclusively opened handles, so tests select the entry stage by path.
 */
const handleWrite = vi.hoisted(() => vi.fn<(stagePath: string, data: unknown) => Promise<void>>())

vi.mock('node:fs/promises', () => ({
  mkdir: vi.fn(),
  access: vi.fn(),
  unlink: vi.fn(() => Promise.resolve(undefined)),
  open: vi.fn((stagePath: unknown) =>
    Promise.resolve({
      writeFile: (data: unknown) => handleWrite(String(stagePath), data),
      chmod: vi.fn(() => Promise.resolve(undefined)),
      close: vi.fn(() => Promise.resolve(undefined)),
    }),
  ),
  link: vi.fn(() => Promise.resolve(undefined)),
  readFile: vi.fn(),
  readdir: vi.fn(),
  rename: vi.fn(),
  realpath: vi.fn(),
  lstat: vi.fn(),
  stat: vi.fn(),
  writeFile: vi.fn(),
}))

import * as fs from 'node:fs/promises'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { getDefaultConfigDir, getPlatformDefaultConfigDir } from '../../../src/config.js'
import { SecretNotFoundError, FilesystemError, DecryptionError } from '../../../src/errors.js'

const mockFs = vi.mocked(fs)

/** Wrapping-key stages are dot-prefixed; secret-entry stages never contain a dot. */
function entryStageWrites(): [string, unknown][] {
  return handleWrite.mock.calls.filter(([stagePath]) => !path.basename(stagePath).includes('.'))
}

/** The new (issue #99) default storage dir: `<configDir>/file`. */
const defaultStorageDir = path.join(getDefaultConfigDir(), 'file')

describe('FileBackend', () => {
  let backend: FileBackend

  beforeEach(() => {
    backend = new FileBackend()
    vi.clearAllMocks()
    handleWrite.mockReset()
    handleWrite.mockResolvedValue(undefined)
    // Most unit cases model an ordinary current entry. Tests for missing,
    // linked, or legacy entries override this classification explicitly.
    mockFs.lstat.mockImplementation((entryPath) => {
      if (String(entryPath).endsWith('.del')) {
        return Promise.reject(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))
      }
      return Promise.resolve(statSync(new URL(import.meta.url)))
    })
  })

  describe('isAvailable', () => {
    it('should return true when the storage directory can be created', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)

      const result = await backend.isAvailable()
      expect(result).toBe(true)
    })

    it('should return false when storage directory creation fails with a filesystem error', async () => {
      const permError = Object.assign(new Error('Permission denied'), { code: 'EACCES' })
      mockFs.mkdir.mockRejectedValue(permError)

      const result = await backend.isAvailable()
      expect(result).toBe(false)
    })
  })

  describe('store', () => {
    // Regression: issue #133 review — with `{ recursive: true }`, mkdir never
    // throws EEXIST for a directory that already exists (that case resolves
    // silently); EEXIST means the storage path itself already exists as
    // something other than a directory (e.g. a regular file). Swallowing it
    // let a genuine file/directory collision pass silently instead of
    // surfacing as a typed FilesystemError.
    it('should surface an EEXIST mkdir failure (storage path occupied by a file) as a typed FilesystemError instead of silently continuing', async () => {
      const eexistError = Object.assign(new Error('EEXIST: file already exists, mkdir'), {
        code: 'EEXIST',
      })
      mockFs.mkdir.mockRejectedValueOnce(eexistError)

      let caught: unknown
      try {
        await backend.store('my-secret', 'secret-value')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.code).toBe('EEXIST')
        expect(caught.cause).toBe(eexistError)
        // Must not have proceeded to attempt the write as if the directory
        // were ready.
        expect(handleWrite).not.toHaveBeenCalled()
      }
    })

    it('should create storage directory and write the encrypted file', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)
      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.readFile.mockRejectedValueOnce(noFileError) // key not found

      await backend.store('my-secret', 'secret-value')

      // Issue #99: default storage lives under the resolved config dir
      // (getDefaultConfigDir()/file), not the legacy $HOME/.vaultkeeper/file.
      expect(mockFs.mkdir).toHaveBeenCalledWith(
        defaultStorageDir,
        expect.objectContaining({ recursive: true }),
      )
      // The link must publish the private sibling opened exclusively for this key.
      const [stage] = mockFs.open.mock.calls[0] ?? []
      const keyPath = path.join(defaultStorageDir, '.key')
      expect(typeof stage).toBe('string')
      expect(path.dirname(String(stage))).toBe(defaultStorageDir)
      expect(stage).not.toBe(keyPath)
      expect(mockFs.open).toHaveBeenCalledWith(stage, 'wx', 0o600)
      expect(mockFs.link).toHaveBeenCalledWith(stage, keyPath)
      expect(mockFs.unlink).toHaveBeenCalledWith(stage)
      const entryWrites = entryStageWrites()
      expect(entryWrites).toHaveLength(1)
      const encryptedWriteCall = entryWrites[0]
      const encryptedStage = encryptedWriteCall?.[0]
      if (typeof encryptedStage !== 'string') throw new TypeError('expected a string stage path')
      // The entry stage is reserved exclusively, never truncated in place.
      expect(mockFs.open).toHaveBeenCalledWith(encryptedStage, 'wx', 0o600)
      expect(mockFs.writeFile).not.toHaveBeenCalled()
      expect(path.dirname(encryptedStage)).toBe(defaultStorageDir)
      expect(path.basename(encryptedStage)).toHaveLength(
        `${Buffer.from('my-secret').toString('hex')}.enc`.length,
      )
      expect(path.basename(encryptedStage)).not.toContain('.')
      expect(mockFs.rename).toHaveBeenCalledWith(
        encryptedStage,
        path.join(defaultStorageDir, `${Buffer.from('my-secret').toString('hex')}.enc`),
      )
      // Stored value is a base64:base64:base64 string (iv:authTag:ciphertext)
      expect(encryptedWriteCall?.[1]).toEqual(
        expect.stringMatching(/^[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]*$/),
      )
    })

    it('retries a stage-name collision without truncating or removing the occupied stage', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValueOnce(Buffer.alloc(32, 0xcd)) // key exists
      const occupied = Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
      mockFs.open.mockRejectedValueOnce(occupied)

      await backend.store('', 'secret-value')

      const [firstStage] = mockFs.open.mock.calls[0] ?? []
      const [secondStage] = mockFs.open.mock.calls[1] ?? []
      expect(mockFs.open).toHaveBeenNthCalledWith(1, firstStage, 'wx', 0o600)
      expect(mockFs.open).toHaveBeenNthCalledWith(2, secondStage, 'wx', 0o600)
      expect(secondStage).not.toBe(firstStage)
      // The other publication's stage is neither written nor cleaned up.
      expect(entryStageWrites().map(([stagePath]) => stagePath)).toEqual([secondStage])
      expect(mockFs.writeFile).not.toHaveBeenCalled()
      expect(mockFs.unlink).not.toHaveBeenCalledWith(firstStage)
      expect(mockFs.rename).toHaveBeenCalledWith(secondStage, path.join(defaultStorageDir, '.enc'))
    })

    it('removes only its own stage when the stage write fails', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)
      mockFs.readFile.mockResolvedValueOnce(Buffer.alloc(32, 0xcd)) // key exists
      const noSpace = Object.assign(new Error('no space left on device'), { code: 'ENOSPC' })
      handleWrite.mockRejectedValueOnce(noSpace)

      await expect(backend.store('my-secret', 'secret-value')).rejects.toBeInstanceOf(
        FilesystemError,
      )

      const [stage] = mockFs.open.mock.calls[0] ?? []
      expect(mockFs.unlink).toHaveBeenCalledExactlyOnceWith(stage)
      expect(mockFs.rename).not.toHaveBeenCalled()
    })

    it('should reuse an existing key file', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)
      // Return a valid 32-byte key buffer when key file exists
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer) // key exists

      await backend.store('my-secret', 'secret-value')

      expect(entryStageWrites()).toHaveLength(1)
    })

    // Regression: issue #60 — BackendConfig.path was silently ignored.
    it('should store under a custom path from config, not the default location', async () => {
      const customDir = path.join(path.sep, 'custom', 'file', 'dir')
      const customBackend = new FileBackend(customDir)
      mockFs.mkdir.mockResolvedValue(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer) // key exists

      await customBackend.store('my-secret', 'secret-value')

      expect(mockFs.mkdir).toHaveBeenCalledWith(
        customDir,
        expect.objectContaining({ recursive: true }),
      )
      const encryptedWriteCall = entryStageWrites()[0]
      expect(encryptedWriteCall?.[0]).toEqual(expect.stringContaining(customDir))
      // Default config-dir-relative location must never be touched.
      expect(mockFs.mkdir).not.toHaveBeenCalledWith(defaultStorageDir, expect.anything())
    })

    // Regression: issue #115 — a permission failure writing the encrypted
    // entry previously propagated as the raw Node EACCES error instead of a
    // typed VaultError subclass.
    it('should surface an EACCES write failure as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer) // key exists
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      handleWrite.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await backend.store('my-secret', 'secret-value')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.message).toContain('permission denied')
      }
    })

    // Regression: issue #133 — the wrap that converts a caught fs failure
    // into a typed FilesystemError discarded the original
    // NodeJS.ErrnoException, so `.code` survived only as text embedded in
    // `.message` and `.cause` was never set. Consumers had no machine-readable
    // way to distinguish e.g. EACCES from ENOSPC.
    it('should preserve the errno code and cause on an EACCES write failure', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer) // key exists
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      handleWrite.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await backend.store('my-secret', 'secret-value')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.code).toBe('EACCES')
        expect(caught.cause).toBe(permError)
      }
    })

    // Regression: issue #133 — same errno-preservation guarantee for a
    // non-permission errno (disk full), which the message-text-only approach
    // couldn't reliably distinguish from a permission failure.
    it('should preserve the ENOSPC errno code and cause on a write failure (non-permission errno)', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer) // key exists
      const noSpaceError = Object.assign(new Error('no space left on device'), { code: 'ENOSPC' })
      handleWrite.mockRejectedValueOnce(noSpaceError)

      let caught: unknown
      try {
        await backend.store('my-secret', 'secret-value')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.code).toBe('ENOSPC')
        expect(caught.cause).toBe(noSpaceError)
      }
    })

    // Regression: PR #126 review — getOrCreateWrapKey() (util/at-rest.ts),
    // used to read/create the `.key` wrapping-key file, still rethrew a raw
    // Node error on a non-ENOENT readFile failure, so an EACCES on the key
    // file (as opposed to the entry file) bypassed the typed-error wrapping
    // added for the entry read/write/delete paths.
    it('should surface an EACCES failure reading the wrapping key file as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      mockFs.readFile.mockRejectedValueOnce(permError) // key file read fails

      let caught: unknown
      try {
        await backend.store('my-secret', 'secret-value')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.message).toContain('permission denied')
        // Regression: issue #133 — the wrapping-key helper must also
        // preserve the errno code and cause, not just the message.
        expect(caught.code).toBe('EACCES')
        expect(caught.cause).toBe(permError)
      }
    })
  })

  describe('legacy $HOME/.vaultkeeper/file fallback (issue #99 back-compat)', () => {
    let legacyBackend: FileBackend
    const legacyStorageDir = path.join(os.homedir(), '.vaultkeeper', 'file')

    beforeEach(() => {
      // No explicit storageDir/configDir → legacy fallback is active.
      legacyBackend = new FileBackend()
      vi.clearAllMocks()
    })

    it('retrieve falls back to the legacy location when absent from the new default', async () => {
      const crypto = await import('node:crypto')
      const key = crypto.randomBytes(32)
      const iv = crypto.randomBytes(12)
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })
      const encrypted = Buffer.concat([cipher.update('legacy-value', 'utf8'), cipher.final()])
      const authTag = cipher.getAuthTag()
      const encoded = [
        iv.toString('base64'),
        authTag.toString('base64'),
        encrypted.toString('base64'),
      ].join(':')

      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.readFile.mockImplementation((target) => {
        const filePath = typeof target === 'string' ? target : ''
        if (filePath.startsWith(defaultStorageDir)) {
          return Promise.reject(noFileError)
        }
        if (filePath.endsWith('.enc')) {
          return Promise.resolve(encoded)
        }
        return Promise.resolve(key)
      })

      const result = await legacyBackend.retrieve('legacy-secret')
      expect(result).toBe('legacy-value')
      expect(mockFs.readFile).toHaveBeenCalledWith(
        expect.stringContaining(legacyStorageDir),
        'utf8',
      )
    })

    it('retrieve throws SecretNotFoundError when the secret exists in neither location', async () => {
      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.readFile.mockRejectedValue(noFileError)

      await expect(legacyBackend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('does not consult the legacy location when an explicit path is configured', async () => {
      const explicitBackend = new FileBackend(path.join(path.sep, 'explicit', 'dir'))
      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.readFile.mockRejectedValue(noFileError)

      await expect(explicitBackend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
      // Only the explicit dir was consulted — never the legacy dir.
      for (const call of mockFs.readFile.mock.calls) {
        const target = call[0]
        const filePath = typeof target === 'string' ? target : ''
        expect(filePath).not.toContain(legacyStorageDir)
      }
    })
  })

  describe('retrieve', () => {
    it('preserves a deletion-marker metadata failure for an isolated store', async () => {
      const scopedBackend = new FileBackend('/isolated/file-store')
      const permissionError = Object.assign(new Error('EACCES'), { code: 'EACCES' })
      mockFs.lstat.mockRejectedValueOnce(permissionError)

      await expect(scopedBackend.retrieve('protected')).rejects.toMatchObject({
        name: FilesystemError.name,
        permission: 'read',
        code: 'EACCES',
        cause: permissionError,
      })
      expect(mockFs.readFile).toHaveBeenCalledWith(
        path.join('/isolated/file-store', `${Buffer.from('protected').toString('hex')}.enc`),
        'utf8',
      )
    })

    it('should decrypt and return the secret', async () => {
      // Use a real AES-256-GCM round-trip through the module by providing
      // a properly-formatted encrypted string and the matching key.
      // We mock fs at a low level to inject real encrypted data.
      const crypto = await import('node:crypto')
      const key = crypto.randomBytes(32)
      const iv = crypto.randomBytes(12)
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })
      const encrypted = Buffer.concat([cipher.update('my-secret-value', 'utf8'), cipher.final()])
      const authTag = cipher.getAuthTag()
      const encoded = [
        iv.toString('base64'),
        authTag.toString('base64'),
        encrypted.toString('base64'),
      ].join(':')

      mockFs.mkdir.mockResolvedValue(undefined)
      // readFile for entry (called first in retrieve)
      mockFs.readFile.mockResolvedValueOnce(encoded) // entry file
      mockFs.readFile.mockResolvedValueOnce(key) // key file

      const result = await backend.retrieve('my-secret')
      expect(result).toBe('my-secret-value')
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.readFile.mockRejectedValueOnce(noFileError)

      await expect(backend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('should throw a typed DecryptionError when decryption fails (bad auth tag)', async () => {
      // Provide a malformed encoded string that will fail decryption
      mockFs.mkdir.mockResolvedValue(undefined)
      const badEncoded = 'AAAA:BBBB:CCCC' // wrong base64 format for GCM
      const keyBuffer = Buffer.alloc(32, 0x01)
      mockFs.readFile.mockResolvedValueOnce(badEncoded)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer)

      await expect(backend.retrieve('corrupted')).rejects.toBeInstanceOf(DecryptionError)
      mockFs.readFile.mockResolvedValueOnce(badEncoded)
      mockFs.readFile.mockResolvedValueOnce(keyBuffer)
      await expect(backend.retrieve('corrupted')).rejects.toThrow('Failed to decrypt secret')
    })

    // Regression: issue #115 — a non-ENOENT read error (e.g. EACCES) reading
    // the encrypted entry previously propagated as the raw Node error instead
    // of a typed VaultError subclass.
    it('should surface an EACCES read failure as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      mockFs.readFile.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await backend.retrieve('protected')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.message).toContain('permission denied')
        // Regression: issue #133 — errno code and cause must survive the
        // wrap, not just the message text.
        expect(caught.code).toBe('EACCES')
        expect(caught.cause).toBe(permError)
      }
    })

    // Regression: PR #126 review — an EACCES reading the `.key` wrapping-key
    // file (as opposed to the entry file) went through
    // getOrCreateWrapKey() (util/at-rest.ts), which still rethrew the raw
    // Node error rather than a typed FilesystemError.
    it('should surface an EACCES failure reading the wrapping key file as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      // First readFile call (entry) succeeds; second (key file) fails.
      mockFs.readFile.mockResolvedValueOnce('AAAA:BBBB:CCCC')
      mockFs.readFile.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await backend.retrieve('protected')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.message).toContain('permission denied')
        expect(caught.code).toBe('EACCES')
        expect(caught.cause).toBe(permError)
      }
    })
  })

  describe('delete', () => {
    it('does not open an ordinary current entry before unlinking it', async () => {
      const scopedBackend = new FileBackend('/isolated/file-store')
      mockFs.unlink.mockResolvedValue(undefined)

      await scopedBackend.delete('my-secret')

      expect(mockFs.readFile).not.toHaveBeenCalled()
      expect(mockFs.unlink).toHaveBeenCalledWith(
        path.join('/isolated/file-store', `${Buffer.from('my-secret').toString('hex')}.enc`),
      )
    })

    const explicitBackend = new FileBackend(defaultStorageDir)

    it('should unlink the encrypted file', async () => {
      mockFs.unlink.mockResolvedValue(undefined)

      await explicitBackend.delete('my-secret')

      expect(mockFs.unlink).toHaveBeenCalledWith(expect.stringContaining('.enc'))
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.unlink.mockRejectedValue(noFileError)

      await expect(backend.delete('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    // Regression: issue #115 — a non-ENOENT unlink error (e.g. EPERM/EACCES)
    // previously propagated as the raw Node error instead of a typed
    // VaultError subclass.
    it('should rethrow non-ENOENT filesystem errors as a typed FilesystemError', async () => {
      const permError = Object.assign(new Error('EPERM'), { code: 'EPERM' })
      mockFs.unlink.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await explicitBackend.delete('protected')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.message).toContain('EPERM')
        // Regression: issue #133 — the delete-path wrap must also preserve
        // the errno code and cause, not just embed the code in the message.
        expect(caught.code).toBe('EPERM')
        expect(caught.cause).toBe(permError)
      }
    })

    // Regression: PR #126 review — the delete path wrapped unlink failures
    // with the 'write' operation label, so the message read "Failed to
    // write secret file..." for what was actually a delete. Must say delete.
    it('should describe a non-ENOENT unlink failure as a delete, not a write', async () => {
      const permError = Object.assign(new Error('EPERM'), { code: 'EPERM' })
      mockFs.unlink.mockRejectedValueOnce(permError)

      let caught: unknown
      try {
        await explicitBackend.delete('protected')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.permission).toBe('delete')
        expect(caught.message).toContain('Failed to delete secret file')
        expect(caught.message).not.toContain('Failed to write secret file')
      }
    })

    // Same operation-label bug on the legacy-location delete path.
    it('should describe a non-ENOENT unlink failure on the legacy path as a delete', async () => {
      const configDir = getPlatformDefaultConfigDir()
      const legacyBackendForDelete = new FileBackend(undefined, configDir)
      const legacyDir = path.join(os.homedir(), '.vaultkeeper', 'file')
      mockFs.realpath
        .mockResolvedValueOnce(path.join(configDir, 'file'))
        .mockResolvedValueOnce(legacyDir)
      const missing = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.lstat.mockRejectedValueOnce(missing)
      const legacyEntry = statSync(new URL(import.meta.url))
      vi.spyOn(legacyEntry, 'isFile').mockReturnValue(true)
      mockFs.lstat.mockResolvedValueOnce(legacyEntry)
      const permError = Object.assign(new Error('EPERM'), { code: 'EPERM' })
      mockFs.unlink.mockImplementation((entryPath) =>
        Promise.reject(path.dirname(String(entryPath)) === legacyDir ? permError : missing),
      )

      let caught: unknown
      try {
        await legacyBackendForDelete.delete('protected')
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(FilesystemError)
      if (caught instanceof FilesystemError) {
        expect(caught.permission).toBe('delete')
        expect(caught.message).toContain('Failed to delete secret file')
        expect(path.dirname(caught.path)).toBe(legacyDir)
        expect(caught.code).toBe('EPERM')
        expect(caught.cause).toBe(permError)
      }
      expect(mockFs.unlink).toHaveBeenCalledWith(
        path.join(legacyDir, `${Buffer.from('protected').toString('hex')}.enc`),
      )
      expect(mockFs.unlink).toHaveBeenCalledTimes(1)
    })
  })

  describe('exists', () => {
    it('rechecks the preferred current entry before a marker reports absence', async () => {
      const missing = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.access.mockRejectedValueOnce(missing).mockResolvedValueOnce(undefined)
      mockFs.lstat.mockResolvedValueOnce(statSync(new URL(import.meta.url)))

      await expect(backend.exists('replacement')).resolves.toBe(true)
      expect(mockFs.access).toHaveBeenCalledTimes(2)
    })

    it('rechecks current after a concurrent legacy removal reports absence', async () => {
      const missing = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      mockFs.access
        .mockRejectedValueOnce(missing)
        .mockRejectedValueOnce(missing)
        .mockResolvedValueOnce(undefined)

      await expect(backend.exists('replacement')).resolves.toBe(true)
      expect(mockFs.access).toHaveBeenCalledTimes(3)
    })

    it('should return true when encrypted file exists', async () => {
      mockFs.readFile.mockResolvedValueOnce('encrypted entry')

      const result = await backend.exists('my-secret')
      expect(result).toBe(true)
    })

    it('should return false when encrypted file does not exist', async () => {
      mockFs.access.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      const result = await backend.exists('missing')
      expect(result).toBe(false)
    })

    it('should report an unreadable but metadata-visible encrypted file as present', async () => {
      const permissionError = Object.assign(new Error('EACCES'), { code: 'EACCES' })
      mockFs.access.mockResolvedValue(undefined)
      mockFs.readFile.mockRejectedValue(permissionError)

      await expect(backend.exists('protected')).resolves.toBe(true)
      expect(mockFs.readFile).not.toHaveBeenCalled()
    })
  })

  describe('list', () => {
    it('should return decoded secret IDs from .enc filenames', async () => {
      const id1Hex = Buffer.from('secret-1', 'utf8').toString('hex')
      const id2Hex = Buffer.from('secret-2', 'utf8').toString('hex')
      mockFs.readdir.mockResolvedValue([
        `${id1Hex}.enc`,
        `${id2Hex}.enc`,
        '.key', // should be filtered out
      ])

      const result = await backend.list()
      expect(result).toEqual(['secret-1', 'secret-2'])
      expect(mockFs.readFile).not.toHaveBeenCalled()
    })

    it('should return an empty array when storage directory does not exist', async () => {
      mockFs.readdir.mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))

      const result = await backend.list()
      expect(result).toEqual([])
    })

    it('should return an empty array when no .enc files exist', async () => {
      mockFs.readdir.mockResolvedValue(['.key'])

      const result = await backend.list()
      expect(result).toEqual([])
    })
  })
})
