import { describe, it, expect, vi, beforeEach } from 'vitest'
import * as path from 'node:path'
import * as os from 'node:os'
import { statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

/** Content written to each private stage, keyed by the stage path. */
const staged = vi.hoisted(() => new Map<string, unknown>())
/**
 * The modeled `readFile`. Entries and keys are read through a handle opened
 * without following links; the handle's read delegates here, so one model
 * (see `mockFiles`) drives both kinds of read.
 */
const readFileMock = vi.hoisted(() => vi.fn<(target: unknown) => Promise<string | Buffer>>())

// This modeled filesystem has Unix modes but no ACL utility. The integration
// tests exercise ACL removal against real directories and subprocesses.
vi.mock('node:os', async (importOriginal) => ({
  ...(await importOriginal<typeof os>()),
  platform: () => (process.platform === 'darwin' ? 'linux' : process.platform),
}))

vi.mock('node:fs/promises', async () => {
  const { statSync } = await import('node:fs')
  const { fileURLToPath } = await import('node:url')
  const regular = statSync(fileURLToPath(import.meta.url))
  return {
    mkdir: vi.fn(),
    access: vi.fn(),
    unlink: vi.fn(() => Promise.resolve(undefined)),
    open: vi.fn((target: string, flags: unknown) => {
      if (flags !== 'wx') {
        // A no-follow read: absence surfaces from the open, other failures
        // from the read, matching the modeled `readFile`.
        return Promise.resolve(readFileMock(target)).then((content) => {
          // A bounded read (wrapping keys) checks the handle's size, then reads it.
          const bytes = Buffer.from(content)
          let offset = 0
          return {
            stat: vi.fn(() =>
              Promise.resolve(Object.assign(Object.create(regular), { size: bytes.byteLength })),
            ),
            readFile: vi.fn(() => readFileMock(target)),
            read: vi.fn((buffer: Buffer, at: number, length: number) => {
              const bytesRead = bytes.copy(buffer, at, offset, offset + length)
              offset += bytesRead
              return Promise.resolve({ bytesRead, buffer })
            }),
            close: vi.fn(() => Promise.resolve(undefined)),
          }
        })
      }
      return Promise.resolve({
        writeFile: vi.fn((content: unknown) => {
          staged.set(target, content)
          return Promise.resolve(undefined)
        }),
        chmod: vi.fn(() => Promise.resolve(undefined)),
        stat: vi.fn(() => Promise.resolve({ mode: 0o600 })),
        sync: vi.fn(() => Promise.resolve(undefined)),
        close: vi.fn(() => Promise.resolve(undefined)),
      })
    }),
    link: vi.fn(() => Promise.resolve(undefined)),
    lstat: vi.fn(),
    readFile: readFileMock,
    realpath: vi.fn((target: string) => Promise.resolve(target)),
    // No sealed records unless a test lists some.
    readdir: vi.fn(() => Promise.resolve([])),
    // The `.vkl` publication lock (see util/publication-lock.ts).
    chmod: vi.fn(() => Promise.resolve(undefined)),
    mkdtemp: vi.fn((prefix: string) => Promise.resolve(`${prefix}fixture`)),
    readlink: vi.fn(() => Promise.resolve('pid:[fixture]')),
    rmdir: vi.fn(() => Promise.resolve(undefined)),
    rename: vi.fn(() => Promise.resolve(undefined)),
    writeFile: vi.fn(),
  }
})

import * as fs from 'node:fs/promises'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { getDefaultConfigDir, getPlatformDefaultConfigDir } from '../../../src/config.js'
import { SecretNotFoundError, FilesystemError, DecryptionError } from '../../../src/errors.js'
import { encryptEntry, entryIdFromPath } from '../../../src/util/at-rest.js'

const mockFs = vi.mocked(fs)

/** Fail record publication without intercepting the independent lock rename. */
function refuseRecordPublication(error: Error): void {
  mockFs.rename.mockImplementation((_source, destination) => {
    return /\.(?:enc|sec)$/u.test(String(destination)) ? Promise.reject(error) : Promise.resolve()
  })
}

/** Fault one record unlink and allow lock cleanup to proceed. */
function refuseFirstRecordDelete(error: Error): void {
  let refused = false
  mockFs.unlink.mockImplementation((file) => {
    if (!refused && /\.(?:enc|sec)$/u.test(String(file))) {
      refused = true
      return Promise.reject(error)
    }
    return Promise.resolve()
  })
}

/** Genuine regular-file metadata for the modeled entries. */
const regularFile = statSync(fileURLToPath(import.meta.url))

function noFile(): Error {
  return Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
}

/**
 * Model the files a test cares about by path: `undefined` is absent, an
 * `Error` exists but fails to read, and anything else is its content.
 */
function mockFiles(resolve: (filePath: string) => string | Buffer | Error | undefined): void {
  mockFs.lstat.mockImplementation((target, options?: { bigint?: boolean }) => {
    // After a link, the destination and its private stage are one inode
    // (the linker's own-file check stats both with `bigint`).
    if (options?.bigint === true) return Promise.resolve({ dev: 1n, ino: 1n })
    return resolve(String(target)) === undefined
      ? Promise.reject(noFile())
      : Promise.resolve(regularFile)
  })
  mockFs.readFile.mockImplementation((target) => {
    const content = resolve(typeof target === 'string' ? target : '')
    if (content === undefined) return Promise.reject(noFile())
    if (content instanceof Error) return Promise.reject(content)
    return Promise.resolve(typeof content === 'string' ? content : Buffer.from(content))
  })
}

/** The entry published by rename, with the content staged for it. */
function publishedEntry(): { dest: string; content: unknown } | undefined {
  const call = mockFs.rename.mock.calls.find(([, dest]) => /\.(?:enc|sec)$/u.test(String(dest)))
  if (call === undefined) return undefined
  const [stage, dest] = call
  return { dest: String(dest), content: staged.get(String(stage)) }
}

/** The new (issue #99) default storage dir: `<configDir>/file`. */
const defaultStorageDir = path.join(getDefaultConfigDir(), 'file')
const platformStorageDir = path.join(getPlatformDefaultConfigDir(), 'file')

describe('FileBackend', () => {
  let backend: FileBackend

  beforeEach(() => {
    backend = new FileBackend()
    vi.clearAllMocks()
    staged.clear()
    mockFiles(() => undefined)
    const noFileError = Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    // The secret-only namespace is absent unless a test explicitly models a
    // Rust-written entry. Default mocks must preserve ordinary `.enc` behavior.
    mockFs.access.mockRejectedValue(noFileError)
    mockFs.unlink.mockImplementation((target) => {
      const filePath = typeof target === 'string' ? target : ''
      return filePath.endsWith('.sec') ? Promise.reject(noFileError) : Promise.resolve(undefined)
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
        expect(mockFs.writeFile).not.toHaveBeenCalled()
      }
    })

    it('should create storage directory and write the encrypted file', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)

      await backend.store('my-secret', 'secret-value')

      // Issue #99: default storage lives under the resolved config dir
      // (getDefaultConfigDir()/file), not the legacy $HOME/.vaultkeeper/file.
      expect(mockFs.mkdir).toHaveBeenCalledWith(
        defaultStorageDir,
        expect.objectContaining({ recursive: true }),
      )
      // The link must publish the private sibling opened exclusively for this key.
      const keyPath = path.join(defaultStorageDir, '.key')
      const [stage] =
        mockFs.link.mock.calls.find(([, destination]) => destination === keyPath) ?? []
      expect(typeof stage).toBe('string')
      expect(path.dirname(String(stage))).toBe(defaultStorageDir)
      expect(stage).not.toBe(keyPath)
      expect(mockFs.open).toHaveBeenCalledWith(stage, 'wx', 0o600)
      expect(mockFs.link).toHaveBeenCalledWith(stage, keyPath)
      expect(mockFs.unlink).toHaveBeenCalledWith(stage)
      // The entry is published by renaming a private stage over it, never
      // written in place (a planted link would be written through).
      expect(mockFs.writeFile).not.toHaveBeenCalled()
      const entry = publishedEntry()
      expect(entry?.dest).toEqual(expect.stringContaining('.enc'))
      // Stored value is a v2:iv:authTag:ciphertext string
      expect(entry?.content).toEqual(
        expect.stringMatching(/^v2:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]*$/),
      )
    })

    it('should reuse an existing key file', async () => {
      mockFs.mkdir.mockResolvedValue(undefined)
      // Return a valid 32-byte key buffer when key file exists
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFiles((filePath) => (filePath.endsWith('.key') ? keyBuffer : undefined))

      await backend.store('my-secret', 'secret-value')

      expect(mockFs.link).not.toHaveBeenCalledWith(
        expect.anything(),
        expect.stringMatching(/\.key$/u),
      )
      expect(
        mockFs.rename.mock.calls.filter(([, dest]) => /\.(?:enc|sec)$/u.test(String(dest))),
      ).toHaveLength(1)
    })

    // Regression: issue #60 — BackendConfig.path was silently ignored.
    it('should store under a custom path from config, not the default location', async () => {
      const customDir = path.join(path.sep, 'custom', 'file', 'dir')
      const customBackend = new FileBackend(customDir)
      mockFs.mkdir.mockResolvedValue(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFiles((filePath) => (filePath.endsWith('.key') ? keyBuffer : undefined))

      await customBackend.store('my-secret', 'secret-value')

      expect(mockFs.mkdir).toHaveBeenCalledWith(
        customDir,
        expect.objectContaining({ recursive: true }),
      )
      expect(publishedEntry()?.dest).toEqual(expect.stringContaining(customDir))
      // Default config-dir-relative location must never be touched.
      expect(mockFs.mkdir).not.toHaveBeenCalledWith(defaultStorageDir, expect.anything())
    })

    // Regression: issue #115 — a permission failure writing the encrypted
    // entry previously propagated as the raw Node EACCES error instead of a
    // typed VaultError subclass.
    it('should surface an EACCES write failure as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const keyBuffer = Buffer.alloc(32, 0xcd)
      mockFiles((filePath) => (filePath.endsWith('.key') ? keyBuffer : undefined))
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      refuseRecordPublication(permError)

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
      mockFiles((filePath) => (filePath.endsWith('.key') ? keyBuffer : undefined))
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      refuseRecordPublication(permError)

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
      mockFiles((filePath) => (filePath.endsWith('.key') ? keyBuffer : undefined))
      const noSpaceError = Object.assign(new Error('no space left on device'), { code: 'ENOSPC' })
      refuseRecordPublication(noSpaceError)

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
      mockFiles((filePath) => (filePath.endsWith('.key') ? permError : undefined))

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
      // Only the platform-default vault has authority over the legacy store.
      legacyBackend = new FileBackend(undefined, getPlatformDefaultConfigDir())
      vi.clearAllMocks()
      mockFiles(() => undefined)
    })

    it('retrieve falls back to the legacy location when absent from the new default', async () => {
      const crypto = await import('node:crypto')
      const key = crypto.randomBytes(32)
      const encoded = encryptEntry(key, 'legacy-secret', 'legacy-value')

      mockFiles((filePath) => {
        if (filePath.startsWith(platformStorageDir) || filePath.endsWith('.sec')) {
          return undefined
        }
        if (filePath.endsWith('.enc')) {
          return encoded
        }
        return filePath.endsWith('.key') ? Buffer.from(key) : undefined
      })

      const result = await legacyBackend.retrieve('legacy-secret')
      expect(result).toBe('legacy-value')
      expect(mockFs.readFile).toHaveBeenCalledWith(expect.stringContaining(legacyStorageDir))
    })

    it('retrieve throws SecretNotFoundError when the secret exists in neither location', async () => {
      await expect(legacyBackend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('does not consult the legacy location when an explicit path is configured', async () => {
      const explicitBackend = new FileBackend(path.join(path.sep, 'explicit', 'dir'))

      await expect(explicitBackend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
      // Only the explicit dir was consulted — never the legacy dir.
      for (const call of [...mockFs.readFile.mock.calls, ...mockFs.lstat.mock.calls]) {
        const target = call[0]
        const filePath = typeof target === 'string' ? target : ''
        expect(filePath).not.toContain(legacyStorageDir)
      }
    })
  })

  describe('retrieve', () => {
    it('should decrypt and return the secret', async () => {
      // Use a real AES-256-GCM round-trip through the module by providing
      // a properly-formatted encrypted string and the matching key.
      // We mock fs at a low level to inject real encrypted data.
      const crypto = await import('node:crypto')
      const key = crypto.randomBytes(32)
      const encoded = encryptEntry(key, 'my-secret', 'my-secret-value')

      mockFs.mkdir.mockResolvedValue(undefined)
      mockFiles((filePath) => {
        if (filePath.endsWith('.enc')) return encoded
        // A fresh copy per read: the backend zeroes key buffers after use.
        return filePath.endsWith('.key') ? Buffer.from(key) : undefined
      })

      const result = await backend.retrieve('my-secret')
      expect(result).toBe('my-secret-value')
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      await expect(backend.retrieve('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('should throw a typed DecryptionError when decryption fails (bad auth tag)', async () => {
      // Provide a malformed encoded string that will fail decryption
      mockFs.mkdir.mockResolvedValue(undefined)
      const badEncoded = 'AAAA:BBBB:CCCC' // wrong base64 format for GCM
      const keyBuffer = Buffer.alloc(32, 0x01)
      mockFiles((filePath) => {
        if (filePath.endsWith('.enc')) return badEncoded
        return filePath.endsWith('.key') ? keyBuffer : undefined
      })

      await expect(backend.retrieve('corrupted')).rejects.toBeInstanceOf(DecryptionError)
      await expect(backend.retrieve('corrupted')).rejects.toThrow('Failed to decrypt secret')
    })

    // Regression: issue #115 — a non-ENOENT read error (e.g. EACCES) reading
    // the encrypted entry previously propagated as the raw Node error instead
    // of a typed VaultError subclass.
    it('should surface an EACCES read failure as a typed FilesystemError', async () => {
      mockFs.mkdir.mockResolvedValueOnce(undefined)
      const permError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      mockFiles((filePath) => (filePath.endsWith('.enc') ? permError : undefined))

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
      // The entry is readable; the key file fails.
      mockFiles((filePath) => {
        if (filePath.endsWith('.enc')) return 'AAAA:BBBB:CCCC'
        return filePath.endsWith('.key') ? permError : undefined
      })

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
    /** An authenticated established entry wherever `present` holds. */
    function mockExistingSecret(present: (filePath: string) => boolean = () => true): void {
      const key = Buffer.alloc(32, 0x7c)
      mockFiles((filePath) => {
        if (!present(filePath)) return undefined
        if (filePath.endsWith('.enc')) {
          return encryptEntry(key, entryIdFromPath(filePath), 'stored')
        }
        return filePath.endsWith('.key') ? Buffer.from(key) : undefined
      })
    }

    it('should unlink the encrypted file', async () => {
      const key = Buffer.alloc(32, 0x7a)
      mockFiles((filePath) => {
        if (filePath.endsWith('.enc')) {
          return encryptEntry(key, entryIdFromPath(filePath), 'delete-me')
        }
        return filePath.endsWith('.key') ? Buffer.from(key) : undefined
      })

      await backend.delete('my-secret')

      expect(mockFs.unlink).toHaveBeenCalledWith(expect.stringContaining('.enc'))
    })

    it('should throw SecretNotFoundError when file does not exist', async () => {
      await expect(backend.delete('missing')).rejects.toBeInstanceOf(SecretNotFoundError)
    })

    it('preserves the current .sec value when an older .enc copy cannot be read', async () => {
      const customDir = path.join(path.sep, 'custom', 'delete-order')
      const customBackend = new FileBackend(customDir)
      const readError = Object.assign(new Error('permission denied'), { code: 'EACCES' })
      mockFiles((filePath) => {
        if (filePath.endsWith('.sec')) return 'current'
        return filePath.endsWith('.enc') ? readError : undefined
      })

      await expect(customBackend.delete('shared')).rejects.toBeInstanceOf(FilesystemError)

      expect(mockFs.unlink).not.toHaveBeenCalledWith(expect.stringMatching(/\.(?:enc|sec)$/u))
    })

    // Unlink failures must identify the blocked cleanup and leave the delete retryable.
    it('preserves the shared-layout replacement when unlinking the older copy fails', async () => {
      const configDir = path.join(path.sep, 'custom', 'shared-delete')
      const signingDir = path.join(configDir, 'signing')
      const customBackend = new FileBackend(signingDir, configDir)
      const established = path.join(signingDir, '736861726564.enc')
      const permError = Object.assign(new Error('Permission denied'), { code: 'EACCES' })
      mockFiles((filePath) => {
        if (filePath === established) return Buffer.from('damaged envelope')
        return filePath === path.join(signingDir, '736861726564.sec') ? 'current' : undefined
      })
      refuseFirstRecordDelete(permError)

      await expect(customBackend.delete('shared')).rejects.toMatchObject({
        name: 'FilesystemError',
        path: established,
        code: 'EACCES',
        message: `Failed to delete older secret file at ${established}: Permission denied. Check the file and directory permissions and retry deletion.`,
      })
      const recordDeletes = mockFs.unlink.mock.calls.filter(([file]) =>
        /\.(?:enc|sec)$/u.test(String(file)),
      )
      expect(recordDeletes).toEqual([[established]])
    })

    // Regression: issue #115 — a non-ENOENT unlink error (e.g. EPERM/EACCES)
    // previously propagated as the raw Node error instead of a typed
    // VaultError subclass.
    it('should rethrow non-ENOENT filesystem errors as a typed FilesystemError', async () => {
      const permError = Object.assign(new Error('EPERM'), { code: 'EPERM' })
      mockExistingSecret()
      refuseFirstRecordDelete(permError)

      let caught: unknown
      try {
        await backend.delete('protected')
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
      mockExistingSecret()
      refuseFirstRecordDelete(permError)

      let caught: unknown
      try {
        await backend.delete('protected')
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
      const legacyBackendForDelete = new FileBackend(undefined, getPlatformDefaultConfigDir())
      const permError = Object.assign(new Error('EPERM'), { code: 'EPERM' })
      // The primary path has no entry, so the delete falls through to the
      // legacy path, where unlinking fails with EPERM.
      mockExistingSecret((filePath) => !filePath.startsWith(platformStorageDir))
      refuseFirstRecordDelete(permError)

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
      }
    })
  })

  describe('exists', () => {
    it('should return true when encrypted file exists', async () => {
      mockFiles((filePath) => (filePath.endsWith('.sec') ? 'entry' : undefined))

      const result = await backend.exists('my-secret')
      expect(result).toBe(true)
    })

    it('should return false when encrypted file does not exist', async () => {
      const result = await backend.exists('missing')
      expect(result).toBe(false)
    })
  })

  describe('list', () => {
    it('should return decoded secret IDs from .enc filenames', async () => {
      const id1Hex = Buffer.from('secret-1', 'utf8').toString('hex')
      const id2Hex = Buffer.from('secret-2', 'utf8').toString('hex')
      const key = Buffer.alloc(32, 0x7b)
      mockFs.readdir.mockResolvedValue([
        `${id1Hex}.enc`,
        `${id2Hex}.enc`,
        '.key', // should be filtered out
      ])
      mockFiles((filePath) => {
        if (filePath.endsWith('.enc')) {
          return encryptEntry(key, entryIdFromPath(filePath), 'listed-value')
        }
        return filePath.endsWith('.key') ? Buffer.from(key) : undefined
      })

      const result = await backend.list()
      expect(result).toEqual(['secret-1', 'secret-2'])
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

    it('ignores .sec filenames that are not even-length ASCII hex encoding valid UTF-8', async () => {
      mockFs.readdir.mockResolvedValue(['aéb.sec', 'f.sec', 'zz.sec', 'ff.sec'])

      const result = await backend.list()
      expect(result).toEqual([])
    })
  })
})
