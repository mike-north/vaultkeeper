/**
 * Integration tests for file-backend path isolation and legacy fallback.
 *
 * Verifies that a custom `path` on a file backend config is honored end to end:
 * secrets land under the configured directory and a second consumer with the
 * same config reads and deletes them there. Default-path deletes also cover
 * the legacy `$HOME/.vaultkeeper/file` lookup source.
 *
 * These tests use real temp directories and the real Node crypto file backend.
 * `$HOME` is redirected to an isolated temp dir so the real home is never
 * touched and "not under default location" can be asserted hermetically.
 *
 * @see https://github.com/mike-north/vaultkeeper/issues/60
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import * as fs from 'node:fs/promises'
import * as osModule from 'node:os'
import * as path from 'node:path'

// Redirect homedir before the backend modules compute any default path.
let overriddenHome = ''

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof osModule>()
  return {
    ...actual,
    homedir: () => (overriddenHome !== '' ? overriddenHome : actual.homedir()),
  }
})

// Use the real filesystem and let tests observe atomic publication and unlink
// boundaries without replacing the filesystem behavior itself.
vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>()
  return {
    ...actual,
    lstat: vi.fn(actual.lstat),
    readdir: vi.fn(actual.readdir),
    readFile: vi.fn(actual.readFile),
    rename: vi.fn(actual.rename),
    unlink: vi.fn(actual.unlink),
  }
})

import { FileBackend } from '../../../src/backend/file-backend.js'
import { FilesystemError, SecretNotFoundError } from '../../../src/errors.js'
import { VaultKeeper } from '../../../src/vault.js'
import { BackendRegistry } from '../../../src/backend/registry.js'
import { registerBuiltinBackends } from '../../../src/backend/register-builtins.js'
import type { VaultConfig, BackendConfig } from '../../../src/types.js'

let fakeHome = ''
let customDir = ''
let defaultConfigDir = ''

/** Hex-encoded entry filename, matching FileBackend.getEntryPath. */
function entryFile(id: string): string {
  return `${Buffer.from(id, 'utf8').toString('hex')}.enc`
}

function fileConfig(storagePath?: string): VaultConfig {
  const backend: BackendConfig =
    storagePath === undefined
      ? { type: 'file', enabled: true }
      : { type: 'file', enabled: true, path: storagePath }
  return {
    version: 1,
    backends: [backend],
    keyRotation: { gracePeriodDays: 7 },
    defaults: { ttlMinutes: 30, trustTier: 3 },
  }
}

beforeEach(async () => {
  // Ensure built-in backends are registered even though this test does not
  // import the package barrel (which normally triggers registration).
  registerBuiltinBackends()
  fakeHome = await fs.mkdtemp(path.join(osModule.tmpdir(), 'vk-home-'))
  customDir = await fs.mkdtemp(path.join(osModule.tmpdir(), 'vk-custom-'))
  overriddenHome = fakeHome
  defaultConfigDir = path.join(fakeHome, '.config', 'vaultkeeper')
  // Legacy fallback applies only to the platform-default config directory.
  // On Windows that is `%APPDATA%/vaultkeeper`, so point it at the same
  // temporary directory the Unix default resolves to.
  vi.stubEnv('APPDATA', path.join(fakeHome, '.config'))
})

afterEach(async () => {
  overriddenHome = ''
  vi.unstubAllEnvs()
  await fs.rm(fakeHome, { recursive: true, force: true })
  await fs.rm(customDir, { recursive: true, force: true })
  vi.restoreAllMocks()
})

describe('BackendConfig.path plumbing (file backend)', () => {
  it('stores the encrypted secret under the custom path and not the default home location', async () => {
    const config = fileConfig(customDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, config, configDir: fakeHome })

    await vault.store('api-key', 'sk-live-abc123')

    // Encrypted entry exists under the configured directory.
    const customEntries = await fs.readdir(customDir)
    expect(customEntries).toContain(entryFile('api-key'))

    // Nothing was written to the default $HOME/.vaultkeeper/file location.
    const defaultDir = path.join(fakeHome, '.vaultkeeper', 'file')
    await expect(fs.readdir(defaultDir)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('retrieves the secret through a backend built from the same config', async () => {
    const config = fileConfig(customDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, config, configDir: fakeHome })
    await vault.store('api-key', 'sk-live-abc123')

    // #resolveBackend uses BackendRegistry.create(type, config); mirror that
    // path to read the value back from the custom directory.
    const backend = BackendRegistry.create('file', config.backends[0])
    expect(await backend.retrieve('api-key')).toBe('sk-live-abc123')
  })

  it('lets a second VaultKeeper instance with the same config delete from the custom path', async () => {
    const config = fileConfig(customDir)
    const legacyBackend = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await legacyBackend.store('api-key', 'legacy-kept')
    const vault1 = await VaultKeeper.init({ skipDoctor: true, config, configDir: fakeHome })
    await vault1.store('api-key', 'sk-live-abc123')
    expect(await fs.readdir(customDir)).toContain(entryFile('api-key'))

    const vault2 = await VaultKeeper.init({ skipDoctor: true, config, configDir: fakeHome })
    await vault2.delete('api-key')

    expect(await fs.readdir(customDir)).not.toContain(entryFile('api-key'))
    await expect(legacyBackend.retrieve('api-key')).resolves.toBe('legacy-kept')
  })

  it('uses the resolved config dir when no path is configured (issue #99)', async () => {
    const config: VaultConfig = {
      version: 1,
      backends: [{ type: 'file', enabled: true }],
      keyRotation: { gracePeriodDays: 7 },
      defaults: { ttlMinutes: 30, trustTier: 3 },
    }
    const vault = await VaultKeeper.init({ skipDoctor: true, config, configDir: fakeHome })

    await vault.store('api-key', 'sk-live-abc123')

    // Default storage now lives under the resolved config dir (fakeHome/file),
    // not the legacy $HOME/.vaultkeeper/file location.
    const configDirDefault = path.join(fakeHome, 'file')
    const entries = await fs.readdir(configDirDefault)
    expect(entries).toContain(entryFile('api-key'))

    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    await expect(fs.readdir(legacyDir)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('does not delete a real-home legacy credential through a config-dir override', async () => {
    const legacyBackend = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await legacyBackend.store('home-only', 'must-survive-isolated-delete')
    const isolatedVault = await VaultKeeper.init({
      skipDoctor: true,
      config: fileConfig(),
      configDir: customDir,
    })

    await expect(isolatedVault.delete('home-only')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(legacyBackend.retrieve('home-only')).resolves.toBe('must-survive-isolated-delete')
  })

  it.each([
    ['a trailing slash', (dir: string) => Promise.resolve(`${dir}/`)],
    ['a dot segment', (dir: string) => Promise.resolve(path.join(dir, '..', '.', 'vaultkeeper'))],
    [
      'a symlink',
      async (dir: string) => {
        const alias = path.join(fakeHome, 'config-alias')
        await fs.symlink(dir, alias)
        return alias
      },
    ],
  ])(
    'treats the default config dir spelled with %s as the default store when deleting',
    async (_label, spell) => {
      await fs.mkdir(defaultConfigDir, { recursive: true })
      const legacyBackend = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
      const current = new FileBackend(undefined, defaultConfigDir)
      await current.store('aliased', 'current-value')
      await legacyBackend.store('aliased', 'retired-value')

      await new FileBackend(undefined, await spell(defaultConfigDir)).delete('aliased')

      await expect(
        new FileBackend(undefined, defaultConfigDir).retrieve('aliased'),
      ).rejects.toBeInstanceOf(SecretNotFoundError)
    },
  )

  it('does not treat a missing `..` spelling as the default store, since a symlinked parent can resolve it elsewhere', async () => {
    const link = path.join(fakeHome, 'outside-link')
    await fs.symlink(customDir, link)
    // Lexically this is the default dir; the kernel resolves it beside customDir.
    const deceptive = `${link}${path.sep}..${path.sep}.config${path.sep}vaultkeeper`
    await new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file')).store('home-only', 'legacy')

    await expect(
      new FileBackend(undefined, deceptive).retrieve('home-only'),
    ).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('reads a secret from the legacy $HOME/.vaultkeeper/file location when absent from the new default (issue #99 back-compat)', async () => {
    // Simulate a secret written under the pre-#99 default before this fix
    // existed, using a fresh FileBackend pointed directly at the legacy dir.
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyBackend = BackendRegistry.create('file', {
      type: 'file',
      enabled: true,
      path: legacyDir,
    })
    await legacyBackend.store('legacy-key', 'legacy-secret-value')

    const config: VaultConfig = {
      version: 1,
      backends: [{ type: 'file', enabled: true }],
      keyRotation: { gracePeriodDays: 7 },
      defaults: { ttlMinutes: 30, trustTier: 3 },
    }
    const vault = await VaultKeeper.init({ skipDoctor: true, config, configDir: defaultConfigDir })

    const jwe = await vault.setup('legacy-key', { skipTrust: true })
    const { token } = await vault.authorize(jwe)
    let secret: string | undefined
    vault.getSecret(token).read((buf) => {
      secret = buf.toString('utf8')
    })
    expect(secret).toBe('legacy-secret-value')

    // New default location was never written to by the legacy-only read.
    const configDirDefault = path.join(defaultConfigDir, 'file')
    await expect(fs.readdir(configDirDefault)).rejects.toMatchObject({ code: 'ENOENT' })

    await vault.delete('legacy-key')
    await expect(legacyBackend.retrieve('legacy-key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(vault.delete('legacy-key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('deletes current and legacy copies without affecting unrelated or custom-path records', async () => {
    const legacyBackend = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    const customBackend = new FileBackend(customDir)
    const vault = await VaultKeeper.init({
      skipDoctor: true,
      config: fileConfig(),
      configDir: defaultConfigDir,
    })

    await vault.store('rotated-key', 'current-value')
    await legacyBackend.store('rotated-key', 'retired-value')
    await vault.store('current-unrelated', 'current-kept')
    await legacyBackend.store('legacy-unrelated', 'legacy-kept')
    await customBackend.store('rotated-key', 'custom-kept')
    await expect(
      new FileBackend(undefined, defaultConfigDir).retrieve('rotated-key'),
    ).resolves.toBe('current-value')

    await vault.delete('rotated-key')

    const deletedCurrentEntry = path.join(defaultConfigDir, 'file', entryFile('rotated-key'))
    await expect(fs.lstat(deletedCurrentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    const reopened = new FileBackend(undefined, defaultConfigDir)
    await expect(reopened.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(reopened.exists('rotated-key')).resolves.toBe(false)
    expect(new Set(await reopened.list())).toEqual(
      new Set(['current-unrelated', 'legacy-unrelated']),
    )
    await expect(reopened.retrieve('current-unrelated')).resolves.toBe('current-kept')
    await expect(reopened.retrieve('legacy-unrelated')).resolves.toBe('legacy-kept')
    await expect(new FileBackend(customDir).retrieve('rotated-key')).resolves.toBe('custom-kept')
  })

  it('keeps the current value visible while the legacy entry is being removed', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyBackend = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await backend.store('rotated-key', 'current-value')
    await legacyBackend.store('rotated-key', 'retired-value')

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let currentObserved = false
    vi.mocked(fs.unlink).mockImplementationOnce(async (entryPath) => {
      await actualFs.unlink(entryPath)
      await expect(
        new FileBackend(undefined, defaultConfigDir).retrieve('rotated-key'),
      ).resolves.toBe('current-value')
      currentObserved = true
    })

    await backend.delete('rotated-key')

    expect(currentObserved).toBe(true)
    await expect(backend.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('preserves a replacement stored after a legacy-only deletion becomes visible', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await fs.mkdir(path.join(defaultConfigDir, 'file'), { recursive: true })
    await legacy.store('key', 'retired')
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    const legacyEntry = path.join(fakeHome, '.vaultkeeper', 'file', entryFile('key'))
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      await actualFs.unlink(entryPath)
      if (entryPath === legacyEntry) {
        await expect(
          new FileBackend(undefined, defaultConfigDir).retrieve('key'),
        ).rejects.toBeInstanceOf(SecretNotFoundError)
        await new FileBackend(undefined, defaultConfigDir).store('key', 'replacement')
      }
    })

    await backend.delete('key')
    await expect(new FileBackend(undefined, defaultConfigDir).retrieve('key')).resolves.toBe(
      'replacement',
    )
  })

  it('does not let an already-published store undo a later delete', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await legacy.store('key', 'retired')
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let observePublication: (() => void) | undefined
    let resumeStore: (() => void) | undefined
    const publicationObserved = new Promise<void>((resolve) => {
      observePublication = resolve
    })
    const storeCanFinish = new Promise<void>((resolve) => {
      resumeStore = resolve
    })
    vi.mocked(fs.rename).mockImplementationOnce(async (oldPath, newPath) => {
      await actualFs.rename(oldPath, newPath)
      observePublication?.()
      await storeCanFinish
    })

    const store = backend.store('key', 'replacement')
    await publicationObserved
    await backend.delete('key')
    resumeStore?.()
    await store

    await expect(
      new FileBackend(undefined, defaultConfigDir).retrieve('key'),
    ).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('preserves a store published after an absent-current deletion snapshot', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await legacy.store('key', 'retired')
    await fs.mkdir(path.join(defaultConfigDir, 'file'), { recursive: true })
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let snapshotCurrent: (() => void) | undefined
    let resumeDelete: (() => void) | undefined
    const currentSnapshotTaken = new Promise<void>((resolve) => {
      snapshotCurrent = resolve
    })
    const deleteCanContinue = new Promise<void>((resolve) => {
      resumeDelete = resolve
    })
    vi.mocked(fs.lstat)
      .mockImplementationOnce(actualFs.lstat)
      .mockImplementationOnce(async (entryPath) => {
        snapshotCurrent?.()
        await deleteCanContinue
        return actualFs.lstat(entryPath)
      })
    let storePublished: (() => void) | undefined
    let resumeStore: (() => void) | undefined
    const publicationObserved = new Promise<void>((resolve) => {
      storePublished = resolve
    })
    const storeCanFinish = new Promise<void>((resolve) => {
      resumeStore = resolve
    })
    vi.mocked(fs.rename).mockImplementationOnce(async (oldPath, newPath) => {
      await actualFs.rename(oldPath, newPath)
      storePublished?.()
      await storeCanFinish
    })

    const deletion = backend.delete('key')
    await currentSnapshotTaken
    const store = backend.store('key', 'replacement')
    await publicationObserved
    resumeDelete?.()
    await deletion
    resumeStore?.()
    await store

    await expect(backend.retrieve('key')).resolves.toBe('replacement')
    await expect(
      fs.lstat(path.join(defaultConfigDir, 'file', entryFile('key'))),
    ).resolves.toBeDefined()
    await expect(
      fs.lstat(path.join(defaultConfigDir, 'file', `${Buffer.from('key').toString('hex')}.del`)),
    ).resolves.toBeDefined()
    await expect(backend.exists('key')).resolves.toBe(true)
    await expect(backend.list()).resolves.toContain('key')
  })

  it('removes a dangling current entry along with the legacy copy', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await legacy.store('key', 'retired')
    const currentDir = path.join(defaultConfigDir, 'file')
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(path.join(currentDir, 'missing'), path.join(currentDir, entryFile('key')))

    await backend.delete('key')
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
    await expect(backend.list()).resolves.not.toContain('key')
  })

  it('removes a self-referential current entry', async () => {
    const backend = new FileBackend(undefined, fakeHome)
    const currentDir = path.join(fakeHome, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(entryFile('key'), currentEntry)

    await backend.delete('key')
    await expect(fs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('removes a current link whose target has a non-directory component', async () => {
    const backend = new FileBackend(undefined, fakeHome)
    const currentDir = path.join(fakeHome, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    await fs.mkdir(currentDir, { recursive: true })
    await fs.writeFile(path.join(currentDir, 'ordinary-file'), '')
    await fs.symlink(path.join(currentDir, 'ordinary-file', 'child'), currentEntry)

    await backend.delete('key')
    await expect(fs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('preserves a replacement after deleting a current link to the legacy entry', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await backend.store('other', 'create-current-key')
    // The legacy ciphertext must be readable via the current key while the
    // directories retain distinct keys for the replacement test.
    await backend.store('key', 'retired')
    await new FileBackend(legacyDir).store('other', 'create-legacy-key')
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('key'))
    await fs.copyFile(currentEntry, legacyEntry)
    await fs.unlink(currentEntry)
    await fs.symlink(legacyEntry, currentEntry)
    await expect(backend.retrieve('key')).resolves.toBe('retired')

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      await actualFs.unlink(entryPath)
      if (entryPath === legacyEntry) {
        await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
        await backend.store('key', 'replacement')
        await expect(backend.retrieve('key')).resolves.toBe('replacement')
      }
    })

    await backend.delete('key')
    await expect(backend.retrieve('key')).resolves.toBe('replacement')
  })

  it('does not release a retired legacy value after deletion moves its current link', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await backend.store('key', 'retired')
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('key'))
    await fs.mkdir(legacyDir, { recursive: true })
    await fs.copyFile(path.join(defaultConfigDir, 'file', '.key'), path.join(legacyDir, '.key'))
    await fs.copyFile(currentEntry, legacyEntry)
    await fs.unlink(currentEntry)
    await fs.symlink(legacyEntry, currentEntry)

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let currentReadStarted: (() => void) | undefined
    let resumeCurrentRead: (() => void) | undefined
    const currentReadObserved = new Promise<void>((resolve) => {
      currentReadStarted = resolve
    })
    const currentReadCanContinue = new Promise<void>((resolve) => {
      resumeCurrentRead = resolve
    })
    vi.mocked(fs.readFile).mockImplementation(async (entryPath, options) => {
      if (entryPath === currentEntry) {
        currentReadStarted?.()
        await currentReadCanContinue
      }
      return actualFs.readFile(entryPath, options)
    })

    let legacyDeleteStarted: (() => void) | undefined
    let resumeLegacyDelete: (() => void) | undefined
    const legacyDeleteObserved = new Promise<void>((resolve) => {
      legacyDeleteStarted = resolve
    })
    const legacyDeleteCanContinue = new Promise<void>((resolve) => {
      resumeLegacyDelete = resolve
    })
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        legacyDeleteStarted?.()
        await legacyDeleteCanContinue
      }
      return actualFs.unlink(entryPath)
    })

    const read = backend.retrieve('key')
    await currentReadObserved
    const deletion = backend.delete('key')
    await legacyDeleteObserved
    resumeCurrentRead?.()
    await expect(read).rejects.toBeInstanceOf(SecretNotFoundError)
    resumeLegacyDelete?.()
    await deletion
  })

  it('preserves a store started after link deletion becomes visible', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await backend.store('key', 'retired')
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('key'))
    await fs.mkdir(legacyDir, { recursive: true })
    await fs.copyFile(currentEntry, legacyEntry)
    await fs.unlink(currentEntry)
    await fs.symlink(legacyEntry, currentEntry)

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let deletionVisible: (() => void) | undefined
    let resumeDelete: (() => void) | undefined
    const deletionObserved = new Promise<void>((resolve) => {
      deletionVisible = resolve
    })
    const deleteCanContinue = new Promise<void>((resolve) => {
      resumeDelete = resolve
    })
    vi.mocked(fs.rename).mockImplementation(async (oldPath, newPath) => {
      await actualFs.rename(oldPath, newPath)
      if (oldPath === currentEntry && String(newPath).endsWith('.del')) {
        deletionVisible?.()
        await deleteCanContinue
      }
    })

    const deletion = backend.delete('key')
    await deletionObserved
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await backend.store('key', 'replacement')
    resumeDelete?.()
    await deletion

    await expect(backend.retrieve('key')).resolves.toBe('replacement')
  })

  it('does not release fallback after a store follows an observed deletion', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    const legacySource = path.join(currentDir, entryFile('legacy-source'))
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await backend.store('legacy-source', 'legacy')
    await fs.mkdir(legacyDir, { recursive: true })
    await fs.copyFile(path.join(currentDir, '.key'), path.join(legacyDir, '.key'))
    await fs.copyFile(legacySource, legacyEntry)
    await fs.symlink(path.join(currentDir, 'missing'), currentEntry)

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let legacyReadStarted: (() => void) | undefined
    let resumeLegacyRead: (() => void) | undefined
    const legacyReadObserved = new Promise<void>((resolve) => {
      legacyReadStarted = resolve
    })
    const legacyReadCanContinue = new Promise<void>((resolve) => {
      resumeLegacyRead = resolve
    })
    let pauseLegacyRead = true
    vi.mocked(fs.readFile).mockImplementation(async (entryPath, options) => {
      const contents = await actualFs.readFile(entryPath, options)
      if (entryPath === legacyEntry && pauseLegacyRead) {
        pauseLegacyRead = false
        legacyReadStarted?.()
        await legacyReadCanContinue
      }
      return contents
    })

    let legacyDeleteStarted: (() => void) | undefined
    let resumeLegacyDelete: (() => void) | undefined
    const legacyDeleteObserved = new Promise<void>((resolve) => {
      legacyDeleteStarted = resolve
    })
    const legacyDeleteCanContinue = new Promise<void>((resolve) => {
      resumeLegacyDelete = resolve
    })
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        legacyDeleteStarted?.()
        await legacyDeleteCanContinue
      }
      return actualFs.unlink(entryPath)
    })

    const read = backend.retrieve('key')
    await legacyReadObserved
    const deletion = backend.delete('key')
    await legacyDeleteObserved
    await backend.store('key', 'replacement')
    resumeLegacyRead?.()
    await expect(read).resolves.toBe('replacement')
    resumeLegacyDelete?.()
    await deletion
  })

  it('prefers a store published while a reader is checking deletion state', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await fs.mkdir(path.join(defaultConfigDir, 'file'), { recursive: true })
    await legacy.store('key', 'legacy')

    const currentDir = path.join(defaultConfigDir, 'file')
    const deletionEntry = path.join(currentDir, `${Buffer.from('key').toString('hex')}.del`)
    const legacyEntry = path.join(fakeHome, '.vaultkeeper', 'file', entryFile('key'))
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let markerProbeStarted: (() => void) | undefined
    let resumeMarkerProbe: (() => void) | undefined
    const markerProbeObserved = new Promise<void>((resolve) => {
      markerProbeStarted = resolve
    })
    const markerProbeCanContinue = new Promise<void>((resolve) => {
      resumeMarkerProbe = resolve
    })
    let pauseMarkerProbe = true
    vi.mocked(fs.lstat).mockImplementation(async (entryPath) => {
      if (entryPath === deletionEntry && pauseMarkerProbe) {
        pauseMarkerProbe = false
        markerProbeStarted?.()
        await markerProbeCanContinue
      }
      return actualFs.lstat(entryPath)
    })

    let legacyDeleteStarted: (() => void) | undefined
    let resumeLegacyDelete: (() => void) | undefined
    const legacyDeleteObserved = new Promise<void>((resolve) => {
      legacyDeleteStarted = resolve
    })
    const legacyDeleteCanContinue = new Promise<void>((resolve) => {
      resumeLegacyDelete = resolve
    })
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        legacyDeleteStarted?.()
        await legacyDeleteCanContinue
      }
      return actualFs.unlink(entryPath)
    })

    const read = backend.retrieve('key')
    await markerProbeObserved
    const deletion = backend.delete('key')
    await legacyDeleteObserved
    await backend.store('key', 'replacement')
    resumeMarkerProbe?.()
    await expect(read).resolves.toBe('replacement')
    resumeLegacyDelete?.()
    await deletion
  })

  it('prefers a store when the fallback disappears after the marker check', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacy = new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file'))
    await fs.mkdir(path.join(defaultConfigDir, 'file'), { recursive: true })
    await legacy.store('key', 'legacy')

    const currentDir = path.join(defaultConfigDir, 'file')
    const deletionEntry = path.join(currentDir, `${Buffer.from('key').toString('hex')}.del`)
    const legacyEntry = path.join(fakeHome, '.vaultkeeper', 'file', entryFile('key'))
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    let legacyReadStarted: (() => void) | undefined
    let resumeLegacyRead: (() => void) | undefined
    const legacyReadObserved = new Promise<void>((resolve) => {
      legacyReadStarted = resolve
    })
    const legacyReadCanContinue = new Promise<void>((resolve) => {
      resumeLegacyRead = resolve
    })
    vi.mocked(fs.readFile).mockImplementation(async (entryPath, options) => {
      if (entryPath === legacyEntry) {
        legacyReadStarted?.()
        await legacyReadCanContinue
      }
      return actualFs.readFile(entryPath, options)
    })

    let markerPublicationStarted: (() => void) | undefined
    let resumeMarkerPublication: (() => void) | undefined
    const markerPublicationObserved = new Promise<void>((resolve) => {
      markerPublicationStarted = resolve
    })
    const markerPublicationCanContinue = new Promise<void>((resolve) => {
      resumeMarkerPublication = resolve
    })
    vi.mocked(fs.rename).mockImplementation(async (oldPath, newPath) => {
      if (newPath === deletionEntry) {
        markerPublicationStarted?.()
        await markerPublicationCanContinue
      }
      return actualFs.rename(oldPath, newPath)
    })

    const read = backend.retrieve('key')
    await legacyReadObserved
    const deletion = backend.delete('key')
    await markerPublicationObserved
    await backend.store('key', 'replacement')
    resumeMarkerPublication?.()
    await deletion
    resumeLegacyRead?.()

    await expect(read).resolves.toBe('replacement')
  })

  it('preserves a replacement after deleting a legacy entry with a dangling current link', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    await new FileBackend(legacyDir).store('key', 'retired')
    const currentDir = path.join(defaultConfigDir, 'file')
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(path.join(currentDir, 'missing'), path.join(currentDir, entryFile('key')))
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      await actualFs.unlink(entryPath)
      if (entryPath === path.join(legacyDir, entryFile('key'))) {
        await expect(
          new FileBackend(undefined, defaultConfigDir).retrieve('key'),
        ).rejects.toBeInstanceOf(SecretNotFoundError)
        await new FileBackend(undefined, defaultConfigDir).store('key', 'replacement')
      }
    })

    await backend.delete('key')
    await expect(new FileBackend(undefined, defaultConfigDir).retrieve('key')).resolves.toBe(
      'replacement',
    )
  })

  it('revokes the current value and suppresses the legacy copy when the legacy unlink fails', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('rotated-key'))
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('rotated-key'))
    await backend.store('rotated-key', 'current-value')
    // A directory at the entry path makes the legacy unlink fail (EISDIR/EPERM).
    await fs.mkdir(legacyEntry, { recursive: true })

    await expect(backend.delete('rotated-key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
      permission: 'delete',
    })
    await expect(fs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    const reopened = new FileBackend(undefined, defaultConfigDir)
    await expect(reopened.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(reopened.exists('rotated-key')).resolves.toBe(false)

    // Once the legacy store is repaired, a retired copy stays suppressed and a
    // retry completes the cleanup.
    await fs.rmdir(legacyEntry)
    await new FileBackend(legacyDir).store('rotated-key', 'retired-value')
    await expect(reopened.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await reopened.delete('rotated-key')
    await expect(fs.lstat(legacyEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(reopened.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('revokes the current value when the legacy entry cannot be probed', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('key'))
    await backend.store('key', 'current-value')
    await new FileBackend(legacyDir).store('key', 'retired-value')

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.lstat).mockImplementation((entryPath, options) => {
      if (entryPath === legacyEntry) {
        return Promise.reject(
          Object.assign(new Error('legacy store is unreadable'), { code: 'EACCES' }),
        )
      }
      return actualFs.lstat(entryPath, options)
    })

    await expect(backend.delete('key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
      permission: 'delete',
    })
    vi.mocked(fs.lstat).mockImplementation(actualFs.lstat)

    await expect(actualFs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
    await expect(backend.list()).resolves.not.toContain('key')
  })

  it('preserves a replacement after a probe-failure delete of a dangling current link', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await new FileBackend(legacyDir).store('key', 'retired-value')
    const currentDir = path.join(defaultConfigDir, 'file')
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(path.join(currentDir, 'missing'), path.join(currentDir, entryFile('key')))

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.lstat).mockImplementation((entryPath, options) => {
      if (entryPath === legacyEntry) {
        return Promise.reject(
          Object.assign(new Error('legacy store is unreadable'), { code: 'EACCES' }),
        )
      }
      return actualFs.lstat(entryPath, options)
    })
    // Once deletion is visible to readers, a client stores a replacement.
    let replaced = false
    vi.mocked(fs.rename).mockImplementation(async (oldPath, newPath) => {
      await actualFs.rename(oldPath, newPath)
      if (!replaced && String(newPath).endsWith('.del')) {
        replaced = true
        const reader = new FileBackend(undefined, defaultConfigDir)
        await expect(reader.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
        await reader.store('key', 'replacement')
      }
    })

    await expect(backend.delete('key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
    })
    expect(replaced).toBe(true)
    await expect(backend.retrieve('key')).resolves.toBe('replacement')
  })

  it('surfaces a current-directory listing failure instead of resurfacing suppressed legacy ids', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const currentDir = path.join(defaultConfigDir, 'file')
    await new FileBackend(legacyDir).store('key', 'retired-value')
    await fs.mkdir(currentDir, { recursive: true })
    await fs.writeFile(
      path.join(currentDir, `${Buffer.from('key', 'utf8').toString('hex')}.del`),
      'vaultkeeper:file-deleted:v1\n',
    )
    await expect(backend.list()).resolves.not.toContain('key')

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.readdir).mockImplementation((dir, options) => {
      if (dir === currentDir) {
        return Promise.reject(
          Object.assign(new Error('current store is unreadable'), { code: 'EACCES' }),
        )
      }
      return actualFs.readdir(dir, options)
    })

    await expect(backend.list()).rejects.toMatchObject({
      name: FilesystemError.name,
      path: currentDir,
      code: 'EACCES',
    })
  })

  it('replaces a moved current link with the versioned deletion marker', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    await new FileBackend(legacyDir).store('key', 'retired-value')
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    const deletionEntry = path.join(currentDir, `${Buffer.from('key', 'utf8').toString('hex')}.del`)
    await fs.mkdir(currentDir, { recursive: true })
    const target = path.join(customDir, 'elsewhere.enc')
    await fs.writeFile(target, 'not-a-marker')
    await fs.symlink(target, currentEntry)

    await backend.delete('key')

    const marker = await fs.lstat(deletionEntry)
    expect(marker.isSymbolicLink()).toBe(false)
    await expect(fs.readFile(deletionEntry, 'utf8')).resolves.toBe('vaultkeeper:file-deleted:v1\n')
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('treats a differently-cased default config dir as the default on case-insensitive filesystems', async (ctx) => {
    await fs.mkdir(defaultConfigDir, { recursive: true })
    const recased = path.join(fakeHome, '.config', 'VaultKeeper')
    const caseInsensitive = await fs.stat(recased).then(
      () => true,
      () => false,
    )
    // Only APFS/NTFS-style filesystems can exhibit the case-preserving bug.
    if (!caseInsensitive) ctx.skip()

    await new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file')).store('key', 'retired-value')
    // Native Rust `fs::canonicalize` treats this spelling as the default, so
    // the TS SDK must too, or the two runtimes disagree about legacy cleanup.
    const backend = new FileBackend(undefined, recased)
    await expect(backend.retrieve('key')).resolves.toBe('retired-value')
  })

  it('keeps a retired value masked when legacy deletion fails behind a broken current link', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await new FileBackend(legacyDir).store('key', 'retired-value')
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(entryFile('key'), currentEntry)

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        throw Object.assign(new Error('legacy entry is protected'), { code: 'EPERM' })
      }
      await actualFs.unlink(entryPath)
    })

    await expect(backend.delete('key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
      permission: 'delete',
    })
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
    await expect(backend.list()).resolves.not.toContain('key')

    const explicitlyScoped = new FileBackend(currentDir)
    await expect(explicitlyScoped.delete('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)

    vi.mocked(fs.unlink).mockImplementation(actualFs.unlink)
    await backend.delete('key')
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('unlinks the entry once when the config directory already points at the legacy store', async () => {
    const configDir = path.join(fakeHome, '.vaultkeeper')
    const backend = new FileBackend(undefined, configDir)
    await backend.store('key', 'value')
    const unlink = vi.mocked(fs.unlink)
    unlink.mockClear()

    await backend.delete('key')

    expect(unlink).toHaveBeenCalledExactlyOnceWith(path.join(configDir, 'file', entryFile('key')))
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('preserves a concurrent replacement when the storage directories are aliases', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    await backend.store('rotated-key', 'current-value')
    await fs.mkdir(path.dirname(legacyDir))
    await fs.symlink(path.join(defaultConfigDir, 'file'), legacyDir, 'junction')

    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    const writer = new FileBackend(undefined, defaultConfigDir)
    const unlink = vi.mocked(fs.unlink)
    unlink.mockClear()
    unlink.mockImplementationOnce(async (entryPath) => {
      await actualFs.unlink(entryPath)
      await writer.store('rotated-key', 'replacement-value')
    })

    await backend.delete('rotated-key')

    expect(unlink).toHaveBeenCalledTimes(1)
    await expect(writer.retrieve('rotated-key')).resolves.toBe('replacement-value')
  })

  // Acceptance criterion 4: no-path store lands under the resolved config
  // dir, and a second VaultKeeper against the same config dir reads it back.
  it('lets a second VaultKeeper against the same config dir read back a no-path store (criterion 4)', async () => {
    const config: VaultConfig = {
      version: 1,
      backends: [{ type: 'file', enabled: true }],
      keyRotation: { gracePeriodDays: 7 },
      defaults: { ttlMinutes: 30, trustTier: 3 },
      developmentMode: { executables: ['dev'] },
    }
    const configDir = await fs.mkdtemp(path.join(osModule.tmpdir(), 'vk-cfgdir-'))
    try {
      const vault1 = await VaultKeeper.init({ skipDoctor: true, config, configDir })
      await vault1.store('api-key', 'sk-live-abc123')

      const storageDir = path.join(configDir, 'file')
      expect(await fs.readdir(storageDir)).toContain(entryFile('api-key'))

      const vault2 = await VaultKeeper.init({ skipDoctor: true, config, configDir })
      const jwe = await vault2.setup('api-key', { skipTrust: true })
      const { token } = await vault2.authorize(jwe)
      let secret: string | undefined
      vault2.getSecret(token).read((buf) => {
        secret = buf.toString('utf8')
      })
      expect(secret).toBe('sk-live-abc123')
    } finally {
      await fs.rm(configDir, { recursive: true, force: true })
    }
  })
})
