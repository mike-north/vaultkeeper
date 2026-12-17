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
import { setTimeout } from 'node:timers/promises'

// Redirect homedir before the backend modules compute any default path.
let overriddenHome = ''
// Model `os.homedir()` returning '' (as Node does when HOME is set but empty).
let emptyHome = false

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof osModule>()
  return {
    ...actual,
    homedir: () => (emptyHome ? '' : overriddenHome !== '' ? overriddenHome : actual.homedir()),
  }
})

// Use the real filesystem and let tests observe atomic publication and unlink
// boundaries without replacing the filesystem behavior itself.
vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>()
  return {
    ...actual,
    lstat: vi.fn(actual.lstat),
    open: vi.fn(actual.open),
    readdir: vi.fn(actual.readdir),
    readFile: vi.fn(actual.readFile),
    rename: vi.fn(actual.rename),
    unlink: vi.fn(actual.unlink),
  }
})

import { FileBackend } from '../../../src/backend/file-backend.js'
import { migrateFileEntries } from '../../../src/backend/file-migration.js'
import { FilesystemError, SecretNotFoundError } from '../../../src/errors.js'
import { VaultKeeper } from '../../../src/vault.js'
import { getPlatformDefaultConfigDir } from '../../../src/config.js'
import { BackendRegistry } from '../../../src/backend/registry.js'
import { registerBuiltinBackends } from '../../../src/backend/register-builtins.js'
import type { VaultConfig, BackendConfig } from '../../../src/types.js'
import { encryptEntry } from '../../../src/util/at-rest.js'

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
  fakeHome = await fs.realpath(await fs.mkdtemp(path.join(osModule.tmpdir(), 'vk-home-')))
  customDir = await fs.realpath(await fs.mkdtemp(path.join(osModule.tmpdir(), 'vk-custom-')))
  overriddenHome = fakeHome
  defaultConfigDir = path.join(fakeHome, '.config', 'vaultkeeper')
  // Legacy fallback applies only to the platform-default config directory.
  // On Windows that is `%APPDATA%/vaultkeeper`, so point it at the same
  // temporary directory the Unix default resolves to.
  vi.stubEnv('APPDATA', path.join(fakeHome, '.config'))
})

afterEach(async () => {
  overriddenHome = ''
  emptyHome = false
  vi.unstubAllEnvs()
  await fs.rm(fakeHome, { recursive: true, force: true })
  await fs.rm(customDir, { recursive: true, force: true })
  vi.restoreAllMocks()
})

it('queues fallback deletion behind a migration configured for that directory', async () => {
  const legacy = path.join(fakeHome, '.vaultkeeper', 'file')
  const entry = path.join(legacy, '61.enc')
  await fs.mkdir(legacy, { recursive: true })
  await fs.writeFile(path.join(legacy, '.key'), Buffer.alloc(32), { mode: 0o600 })
  await fs.writeFile(entry, 'AAAAAAAAAAAAAAAA:Uw+K+8dFNrmpY7TxxMtziw==:')
  const actual = await vi.importActual<typeof fs>('node:fs/promises')
  let reached: () => void = () => undefined
  let resume: () => void = () => undefined
  const paused = new Promise<void>((resolve) => {
    reached = resolve
  })
  const mayContinue = new Promise<void>((resolve) => {
    resume = resolve
  })
  vi.mocked(fs.rename).mockImplementation(async (from, to) => {
    if (path.basename(String(to)) === '.format') {
      reached()
      await mayContinue
    }
    await actual.rename(from, to)
  })

  const migration = migrateFileEntries({
    directory: legacy,
    dryRun: false,
    dangerouslySkipAclCheck: false,
    isProvenSigning: () => Promise.resolve(false),
  })
  await Promise.race([paused, migration])
  const deletion = new FileBackend(undefined, defaultConfigDir).delete('a')
  try {
    expect(await Promise.race([deletion, setTimeout(30, 'waiting')])).toBe('waiting')
    await expect(fs.readFile(entry, 'utf8')).resolves.toMatch(/^v2:/u)
  } finally {
    resume()
    await Promise.all([migration, deletion])
  }
  await expect(fs.readFile(entry)).rejects.toMatchObject({ code: 'ENOENT' })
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
    let replacement: Promise<void> | undefined
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      await actualFs.unlink(entryPath)
      if (entryPath === legacyEntry) {
        await expect(
          new FileBackend(undefined, defaultConfigDir).retrieve('key'),
        ).rejects.toBeInstanceOf(SecretNotFoundError)
        replacement = backend.store('key', 'replacement')
        expect(await Promise.race([replacement, setTimeout(20, 'waiting')])).toBe('waiting')
      }
    })

    await backend.delete('key')
    await replacement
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
    vi.mocked(fs.rename).mockImplementation(async (oldPath, newPath) => {
      await actualFs.rename(oldPath, newPath)
      // Ignore the lock reservation and wait for the actual entry publication.
      if (path.basename(String(newPath)) !== entryFile('key')) return
      observePublication?.()
      await storeCanFinish
    })

    const store = backend.store('key', 'replacement')
    await publicationObserved
    const deletion = backend.delete('key')
    expect(await Promise.race([deletion, setTimeout(20, 'waiting')])).toBe('waiting')
    resumeStore?.()
    await Promise.all([store, deletion])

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
    const currentSecretOnly = path.join(defaultConfigDir, 'file', '6b6579.sec')
    vi.mocked(fs.lstat).mockImplementation(async (entryPath) => {
      if (entryPath === currentSecretOnly) {
        snapshotCurrent?.()
        await deleteCanContinue
      }
      return actualFs.lstat(entryPath)
    })

    const deletion = backend.delete('key')
    await currentSnapshotTaken
    const store = backend.store('key', 'replacement')
    expect(await Promise.race([store, setTimeout(20, 'waiting')])).toBe('waiting')
    resumeDelete?.()
    await Promise.all([store, deletion])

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

  it('does not release fallback after a store follows an observed deletion', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const currentDir = path.join(defaultConfigDir, 'file')
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    await backend.store('legacy-source', 'legacy')
    await fs.mkdir(legacyDir, { recursive: true })
    await fs.copyFile(path.join(currentDir, '.key'), path.join(legacyDir, '.key'))
    await fs.writeFile(
      legacyEntry,
      encryptEntry(await fs.readFile(path.join(currentDir, '.key')), 'key', 'legacy'),
    )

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
    vi.mocked(fs.open).mockImplementation(async (entryPath, flags, mode) => {
      const handle = await actualFs.open(entryPath, flags, mode)
      if (entryPath === legacyEntry && pauseLegacyRead) {
        pauseLegacyRead = false
        legacyReadStarted?.()
        await legacyReadCanContinue
      }
      return handle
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
    resumeLegacyDelete?.()
    await deletion
    await backend.store('key', 'replacement')
    resumeLegacyRead?.()
    await expect(read).resolves.toBe('replacement')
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
    resumeLegacyDelete?.()
    await deletion
    await backend.store('key', 'replacement')
    resumeMarkerProbe?.()
    await expect(read).resolves.toBe('replacement')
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
    // Pause only the reader's open; deletion's own probe of the entry runs.
    let pauseLegacyRead = true
    vi.mocked(fs.open).mockImplementation(async (entryPath, flags, mode) => {
      if (entryPath === legacyEntry && pauseLegacyRead) {
        pauseLegacyRead = false
        legacyReadStarted?.()
        await legacyReadCanContinue
      }
      return actualFs.open(entryPath, flags, mode)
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
    const store = backend.store('key', 'replacement')
    expect(await Promise.race([store, setTimeout(20, 'waiting')])).toBe('waiting')
    resumeMarkerPublication?.()
    await Promise.all([store, deletion])
    resumeLegacyRead?.()

    await expect(read).resolves.toBe('replacement')
  })

  it('does not count a deletion marker as a sealed record when creating the store key', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const currentDir = path.join(defaultConfigDir, 'file')
    const deletionEntry = path.join(currentDir, `${Buffer.from('retired').toString('hex')}.del`)
    await new FileBackend(legacyDir).store('retired', 'old')
    const backend = new FileBackend(undefined, defaultConfigDir)

    await backend.delete('retired')
    await expect(fs.readFile(deletionEntry, 'utf8')).resolves.toBe('vaultkeeper:file-deleted:v1\n')
    await expect(fs.lstat(path.join(currentDir, '.key'))).rejects.toMatchObject({ code: 'ENOENT' })

    await backend.store('fresh', 'value')
    await expect(backend.retrieve('fresh')).resolves.toBe('value')
    await expect(backend.list()).resolves.toEqual(['fresh'])
    await expect(backend.retrieve('retired')).rejects.toBeInstanceOf(SecretNotFoundError)
  })

  it('retires secret-only (.sec) entries in both locations', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const currentDir = path.join(defaultConfigDir, 'file')
    const hexId = Buffer.from('key').toString('hex')
    const backend = new FileBackend(undefined, defaultConfigDir)
    await backend.store('key', 'current')
    await fs.rename(path.join(currentDir, `${hexId}.enc`), path.join(currentDir, `${hexId}.sec`))
    await new FileBackend(legacyDir).store('key', 'retired')
    await fs.rename(path.join(legacyDir, `${hexId}.enc`), path.join(legacyDir, `${hexId}.sec`))
    await expect(backend.retrieve('key')).resolves.toBe('current')

    await backend.delete('key')

    await expect(fs.lstat(path.join(currentDir, `${hexId}.sec`))).rejects.toMatchObject({
      code: 'ENOENT',
    })
    await expect(fs.lstat(path.join(legacyDir, `${hexId}.sec`))).rejects.toMatchObject({
      code: 'ENOENT',
    })
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
  })

  it('refuses a linked current entry, leaving it untouched, after suppressing and retiring the legacy copy', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    const deletionEntry = path.join(currentDir, `${Buffer.from('key').toString('hex')}.del`)
    await fs.mkdir(currentDir, { recursive: true })

    for (const target of [path.join(currentDir, 'missing'), entryFile('key'), legacyEntry]) {
      await new FileBackend(legacyDir).store('key', 'retired')
      await fs.symlink(target, currentEntry)
      const backend = new FileBackend(undefined, defaultConfigDir)

      const refusal = backend.delete('key')
      await expect(refusal).rejects.toMatchObject({
        name: FilesystemError.name,
        code: 'ELOOP',
        path: currentEntry,
      })
      await expect(refusal).rejects.toThrow('Remove the link, then run delete again.')
      expect((await fs.lstat(currentEntry)).isSymbolicLink()).toBe(true)
      expect(await fs.readlink(currentEntry)).toBe(target)
      await expect(fs.lstat(legacyEntry)).rejects.toMatchObject({ code: 'ENOENT' })
      await expect(fs.readFile(deletionEntry, 'utf8')).resolves.toBe(
        'vaultkeeper:file-deleted:v1\n',
      )

      // Removing the link, as the error asks, exposes nothing.
      await fs.unlink(currentEntry)
      await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
      await expect(backend.delete('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    }
  })

  it('suppresses an undeletable legacy copy when refusing a linked current entry', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    await new FileBackend(legacyDir).store('key', 'retired')
    await fs.mkdir(currentDir, { recursive: true })
    await fs.symlink(path.join(currentDir, 'missing'), currentEntry)
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        throw Object.assign(new Error('legacy entry is protected'), { code: 'EPERM' })
      }
      await actualFs.unlink(entryPath)
    })
    const backend = new FileBackend(undefined, defaultConfigDir)

    await expect(backend.delete('key')).rejects.toMatchObject({ code: 'ELOOP' })
    await expect(fs.lstat(legacyEntry)).resolves.toBeDefined()
    await actualFs.unlink(currentEntry)
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.list()).resolves.not.toContain('key')
  })

  // A linked current entry can still be retired by one writer at a time.
  it('queues competing writers while deleting a linked current entry', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    const currentDir = path.join(defaultConfigDir, 'file')
    const currentEntry = path.join(currentDir, entryFile('key'))
    const deletionEntry = path.join(currentDir, `${Buffer.from('key').toString('hex')}.del`)
    await new FileBackend(legacyDir).store('key', 'retired')
    await new FileBackend(undefined, defaultConfigDir).store('existing', 'value')
    await fs.symlink(path.join(currentDir, 'missing'), currentEntry)
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')

    // Compete after the first delete has classified the link.
    let interleave = true
    let competing: Promise<PromiseSettledResult<void>[]> | undefined
    vi.mocked(fs.lstat).mockImplementation(async (entryPath) => {
      if (entryPath === deletionEntry && interleave) {
        interleave = false
        competing = Promise.allSettled([
          new FileBackend(undefined, defaultConfigDir).delete('key'),
          new FileBackend(undefined, defaultConfigDir).store('other', 'value'),
        ])
        expect(await Promise.race([competing, setTimeout(20, 'waiting')])).toBe('waiting')
      }
      return actualFs.lstat(entryPath)
    })

    await expect(new FileBackend(undefined, defaultConfigDir).delete('key')).rejects.toMatchObject({
      code: 'ELOOP',
      path: currentEntry,
    })
    expect(await competing).toMatchObject([
      { status: 'rejected', reason: { code: 'ELOOP' } },
      { status: 'fulfilled' },
    ])

    expect(interleave).toBe(false)
    expect(vi.mocked(fs.rename).mock.calls.map(([from]) => from)).not.toContain(currentEntry)
    expect(vi.mocked(fs.unlink).mock.calls.map(([entryPath]) => entryPath)).not.toContain(
      currentEntry,
    )
    expect((await fs.lstat(currentEntry)).isSymbolicLink()).toBe(true)
    await expect(fs.readFile(deletionEntry, 'utf8')).resolves.toBe('vaultkeeper:file-deleted:v1\n')
    await expect(fs.lstat(legacyEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    await actualFs.unlink(currentEntry)
    await new FileBackend(undefined, defaultConfigDir).store('key', 'replacement')
    await expect(new FileBackend(undefined, defaultConfigDir).retrieve('key')).resolves.toBe(
      'replacement',
    )
  })

  it('treats an occupied non-file deletion marker as published', async () => {
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('key'))
    const currentDir = path.join(defaultConfigDir, 'file')
    const backend = new FileBackend(undefined, defaultConfigDir)
    await backend.store('key', 'current')
    await new FileBackend(legacyDir).store('key', 'retired')
    const marker = path.join(currentDir, `${Buffer.from('key').toString('hex')}.del`)
    await fs.mkdir(marker)
    await fs.writeFile(path.join(marker, 'occupant'), 'x')
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        throw Object.assign(new Error('legacy entry is protected'), { code: 'EPERM' })
      }
      await actualFs.unlink(entryPath)
    })

    // The legacy failure is still reported, but revocation is not blocked.
    await expect(backend.delete('key')).rejects.toMatchObject({ path: legacyEntry })
    expect((await fs.lstat(marker)).isDirectory()).toBe(true)
    await expect(fs.lstat(path.join(currentDir, entryFile('key')))).rejects.toMatchObject({
      code: 'ENOENT',
    })
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
  })

  it('grants no legacy store when the home directory is empty', async () => {
    emptyHome = true
    const backend = new FileBackend(undefined, getPlatformDefaultConfigDir())
    vi.mocked(fs.lstat).mockClear()
    vi.mocked(fs.open).mockClear()

    await expect(backend.exists('key')).resolves.toBe(false)
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)

    const probed = [...vi.mocked(fs.lstat).mock.calls, ...vi.mocked(fs.open).mock.calls].map(
      ([probe]) => String(probe),
    )
    expect(probed.length).toBeGreaterThan(0)
    expect(probed.filter((probe) => probe.includes('.vaultkeeper'))).toEqual([])
  })

  it('treats a missing config dir under a symlinked parent of the default as the default', async () => {
    // `~/.config` -> `~/cfg`; the config directory itself does not exist yet.
    const cfg = path.join(fakeHome, 'cfg')
    await fs.mkdir(cfg)
    await fs.symlink(cfg, path.join(fakeHome, '.config'))
    await new FileBackend(path.join(fakeHome, '.vaultkeeper', 'file')).store('key', 'legacy')

    const viaAlias = new FileBackend(undefined, path.join(cfg, 'vaultkeeper'))
    await expect(viaAlias.retrieve('key')).resolves.toBe('legacy')
    // A `..` in the missing tail is never collapsed lexically.
    const dotted = path.join(cfg, 'missing') + `${path.sep}..${path.sep}vaultkeeper`
    await expect(new FileBackend(undefined, dotted).retrieve('key')).rejects.toBeInstanceOf(
      SecretNotFoundError,
    )
  })

  it('revokes the current value and suppresses the legacy copy when the legacy unlink fails', async () => {
    const backend = new FileBackend(undefined, defaultConfigDir)
    const legacyDir = path.join(fakeHome, '.vaultkeeper', 'file')
    const legacyEntry = path.join(legacyDir, entryFile('rotated-key'))
    const currentEntry = path.join(defaultConfigDir, 'file', entryFile('rotated-key'))
    await backend.store('rotated-key', 'current-value')
    await new FileBackend(legacyDir).store('rotated-key', 'retired-value')
    const actualFs = await vi.importActual<typeof fs>('node:fs/promises')
    vi.mocked(fs.unlink).mockImplementation(async (entryPath) => {
      if (entryPath === legacyEntry) {
        throw Object.assign(new Error('legacy entry is protected'), { code: 'EPERM' })
      }
      await actualFs.unlink(entryPath)
    })

    await expect(backend.delete('rotated-key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
      permission: 'delete',
    })
    await expect(fs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    const reopened = new FileBackend(undefined, defaultConfigDir)
    await expect(reopened.retrieve('rotated-key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(reopened.exists('rotated-key')).resolves.toBe(false)

    // Once the legacy store is repaired, the retired copy stays suppressed and
    // a retry completes the cleanup.
    vi.mocked(fs.unlink).mockImplementation(actualFs.unlink)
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
    vi.mocked(fs.open).mockImplementation((entryPath, flags, mode) => {
      if (entryPath === legacyEntry) {
        return Promise.reject(
          Object.assign(new Error('legacy store is unreadable'), { code: 'EACCES' }),
        )
      }
      return actualFs.open(entryPath, flags, mode)
    })

    await expect(backend.delete('key')).rejects.toMatchObject({
      name: FilesystemError.name,
      path: legacyEntry,
      code: 'EACCES',
    })
    vi.mocked(fs.open).mockImplementation(actualFs.open)
    await expect(
      actualFs.readFile(
        path.join(defaultConfigDir, 'file', `${Buffer.from('key').toString('hex')}.del`),
        'utf8',
      ),
    ).resolves.toBe('vaultkeeper:file-deleted:v1\n')

    await expect(actualFs.lstat(currentEntry)).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(backend.retrieve('key')).rejects.toBeInstanceOf(SecretNotFoundError)
    await expect(backend.exists('key')).resolves.toBe(false)
    await expect(backend.list()).resolves.not.toContain('key')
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

  it('unlinks the entry once when the config directory already points at the legacy store', async () => {
    const configDir = path.join(fakeHome, '.vaultkeeper')
    const backend = new FileBackend(undefined, configDir)
    await backend.store('key', 'value')
    const unlink = vi.mocked(fs.unlink)
    unlink.mockClear()

    await backend.delete('key')

    const recordDeletes = unlink.mock.calls.filter(([file]) => /\.(?:enc|sec)$/u.test(String(file)))
    expect(recordDeletes).toEqual([[path.join(configDir, 'file', entryFile('key'))]])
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
    const original = path.join(defaultConfigDir, 'file', entryFile('rotated-key'))
    let replacement: Promise<void> | undefined
    unlink.mockClear()
    unlink.mockImplementation(async (entryPath) => {
      await actualFs.unlink(entryPath)
      if (entryPath === original) {
        replacement = writer.store('rotated-key', 'replacement-value')
        expect(await Promise.race([replacement, setTimeout(20, 'waiting')])).toBe('waiting')
      }
    })

    await backend.delete('rotated-key')

    const recordDeletes = unlink.mock.calls.filter(([file]) => /\.(?:enc|sec)$/u.test(String(file)))
    expect(recordDeletes).toEqual([[original]])
    await replacement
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
