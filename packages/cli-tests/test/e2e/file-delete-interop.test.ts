/** A WASM delete must cover the legacy fallback used by the TypeScript SDK. */
import { lstat, mkdir, mkdtemp, rm, symlink, unlink } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it, vi } from 'vitest'
import { createVaultKeeper } from '@vaultkeeper/wasm'
import { SecretNotFoundError, VaultKeeper } from 'vaultkeeper'
import type { VaultConfig } from 'vaultkeeper'

/**
 * Isolate every home-derived location, including Windows' `%APPDATA%`, and
 * return the machine-default config directory under that isolated home. Only
 * the machine default keeps the legacy fallback, so the tests must use it on
 * every platform to exercise legacy cleanup at all.
 */
function isolateHome(home: string): string {
  const appData = join(home, 'AppData', 'Roaming')
  vi.stubEnv('HOME', home)
  vi.stubEnv('USERPROFILE', home)
  vi.stubEnv('APPDATA', appData)
  return process.platform === 'win32'
    ? join(appData, 'vaultkeeper')
    : join(home, '.config', 'vaultkeeper')
}

/** Use the same config shape for default and explicitly scoped test clients. */
function config(storagePath?: string): VaultConfig {
  return {
    version: 1,
    backends: [
      storagePath === undefined
        ? { type: 'file', enabled: true }
        : { type: 'file', enabled: true, path: storagePath },
    ],
    keyRotation: { gracePeriodDays: 7 },
    defaults: { ttlMinutes: 30, trustTier: 3 },
  }
}

it('keeps a retired file credential absent from TypeScript after a WASM delete', async () => {
  const home = await mkdtemp(join(tmpdir(), 'vk-delete-interop-'))
  const configDir = isolateHome(home)
  try {
    // Verify isolation before either client can touch the legacy store.
    expect(homedir()).toBe(home)
    const legacy = await VaultKeeper.init({
      config: config(join(home, '.vaultkeeper', 'file')),
      configDir,
      skipDoctor: true,
    })
    await legacy.store('rotated', 'retired-value')
    await legacy.store('unrelated', 'keep-this')

    const wasm = await createVaultKeeper({ skipDoctor: true }, configDir)
    try {
      await wasm.store('rotated', 'current-value')
      await expect(wasm.retrieve('rotated')).resolves.toBe('current-value')
      await wasm.delete('rotated')
      await expect(wasm.retrieve('rotated')).rejects.toThrow('Secret not found')
      await expect(wasm.delete('rotated')).rejects.toThrow('Secret not found')
    } finally {
      wasm.dispose()
    }

    const reopened = await VaultKeeper.init({ config: config(), configDir, skipDoctor: true })
    await expect(reopened.setup('rotated', { skipTrust: true })).rejects.toBeInstanceOf(
      SecretNotFoundError,
    )
    await expect(reopened.setup('unrelated', { skipTrust: true })).resolves.toEqual(
      expect.any(String),
    )
  } finally {
    vi.unstubAllEnvs()
    await rm(home, { recursive: true, force: true })
  }
})

it('refuses an unresolvable current symlink and keeps the legacy credential retired after it is removed', async () => {
  const home = await mkdtemp(join(tmpdir(), 'vk-delete-symlink-'))
  const configDir = isolateHome(home)
  try {
    expect(homedir()).toBe(home)
    const legacyStore = join(home, '.vaultkeeper', 'file')
    const legacy = await VaultKeeper.init({
      config: config(legacyStore),
      configDir,
      skipDoctor: true,
    })
    await legacy.store('rotated', 'retired-value')

    const currentStore = join(configDir, 'file')
    const hexId = Buffer.from('rotated').toString('hex')
    const fileName = `${hexId}.enc`
    const currentEntry = join(currentStore, fileName)
    await mkdir(currentStore, { recursive: true })
    // Both runtimes refuse a linked store entry rather than follow it. The
    // WASM delete leaves the link alone but first suppresses and retires the
    // legacy copy, so removing the link cannot expose the retired value.
    await symlink(currentEntry, currentEntry)

    const wasm = await createVaultKeeper({ skipDoctor: true }, configDir)
    try {
      await expect(wasm.delete('rotated')).rejects.toThrow(
        'Remove the link, then run delete again.',
      )
      await expect(wasm.retrieve('rotated')).rejects.toThrow()
    } finally {
      wasm.dispose()
    }
    expect((await lstat(currentEntry)).isSymbolicLink()).toBe(true)
    await expect(lstat(join(legacyStore, fileName))).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(lstat(join(currentStore, `${hexId}.del`))).resolves.toBeDefined()

    const reopened = await VaultKeeper.init({ config: config(), configDir, skipDoctor: true })
    await expect(reopened.setup('rotated', { skipTrust: true })).rejects.toMatchObject({
      code: 'ELOOP',
    })
    await unlink(currentEntry)
    await expect(reopened.setup('rotated', { skipTrust: true })).rejects.toBeInstanceOf(
      SecretNotFoundError,
    )
  } finally {
    vi.unstubAllEnvs()
    await rm(home, { recursive: true, force: true })
  }
})
