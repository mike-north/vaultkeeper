/** The public migration operation against an isolated on-disk file store. */
import {
  link,
  mkdtemp,
  mkdir,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  writeFile,
} from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { migrateFileStore } from '../../../src/index.js'
import { FileBackend } from '../../../src/backend/file-backend.js'

vi.mock('node:fs/promises', async (load) => {
  const fs = await load<typeof import('node:fs/promises')>()
  return { ...fs, rename: vi.fn(fs.rename) }
})

// AES-256-GCM with a zero key and IV and an empty plaintext.
const older = 'AAAAAAAAAAAAAAAA:Uw+K+8dFNrmpY7TxxMtziw==:'
let configDir: string
let store: string
let entry: string

beforeEach(async () => {
  configDir = await realpath(await mkdtemp(join(tmpdir(), 'vk-migrate-sdk-')))
  store = join(configDir, 'file')
  entry = join(store, '61.enc')
  await mkdir(store)
  await writeFile(join(store, '.key'), Buffer.alloc(32), { mode: 0o600 })
  await writeFile(entry, older)
})

afterEach(async () => {
  vi.mocked(rename).mockReset()
  await rm(configDir, { recursive: true, force: true })
})

it('refuses a linked record without hiding it behind a format marker', async () => {
  const alias = join(configDir, 'alias')
  await link(entry, alias)
  for (const dryRun of [true, false]) {
    await expect(migrateFileStore({ configDir, dryRun })).rejects.toMatchObject({ code: 'EMLINK' })
    expect((await readdir(store)).sort()).toEqual(['.key', '61.enc'])
    await expect(readFile(alias, 'utf8')).resolves.toBe(older)
  }
})

it('detects a damaged replacement by reopening it from disk and rolls back', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  let corruptFirstReplacement = true
  vi.mocked(rename).mockImplementation(async (from, to) => {
    await fs.rename(from, to)
    if (to === entry && corruptFirstReplacement) {
      corruptFirstReplacement = false
      await writeFile(entry, 'damaged ciphertext')
    }
  })
  await expect(migrateFileStore({ configDir })).rejects.toThrow('Entry changed during migration')
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
  await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
})

it('restores the original when the marker fails after ciphertext publication', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  const backend = new FileBackend(undefined, configDir)
  const marker = join(store, '.format')
  vi.mocked(rename).mockImplementation(async (from, to) => {
    if (to !== marker) return fs.rename(from, to)
    expect(await readFile(entry, 'utf8')).toMatch(/^v2:/u)
    await expect(backend.store('new', 'value')).rejects.toThrow('File store is busy')
    await expect(backend.delete('a')).rejects.toThrow('File store is busy')
    throw Object.assign(new Error('Injected marker failure'), { code: 'EACCES' })
  })
  await expect(migrateFileStore({ configDir })).rejects.toThrow('Injected marker failure')
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
  await expect(readFile(join(store, '.backup-v1', '61.enc'), 'utf8')).resolves.toBe(older)
  await expect(readFile(marker)).rejects.toMatchObject({ code: 'ENOENT' })
  vi.mocked(rename).mockReset()
  await expect(migrateFileStore({ configDir })).resolves.toEqual({ migrated: 1, alreadyCurrent: 0 })
})

it('previews, upgrades, and refuses an older record in the marked store', async () => {
  const backend = new FileBackend(undefined, configDir)
  await expect(backend.retrieve('a')).rejects.toThrow('vaultkeeper migrate')
  await expect(migrateFileStore({ configDir, dryRun: true })).resolves.toEqual({
    migrated: 1,
    alreadyCurrent: 0,
  })
  expect((await readdir(store)).sort()).toEqual(['.key', '61.enc'])
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
  await expect(migrateFileStore({ configDir })).resolves.toEqual({ migrated: 1, alreadyCurrent: 0 })
  await expect(backend.retrieve('a')).resolves.toBe('')
  await expect(readFile(join(store, '.format'), 'utf8')).resolves.toBe('vaultkeeper-file-store:2\n')

  await writeFile(entry, older)
  await expect(migrateFileStore({ configDir })).rejects.toThrow('already migrated')
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
})
