/** The public migration operation against an isolated on-disk file store. */
import {
  link,
  lstat,
  mkdtemp,
  mkdir,
  open,
  readdir,
  readFile,
  realpath,
  rename,
  rmdir,
  rm,
  unlink,
  utimes,
  writeFile,
} from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { FilesystemError, migrateFileStore } from '../../../src/index.js'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { withFileWriter } from '../../../src/backend/file-migration.js'
import { withMarkerLock } from '../../../src/keys/state-lock.js'

vi.mock('node:fs/promises', async (load) => {
  const fs = await load<typeof import('node:fs/promises')>()
  return {
    ...fs,
    rename: vi.fn(fs.rename),
    unlink: vi.fn(fs.unlink),
    open: vi.fn(fs.open),
    lstat: vi.fn(fs.lstat),
    rmdir: vi.fn(fs.rmdir),
  }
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
  vi.mocked(unlink).mockReset()
  vi.mocked(open).mockReset()
  vi.mocked(lstat).mockReset()
  vi.mocked(rmdir).mockReset()
  await rm(configDir, { recursive: true, force: true })
})

it('preserves the operation error when releasing the store guard also fails', async () => {
  const failure = new Error('Originals are in the recovery directory')
  const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(unlink).mockImplementation(async (...args) => {
    if (String(args[0]).includes('/.vkg/'))
      throw Object.assign(new Error('denied'), { code: 'EACCES' })
    return actual.unlink(...args)
  })
  await expect(withFileWriter(store, () => Promise.reject(failure))).rejects.toBe(failure)
})

it('explains safe cleanup when an unprovable marker blocks the store', async () => {
  const lock = join(store, '.vkm')
  await writeFile(lock, 'guarded:unknown')
  const error: unknown = await withMarkerLock(lock, () => Promise.resolve(), 0).catch(
    (e: unknown) => e,
  )
  expect(error).toMatchObject({ path: lock, code: 'EEXIST' })
  expect(String(error)).toContain('If no vaultkeeper process is using the store')
  expect(await readFile(lock, 'utf8')).toBe('guarded:unknown')
})

it.each(['migrate', 'delete'] as const)(
  'reports stage inspection and removal failures from %s as filesystem errors',
  async (operation) => {
    const stage = join(store, '.backup-v1', '.abcdefghijkl')
    await mkdir(stage, { recursive: true })
    const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
    for (const failure of ['stage', 'child', 'rmdir'] as const) {
      if (failure === 'child') await writeFile(join(stage, 'c'), 'stage')
      vi.mocked(lstat).mockImplementation(async (...args) => {
        if (args[0] === (failure === 'child' ? join(stage, 'c') : stage) && failure !== 'rmdir')
          throw Object.assign(new Error('denied'), { code: 'EACCES' })
        return actual.lstat(...args)
      })
      vi.mocked(rmdir).mockImplementation(async (...args) => {
        if (args[0] === stage && failure === 'rmdir')
          throw Object.assign(new Error('denied'), { code: 'EACCES' })
        return actual.rmdir(...args)
      })
      const run =
        operation === 'migrate'
          ? migrateFileStore({ configDir, offline: true })
          : new FileBackend(undefined, configDir).delete('a')
      const error: unknown = await run.catch((err: unknown) => err)
      expect(error).toBeInstanceOf(FilesystemError)
      expect(error).toMatchObject({
        code: 'EACCES',
        path: failure === 'child' ? join(stage, 'c') : stage,
      })
      vi.mocked(lstat).mockReset()
      vi.mocked(rmdir).mockReset()
      await rm(join(stage, 'c'), { force: true })
    }
  },
)

it.each(['store', 'delete'] as const)(
  'reports a failed guard release from %s',
  async (operation) => {
    const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
    for (const failure of ['unlink', 'rmdir'] as const) {
      if (operation === 'delete') await writeFile(entry, older)
      vi.mocked(unlink).mockImplementation(async (path) => {
        if (failure === 'unlink' && String(path).includes('/.vkg/'))
          throw Object.assign(new Error('denied'), { code: 'EACCES' })
        return actual.unlink(path)
      })
      vi.mocked(rmdir).mockImplementation(async (...args) => {
        if (failure === 'rmdir' && args[0] === join(store, '.vkg'))
          throw Object.assign(new Error('denied'), { code: 'EACCES' })
        return actual.rmdir(...args)
      })
      const backend = new FileBackend(undefined, configDir)
      const run = operation === 'store' ? backend.store('new', 'value') : backend.delete('a')
      await expect(run).rejects.toMatchObject({ name: 'FilesystemError', code: 'EACCES' })
      vi.mocked(unlink).mockReset()
      vi.mocked(rmdir).mockReset()
      await rm(join(store, '.vkg'), { recursive: true, force: true })
    }
  },
)

it('refuses a linked record without hiding it behind a format marker', async () => {
  const alias = join(configDir, 'alias')
  await link(entry, alias)
  for (const dryRun of [true, false]) {
    await expect(migrateFileStore({ configDir, offline: true, dryRun })).rejects.toMatchObject({
      code: 'EMLINK',
    })
    expect((await readdir(store)).sort()).toEqual(['.key', '61.enc'])
    await expect(readFile(alias, 'utf8')).resolves.toBe(older)
  }
})

it('retains a damaged replacement and its original backup when verification fails', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  let corruptFirstReplacement = true
  vi.mocked(rename).mockImplementation(async (from, to) => {
    await fs.rename(from, to)
    if (to === entry && corruptFirstReplacement) {
      corruptFirstReplacement = false
      await writeFile(entry, 'damaged ciphertext')
    }
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('Could not restore')
  await expect(readFile(entry, 'utf8')).resolves.toBe('damaged ciphertext')
  await expect(readFile(join(store, '.backup-v1', '61.enc'), 'utf8')).resolves.toBe(older)
  await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
})

it('refuses to mark the store when a listed record disappears before it is read', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  const spy = vi.mocked(open).mockImplementation(async (...args) => {
    if (args[0] === entry) await fs.unlink(entry)
    return fs.open(...args)
  })
  try {
    await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow()
    await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
  } finally {
    spy.mockReset()
  }
})

it('refuses a record that cannot be read or whose filename cannot name an entry', async () => {
  const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(open).mockImplementation(async (...args) => {
    if (args[0] === entry) throw Object.assign(new Error('read denied'), { code: 'EACCES' })
    return actual.open(...args)
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('read denied')
  vi.mocked(open).mockReset()
  await writeFile(join(store, 'invalid.enc'), 'damaged')
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow(
    'Unrecognized file store entry',
  )
  await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
})

it('refuses an invalid record name even when it is the only record', async () => {
  await rename(entry, join(store, 'invalid.enc'))
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow(
    'Unrecognized file store entry',
  )
  await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
})

it('resumes ordinary mutation after an abandoned store lock', async () => {
  const lock = join(store, '.vkm')
  await writeFile(lock, '')
  await utimes(lock, 1, 1)

  const backend = new FileBackend(undefined, configDir)
  await Promise.all([backend.store('new', 'value'), backend.delete('a')])
  await expect(backend.retrieve('new')).resolves.toBe('value')
  await expect(readFile(entry)).rejects.toMatchObject({ code: 'ENOENT' })
})

it('retires the deleted secret backup without removing unrelated backups', async () => {
  const backend = new FileBackend(undefined, configDir)
  const backups = join(store, '.backup-v1')
  await mkdir(backups)
  await Promise.all([
    writeFile(join(backups, '61.enc'), older),
    writeFile(join(backups, '62.enc'), older),
  ])

  await backend.delete('a')
  await expect(readFile(entry)).rejects.toMatchObject({ code: 'ENOENT' })
  await expect(readdir(backups)).resolves.toEqual(['62.enc'])
})

it('clears interrupted backup stages before deleting or reopening an original', async () => {
  const backups = join(store, '.backup-v1')
  const backup = join(backups, '61.enc')
  const nativeStage = join(backups, '.vXY')
  const stageDir = join(backups, '.abcdefghijkl')
  await mkdir(stageDir, { recursive: true })
  await writeFile(backup, older)
  await link(backup, nativeStage)
  await writeFile(join(stageDir, 'c'), older)

  await expect(migrateFileStore({ configDir, offline: true })).resolves.toMatchObject({
    migrated: 1,
  })
  await expect(readFile(nativeStage)).rejects.toMatchObject({ code: 'ENOENT' })
  await expect(readFile(join(stageDir, 'c'))).rejects.toMatchObject({ code: 'ENOENT' })

  await writeFile(nativeStage, older)
  await new FileBackend(undefined, configDir).delete('a')
  await expect(readFile(nativeStage)).rejects.toMatchObject({ code: 'ENOENT' })
})

it.skipIf(process.platform !== 'linux')(
  'refuses a directory containing a non-UTF-8 filename',
  async () => {
    const filename = Buffer.concat([
      Buffer.from(`${store}/`),
      Buffer.from([0xff]),
      Buffer.from('.enc'),
    ])
    await writeFile(filename, 'damaged')
    await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow()
    await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
  },
)

it('keeps an external replacement and the backup when a later commit fails', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(rename).mockImplementation(async (from, to) => {
    if (to === join(store, '.format')) {
      await fs.writeFile(entry, 'external writer')
      throw Object.assign(new Error('commit failed'), { code: 'EACCES' })
    }
    await fs.rename(from, to)
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('Could not restore')
  await expect(readFile(entry, 'utf8')).resolves.toBe('external writer')
  await expect(readFile(join(store, '.backup-v1', '61.enc'), 'utf8')).resolves.toBe(older)
})

it('restores the original when the marker fails after ciphertext publication', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  const backend = new FileBackend(undefined, configDir)
  const marker = join(store, '.format')
  let writes: Promise<PromiseSettledResult<void>[]> | undefined
  vi.mocked(rename).mockImplementation(async (from, to) => {
    if (to !== marker) return fs.rename(from, to)
    expect(await readFile(entry, 'utf8')).toMatch(/^v2:/u)
    writes = Promise.allSettled([backend.store('new', 'value'), backend.delete('missing')])
    expect(await Promise.race([writes, setTimeout(30, 'waiting')])).toBe('waiting')
    await expect(readFile(join(store, '6e6577.enc'))).rejects.toMatchObject({ code: 'ENOENT' })
    await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow(
      'File store is busy',
    )
    await expect(migrateFileStore({ configDir, offline: true, dryRun: true })).rejects.toThrow(
      'File store is busy',
    )
    throw Object.assign(new Error('Injected marker failure'), { code: 'EACCES' })
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow(
    'Injected marker failure',
  )
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
  await expect(readFile(join(store, '.backup-v1', '61.enc'), 'utf8')).resolves.toBe(older)
  await expect(readFile(marker)).rejects.toMatchObject({ code: 'ENOENT' })
  expect(await writes).toMatchObject([{ status: 'fulfilled' }, { status: 'rejected' }])
  vi.mocked(rename).mockReset()
  await expect(migrateFileStore({ configDir, offline: true })).resolves.toEqual({
    migrated: 1,
    alreadyCurrent: 1,
  })
})

it('deletes a restored secret and its backup after migration fails before commit', async () => {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(rename).mockImplementation(async (from, to) => {
    if (to === join(store, '.format'))
      throw Object.assign(new Error('commit failed'), { code: 'EIO' })
    await fs.rename(from, to)
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('commit failed')
  const backup = join(store, '.backup-v1', '61.enc')
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)

  await new FileBackend(undefined, configDir).delete('a')
  await expect(readFile(entry)).rejects.toMatchObject({ code: 'ENOENT' })
  await expect(readFile(backup)).rejects.toMatchObject({ code: 'ENOENT' })
})

it('restores a missing record from its authenticated backup on rerun', async () => {
  const backup = join(store, '.backup-v1', '61.enc')
  await mkdir(join(store, '.backup-v1'))
  await rename(entry, backup)
  const backend = new FileBackend(undefined, configDir)
  await expect(migrateFileStore({ configDir })).rejects.toThrow('older writers')
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
  await expect(migrateFileStore({ configDir, offline: true })).resolves.toEqual({
    migrated: 1,
    alreadyCurrent: 0,
  })
  await expect(backend.retrieve('a')).resolves.toBe('')
  await expect(readFile(backup)).rejects.toMatchObject({ code: 'ENOENT' })
  await backend.delete('a')
  await expect(readFile(entry)).rejects.toMatchObject({ code: 'ENOENT' })
})

it('reports backup cleanup failure and cleans the marked store on rerun', async () => {
  const backup = join(store, '.backup-v1', '61.enc')
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(unlink).mockImplementation(async (path) => {
    if (path === backup)
      throw Object.assign(new Error('Injected cleanup failure'), { code: 'EACCES' })
    await fs.unlink(path)
  })
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('backup')
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
  const backend = new FileBackend(undefined, configDir)
  await expect(backend.retrieve('a')).resolves.toBe('')
  vi.mocked(unlink).mockReset()
  await expect(migrateFileStore({ configDir, offline: true })).resolves.toEqual({
    migrated: 0,
    alreadyCurrent: 1,
  })
  await expect(readFile(backup)).rejects.toMatchObject({ code: 'ENOENT' })
})

it('reports deletion cleanup failure and allows a retry using the surviving backup', async () => {
  const backup = join(store, '.backup-v1', '61.enc')
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  await mkdir(join(store, '.backup-v1'))
  await writeFile(backup, older)
  vi.mocked(unlink).mockImplementation(async (path) => {
    if (path === backup) throw Object.assign(new Error('cleanup failed'), { code: 'EACCES' })
    await fs.unlink(path)
  })
  const backend = new FileBackend(undefined, configDir)
  await expect(backend.delete('a')).rejects.toThrow('cleanup failed')
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
  vi.mocked(unlink).mockReset()
  await backend.delete('a')
  await expect(readFile(backup)).rejects.toMatchObject({ code: 'ENOENT' })
})

it('preserves an unknown future format even when an older backup exists', async () => {
  const backup = join(store, '.backup-v1', '61.enc')
  await mkdir(join(store, '.backup-v1'))
  await writeFile(backup, older)
  const future = `v9:${older}`
  await writeFile(entry, future)
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow(
    'unsupported store format version 9',
  )
  await expect(readFile(entry, 'utf8')).resolves.toBe(future)
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
})

it('marks a store with no secrets so a restored older entry is refused', async () => {
  await rm(entry)
  const empty = { migrated: 0, alreadyCurrent: 0 }
  await expect(migrateFileStore({ configDir, offline: true, dryRun: true })).resolves.toEqual(empty)
  await expect(readFile(join(store, '.format'))).rejects.toMatchObject({ code: 'ENOENT' })
  await expect(migrateFileStore({ configDir, offline: true })).resolves.toEqual(empty)
  await writeFile(entry, older)
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('already migrated')
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
})

it('does not report a delete while a linked backup copy would survive', async () => {
  const backup = join(store, '.backup-v1', '61.enc')
  await mkdir(join(store, '.backup-v1'))
  await writeFile(backup, older)
  await link(backup, join(configDir, 'alias'))
  await expect(new FileBackend(undefined, configDir).delete('a')).rejects.toThrow('hard link')
  await expect(readFile(backup, 'utf8')).resolves.toBe(older)
})

it('previews, upgrades, and refuses an older record in the marked store', async () => {
  const backend = new FileBackend(undefined, configDir)
  await expect(backend.retrieve('a')).rejects.toThrow('vaultkeeper migrate')
  await expect(migrateFileStore({ configDir, offline: true, dryRun: true })).resolves.toEqual({
    migrated: 1,
    alreadyCurrent: 0,
  })
  expect((await readdir(store)).sort()).toEqual(['.key', '61.enc'])
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
  await expect(migrateFileStore({ configDir, offline: true })).resolves.toEqual({
    migrated: 1,
    alreadyCurrent: 0,
  })
  await expect(backend.retrieve('a')).resolves.toBe('')
  await expect(readFile(join(store, '.format'), 'utf8')).resolves.toBe('vaultkeeper-file-store:2\n')

  await writeFile(entry, older)
  await expect(migrateFileStore({ configDir, offline: true })).rejects.toThrow('already migrated')
  await expect(readFile(entry, 'utf8')).resolves.toBe(older)
})
