/** Ordinary file stores can use the full macOS path budget of their entry filenames. */
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { BackendRegistry } from '../../../src/index.js'
import { publishKeyFile } from '../../../src/util/publish-file.js'

// Simulate another writer owning the first usable staging path.
const collision = vi.hoisted(() => ({ pending: false, occupiedPath: '' }))
const backupProbe = vi.hoisted(() => ({ code: '' }))

/** On other hosts, model the macOS limit while keeping filesystem operations real. */
function checkPathLimit(...paths: fs.PathLike[]): void {
  if (
    process.platform !== 'darwin' &&
    paths.some((file) => Buffer.byteLength(String(file)) >= 1024)
  ) {
    throw Object.assign(new Error('path too long'), { code: 'ENAMETOOLONG' })
  }
}

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>()
  return {
    ...actual,
    lstat: async (...args: Parameters<typeof actual.lstat>): Promise<fs.Stats> => {
      if (backupProbe.code && path.basename(String(args[0])) === '.backup-v1') {
        throw Object.assign(new Error('backup probe failed'), { code: backupProbe.code })
      }
      return actual.lstat(...args)
    },
    open: async (...args: Parameters<typeof actual.open>): Promise<fs.FileHandle> => {
      const [file, flags] = args
      checkPathLimit(file)
      if (
        collision.pending &&
        flags === 'wx' &&
        typeof file === 'string' &&
        path.basename(file) !== '.vkm' &&
        Buffer.byteLength(file) < 1024
      ) {
        await actual.writeFile(file, 'other writer', { flag: 'wx', mode: 0o600 })
        collision.occupiedPath = file
        collision.pending = false
      }
      return actual.open(...args)
    },
    link: async (...args: Parameters<typeof actual.link>): Promise<void> => {
      checkPathLimit(...args)
      await actual.link(...args)
    },
    rename: async (...args: Parameters<typeof actual.rename>): Promise<void> => {
      checkPathLimit(...args)
      await actual.rename(...args)
    },
  }
})

/** Reach an exact byte length without exceeding the per-component name limit. */
function directoryAtByteLength(base: string, targetLength: number): string {
  let target = base
  while (Buffer.byteLength(target) < targetLength) {
    const remaining = targetLength - Buffer.byteLength(target) - 1
    const length = remaining === 201 ? 199 : Math.min(remaining, 200)
    target = path.join(target, 'a'.repeat(length))
  }
  return target
}

describe('ordinary file stores at the macOS path limit', () => {
  it('uses parent inventory to distinguish an overlong absent backup from an unsafe probe', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-backup-probe-'))
    try {
      const config = { type: 'file', path: root }
      const backend = BackendRegistry.create('file', config)
      await backend.store('a', 'original')
      backupProbe.code = 'ENAMETOOLONG'
      await backend.store('a', 'updated')
      expect(await backend.retrieve('a')).toBe('updated')
      await backend.delete('a')
      expect(await backend.exists('a')).toBe(false)
      await backend.store('a', 'preserved')
      await fs.mkdir(path.join(root, '.backup-v1'))
      await expect(backend.delete('a')).rejects.toMatchObject({ code: 'ENAMETOOLONG' })
      await fs.rmdir(path.join(root, '.backup-v1'))
      backupProbe.code = 'EACCES'
      await expect(backend.delete('a')).rejects.toMatchObject({ code: 'EACCES' })
      expect(await backend.retrieve('a')).toBe('preserved')
    } finally {
      backupProbe.code = ''
      await fs.rm(root, { recursive: true, force: true })
    }
  })

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'publishes within a writable store even when its long-path ancestor is read-only',
    async () => {
      const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-path-limit-'))
      const dir = directoryAtByteLength(await fs.realpath(root), 1018)
      let ancestor = path.dirname(dir)
      while (Buffer.byteLength(ancestor) > 912) ancestor = path.dirname(ancestor)
      try {
        await fs.mkdir(dir, { recursive: true, mode: 0o700 })
        // The store is already initialized. At this depth, the stage fits
        // but a fresh vault could not scan the longer signing-record path.
        await fs.writeFile(path.join(dir, '.key'), Buffer.alloc(32, 0x42), { mode: 0o600 })
        await fs.chmod(ancestor, 0o500)
        const config = { type: 'file', path: dir }
        await BackendRegistry.create('file', config).store('', 'fixture')
        expect(await BackendRegistry.create('file', config).retrieve('')).toBe('fixture')
      } finally {
        await fs.chmod(ancestor, 0o700).catch(() => undefined)
        await fs.rm(root, { recursive: true, force: true })
      }
    },
  )

  const mac = process.platform === 'darwin'
  it.each([
    { length: 1010, id: 'a', state: 'fresh' },
    { length: 1010, id: 'a', state: 'corrupt' },
    { length: 1016, id: 'a', state: 'fresh' },
    { length: 1016, id: 'a', state: 'corrupt' },
    { length: 1016, id: 'a', state: 'interrupted repair' },
    { length: 1017, id: '', state: 'fresh' },
    { length: 1017, id: '', state: 'corrupt' },
    { length: 1018, id: '', state: 'fresh' },
    { length: 1018, id: '', state: 'corrupt' },
    { length: 1018, id: '', state: 'interrupted repair' },
    { length: 1018, id: '', state: 'established with stage collision' },
  ])(
    'stores and reopens ID "$id" in a $state store at $length bytes',
    async ({ length, id, state }) => {
      const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-path-limit-'))
      try {
        // Resolve temp-root symlinks so kernel path expansion does not add bytes.
        const dir = directoryAtByteLength(await fs.realpath(root), length)
        expect(Buffer.byteLength(dir)).toBe(length)
        const keyPath = path.join(dir, '.key')
        const candidate = Buffer.alloc(32, 0x42)
        if (state !== 'fresh') {
          await fs.mkdir(dir, { recursive: true })
          await fs.writeFile(
            keyPath,
            state === 'established with stage collision' ? candidate : Buffer.alloc(1),
            { mode: 0o600 },
          )
        }
        if (state === 'interrupted repair') {
          await fs.writeFile(path.join(dir, '.k.r'), candidate, { mode: 0o600 })
        }
        const hasCollision = state === 'established with stage collision'
        collision.pending = hasCollision

        const config = { type: 'file', path: dir }
        const store = BackendRegistry.create('file', config).store(id, 'fixture')
        // A real macOS seal scan cannot infer absence when `signing-keys`
        // exceeds PATH_MAX. That safety check precedes stage allocation.
        if (mac && length > 1010 && !hasCollision) {
          await expect(store).rejects.toThrow(/signing-keys.*could not be listed/u)
          const entries = await fs.readdir(dir)
          expect(entries).not.toContain(id === '' ? '.enc' : '61.enc')
          if (state !== 'fresh') expect(await fs.readFile(keyPath)).toEqual(Buffer.alloc(1))
          return
        }
        await store
        expect(await BackendRegistry.create('file', config).retrieve(id)).toBe('fixture')
        expect((await fs.stat(keyPath)).size).toBe(32)
        if (hasCollision) {
          expect(await fs.readFile(collision.occupiedPath, 'utf8')).toBe('other writer')
          await fs.unlink(collision.occupiedPath)
        }
        expect((await fs.readdir(dir)).sort()).toEqual(
          id === '' ? ['.enc', '.key'] : ['.key', '61.enc'],
        )
        if (state === 'interrupted repair') {
          expect(await fs.readFile(keyPath)).toEqual(candidate)
        }
      } finally {
        collision.pending = false
        collision.occupiedPath = ''
        await fs.rm(root, { recursive: true, force: true })
      }
    },
  )

  it.skipIf(!mac)('clears ACLs when the key stage has a four-byte path budget', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-acl-path-limit-'))
    try {
      const dir = directoryAtByteLength(await fs.realpath(root), 1018)
      await fs.mkdir(dir, { recursive: true })
      execFileSync('/bin/chmod', ['+a', 'everyone allow read,file_inherit,directory_inherit', dir])
      const dest = path.join(dir, '.key')
      const key = Buffer.alloc(32, 0x42)
      expect(await publishKeyFile(dest, key, 'wrapping key', 'atomic')).toBe(true)
      expect(await fs.readFile(dest)).toEqual(key)
      expect(execFileSync('/bin/ls', ['-led', dest], { encoding: 'utf8' })).not.toMatch(
        /\n\s*\d+:/u,
      )
      expect(await fs.readdir(dir)).toEqual(['.key'])
    } finally {
      await fs.rm(root, { recursive: true, force: true })
    }
  })
})
