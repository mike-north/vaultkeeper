/** File-backed secret storage must work on filesystems without hard links. */
import { execFile, spawn } from 'node:child_process'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { promisify } from 'node:util'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { FilesystemError } from '../../../src/errors.js'
import { openWrapKeyUnlessSealed } from '../../../src/util/at-rest.js'
import { canonicalProcessIdentityEnvironment } from '../../../src/util/publication-lock.js'
import { publishFile } from '../../../src/util/publish-file.js'

vi.mock('node:fs/promises', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:fs/promises')>()),
  link: vi.fn(),
}))

beforeEach(() => {
  vi.mocked(fs.link)
    .mockReset()
    .mockRejectedValue(Object.assign(new Error('unsupported'), { code: 'ENOTSUP' }))
})

/** Reproduce the cross-runtime owner scope encoded in publication markers. */
async function localPublicationScope(): Promise<string> {
  if (process.platform === 'linux') {
    const namespace = await fs.readlink('/proc/self/ns/pid')
    const boot = await fs.readFile('/proc/sys/kernel/random/boot_id', 'utf8')
    return `linux:${namespace}:${boot.trim()}`
  }
  const { stdout } = await promisify(execFile)('/usr/sbin/ioreg', [
    '-rd1',
    '-c',
    'IOPlatformExpertDevice',
  ])
  const machine = /"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"/.exec(stdout)?.[1]
  if (machine === undefined) throw new TypeError('The fixture requires a local machine ID')
  const { stdout: session } = await promisify(execFile)('/usr/sbin/sysctl', [
    '-n',
    'kern.bootsessionuuid',
  ])
  return `darwin:${machine.toLowerCase()}:${session.trim().toLowerCase()}`
}

/** Start a child that exits shortly and stays unreaped (a zombie) until `stop` runs. */
async function startUnreapedChild(): Promise<{ pid: number; startTime: string; stop: () => void }> {
  // `sh` backgrounds a short-lived child, then becomes `sleep`, which never reaps it.
  // The child outlives the `exec`, so `sh` itself cannot reap it first.
  const parent = spawn('sh', ['-c', 'sleep 0.2 & echo $!; exec sleep 30'], {
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  const pid = await new Promise<number>((resolve, reject) => {
    parent.stdout.once('data', (chunk: Buffer) => {
      resolve(Number.parseInt(chunk.toString('utf8'), 10))
    })
    parent.once('error', reject)
  })
  for (let attempt = 0; attempt < 1000; attempt++) {
    const stat = await fs.readFile(`/proc/${String(pid)}/stat`, 'utf8')
    const fields = stat
      .slice(stat.lastIndexOf(')') + 1)
      .trim()
      .split(/\s+/)
    if (fields[0] === 'Z') {
      return { pid, startTime: fields[19] ?? '', stop: () => parent.kill() }
    }
    await sleep(10)
  }
  parent.kill()
  throw new TypeError('The fixture child never became defunct')
}

describe('file backend without hard links', () => {
  it('canonicalizes the environment used to compare macOS process start times', () => {
    expect(
      canonicalProcessIdentityEnvironment({ TZ: 'America/Los_Angeles', LC_ALL: 'fr_FR.UTF-8' }),
    ).toMatchObject({ TZ: 'UTC', LC_ALL: 'C' })
  })

  it.skipIf(process.platform !== 'darwin' && process.platform !== 'linux')(
    'recovers a publication reservation left by an exited local writer',
    async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-dead-publisher-'))
      const lock = path.join(dir, '.vkl')
      try {
        const scope = await localPublicationScope()
        await fs.mkdir(lock)
        // The maximum signed PID is outside the PID allocation range on the test hosts.
        await fs.writeFile(path.join(lock, 'priorOwnerMarker'), `2147483647\n${scope}`)
        await new FileBackend(dir).store('example', 'value')
        expect(await new FileBackend(dir).retrieve('example')).toBe('value')
        await expect(fs.lstat(lock)).rejects.toMatchObject({ code: 'ENOENT' })
      } finally {
        await fs.rm(dir, { recursive: true, force: true })
      }
    },
  )

  it.skipIf(process.platform !== 'linux')(
    'recovers a publication reservation after its PID is reused',
    async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-reused-publisher-'))
      const lock = path.join(dir, '.vkl')
      try {
        const scope = await localPublicationScope()
        await fs.mkdir(lock)
        await fs.writeFile(
          path.join(lock, 'priorOwnerMarker'),
          `${String(process.pid)}\n${scope}\nnot-the-current-process`,
        )
        await new FileBackend(dir).store('example', 'value')
        expect(await new FileBackend(dir).retrieve('example')).toBe('value')
      } finally {
        await fs.rm(dir, { recursive: true, force: true })
      }
    },
  )

  it.skipIf(process.platform !== 'linux')(
    'recovers a publication reservation left by an exited but unreaped writer',
    async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-unreaped-publisher-'))
      const lock = path.join(dir, '.vkl')
      const child = await startUnreapedChild()
      try {
        const scope = await localPublicationScope()
        await fs.mkdir(lock)
        await fs.writeFile(
          path.join(lock, 'priorOwnerMarker'),
          `${String(child.pid)}\n${scope}\n${child.startTime}`,
        )
        await new FileBackend(dir).store('example', 'value')
        expect(await new FileBackend(dir).retrieve('example')).toBe('value')
      } finally {
        child.stop()
        await fs.rm(dir, { recursive: true, force: true })
      }
    },
  )

  it.skipIf(process.platform !== 'linux')(
    'never reclaims a live owner recorded with another boot ID, and names the stuck lock',
    async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-other-boot-publisher-'))
      const lock = path.join(dir, '.vkl')
      // Skip the wait budget: every clock read is a further 4 seconds on.
      let now = Date.now()
      const clock = vi.spyOn(Date, 'now').mockImplementation(() => (now += 4_000))
      try {
        // A shared machine ID (cloned VM, baked image) does not prove the owner's boot ended.
        const machine = (await fs.readFile('/etc/machine-id', 'utf8')).trim()
        const namespace = await fs.readlink('/proc/self/ns/pid')
        const scope = `linux|${machine}|${namespace}|another-boot`
        await fs.mkdir(lock)
        await fs.writeFile(
          path.join(lock, 'priorOwnerMarker'),
          `${String(process.pid)}\n${scope}\nother-start`,
        )
        const result: unknown = await new FileBackend(dir)
          .store('example', 'value')
          .catch((error: unknown) => error)
        expect(result).toBeInstanceOf(FilesystemError)
        expect(result).toMatchObject({
          path: path.join(await fs.realpath(dir), '.vkl'),
          permission: 'lock',
          code: 'EEXIST',
        })
        const message = result instanceof Error ? result.message : ''
        expect(message).toContain(`held by PID ${String(process.pid)} in scope "${scope}"`)
        expect(message).toContain('can be deleted')
        expect(await fs.readdir(lock)).toEqual(['priorOwnerMarker'])
      } finally {
        clock.mockRestore()
        await fs.rm(dir, { recursive: true, force: true })
      }
    },
  )

  it('keeps both successful first writes readable when hard links are unavailable', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-no-hardlinks-'))
    try {
      const actual = await vi.importActual<typeof fs>('node:fs/promises')
      const keyPath = path.join(dir, '.key')
      let missingReads = 0
      let resume = (): void => undefined
      const bothMissing = new Promise<void>((resolve) => {
        resume = resolve
      })
      const read = vi.spyOn(fs, 'readFile').mockImplementation(async (...args) => {
        try {
          return await actual.readFile(...args)
        } catch (error) {
          if (args[0] === keyPath && missingReads < 2) {
            if (++missingReads === 2) resume()
            await bothMissing
          }
          throw error
        }
      })
      const rename = vi.spyOn(fs, 'rename')
      try {
        await Promise.all([
          new FileBackend(dir).store('first', 'first value'),
          new FileBackend(dir).store('second', 'second value'),
        ])
        expect(rename.mock.calls.filter(([, dest]) => dest === keyPath)).toHaveLength(1)
        const reopened = new FileBackend(dir)
        expect(await reopened.retrieve('first')).toBe('first value')
        expect(await reopened.retrieve('second')).toBe('second value')
      } finally {
        read.mockRestore()
        rename.mockRestore()
      }
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it.each(['EPERM', 'EISDIR'])('stores an ordinary secret when link reports %s', async (code) => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-no-hardlinks-'))
    const platform = process.platform
    try {
      // On Windows, libuv can report EISDIR for a hard link on exFAT.
      if (code === 'EISDIR') Object.defineProperty(process, 'platform', { value: 'win32' })
      vi.mocked(fs.link).mockRejectedValue(Object.assign(new Error('link denied'), { code }))
      await new FileBackend(dir).store('example', 'value')
      expect(await new FileBackend(dir).retrieve('example')).toBe('value')
    } finally {
      Object.defineProperty(process, 'platform', { value: platform })
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it.each(['fresh', 'repair'])(
    'stores and retrieves an ordinary secret in a %s store',
    async (state) => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-no-hardlinks-'))
      try {
        if (state === 'repair') await fs.writeFile(path.join(dir, '.key'), Buffer.alloc(1))
        const backend = new FileBackend(dir)
        await backend.store('example', 'value')
        expect(await new FileBackend(dir).retrieve('example')).toBe('value')
      } finally {
        await fs.rm(dir, { recursive: true, force: true })
      }
    },
  )

  it('requires atomic wrapping-key publication even if the signing subdirectory supports links', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-no-hardlinks-'))
    try {
      // A signing subdirectory can reside on a different filesystem from the wrapping key.
      const actual = await vi.importActual<typeof fs>('node:fs/promises')
      vi.mocked(fs.link)
        .mockRejectedValueOnce(Object.assign(new Error('unsupported'), { code: 'ENOTSUP' }))
        .mockImplementation(actual.link)
      const backend = new FileBackend(dir)
      const result: unknown = await backend
        .generateSigningKey('signing-key:test', 'ML-DSA-87')
        .catch((error: unknown) => error)
      expect(result).toBeInstanceOf(FilesystemError)
      expect(result).toMatchObject({ code: 'ENOTSUP' })
      await expect(fs.stat(path.join(dir, '.key'))).rejects.toMatchObject({ code: 'ENOENT' })
      expect(await fs.readdir(path.join(dir, 'signing-keys'))).toEqual([])
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })
})

describe('file backend publication aliases', () => {
  it('waits for an active publisher to drop the key stage before reading', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-linked-publisher-'))
    const key = path.join(dir, '.key')
    const actual = await vi.importActual<typeof fs>('node:fs/promises')
    let linked = (): void => undefined
    let resume = (): void => undefined
    const didLink = new Promise<void>((resolve) => {
      linked = resolve
    })
    const canFinish = new Promise<void>((resolve) => {
      resume = resolve
    })
    vi.mocked(fs.link).mockImplementation(async (stage, target) => {
      await actual.link(stage, target)
      if (target !== key) return
      linked()
      await canFinish
    })
    const writing = publishFile(key, Buffer.alloc(32, 7), 'key', 'ordinary')
    try {
      await Promise.race([didLink, writing])
      expect((await fs.stat(key)).nlink).toBe(2)
      const reading = openWrapKeyUnlessSealed(key, 'ordinary', path.join(dir, '.k.r'), {})
      const beforeCleanup = await Promise.race([
        reading.then(
          () => 'returned',
          () => 'refused',
        ),
        sleep(100, 'waiting'),
      ])
      resume()
      expect(await writing).toBe(true)
      expect(await reading).toEqual(Buffer.alloc(32, 7))
      expect(beforeCleanup).toBe('waiting')
      expect((await fs.stat(key)).nlink).toBe(1)
    } finally {
      resume()
      await writing.catch(() => undefined)
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it.each(['.key', `${Buffer.from('example').toString('hex')}.enc`])(
    'refuses a persistent alias on %s and resumes when the alias is removed',
    async (filename) => {
      const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-linked-file-'))
      const dir = path.join(root, 'store')
      try {
        const actual = await vi.importActual<typeof fs>('node:fs/promises')
        vi.mocked(fs.link).mockImplementation(actual.link)
        const backend = new FileBackend(dir)
        await backend.store('example', 'value')
        const file = path.join(dir, filename)
        // Reproduce a crashed publisher for the key and an outside alias for the entry.
        const stage = filename === '.key' ? path.join(dir, '.stage') : path.join(root, 'extra-name')
        await actual.link(file, stage)
        if (
          filename === '.key' &&
          (process.platform === 'darwin' || process.platform === 'linux')
        ) {
          const lock = path.join(dir, '.vkl')
          await fs.mkdir(lock)
          await fs.writeFile(
            path.join(lock, 'priorOwnerMarker'),
            `2147483647\n${await localPublicationScope()}`,
          )
        }
        const result: unknown = await new FileBackend(dir)
          .retrieve('example')
          .catch((error: unknown) => error)
        expect(result).toBeInstanceOf(FilesystemError)
        expect(result).toMatchObject({ code: 'EMLINK', permission: 'read' })
        const message = result instanceof Error ? result.message : ''
        expect(message).toContain(filename)
        expect(message).toContain('hard link')
        expect(message).toContain('remove the extra')
        expect((await fs.stat(file)).nlink).toBe(2)
        await fs.unlink(stage)
        await expect(new FileBackend(dir).retrieve('example')).resolves.toBe('value')
      } finally {
        await fs.rm(root, { recursive: true, force: true })
      }
    },
  )
})
