/** The `.vkl` lock coordinates link cleanup and the guarded rename fallback. */
import { execFile } from 'node:child_process'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { KeyManager } from '../../../src/keys/manager.js'
import { loadKeyState, mutateKeyManager, saveKeyState } from '../../../src/keys/storage.js'
import { openWrapKeyUnlessSealed } from '../../../src/util/at-rest.js'
import { publishFile, settleExistingFile } from '../../../src/util/publish-file.js'
import {
  PublicationLockTimeoutError,
  acquirePublicationLock,
  retryPauseMs,
  withPublicationLock,
} from '../../../src/util/publication-lock.js'

let dir: string

beforeEach(async () => {
  dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'vk-publication-lock-')))
})

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true })
})

async function timeoutFrom(promise: Promise<unknown>): Promise<PublicationLockTimeoutError> {
  const result: unknown = await promise.catch((error: unknown) => error)
  expect(result).toBeInstanceOf(PublicationLockTimeoutError)
  if (!(result instanceof PublicationLockTimeoutError)) throw new TypeError('no timeout')
  expect(result.path).toBe(path.join(dir, '.vkl'))
  expect(result.code).toBe('EEXIST')
  expect(result.message).toContain('can be deleted')
  expect(result.message).toContain(dir)
  return result
}

describe('publication lock', () => {
  it('renews a store waiter budget when the holder changes', async () => {
    const lock = path.join(dir, '.vkg')
    await fs.mkdir(lock)
    await fs.writeFile(path.join(lock, 'firstOwnerMarker'), 'unknown')
    const waiter = acquirePublicationLock(dir, 200, '.vkg')
    await new Promise((resolve) => setTimeout(resolve, 100))
    await fs.writeFile(path.join(lock, 'secondOwnerMarkr'), 'unknown')
    await fs.unlink(path.join(lock, 'firstOwnerMarker'))
    await new Promise((resolve) => setTimeout(resolve, 140))
    await fs.unlink(path.join(lock, 'secondOwnerMarkr'))
    const release = await waiter
    await release()
  })

  it('reports an unrecognizable store holder with safe cleanup guidance', async () => {
    const lock = path.join(dir, '.vkg')
    await fs.mkdir(lock)
    await fs.writeFile(path.join(lock, 'foreignOwnerMark'), 'foreign')
    const error: unknown = await acquirePublicationLock(dir, 50, '.vkg').catch((e: unknown) => e)
    expect(error).toBeInstanceOf(PublicationLockTimeoutError)
    expect(error).toMatchObject({ path: lock, code: 'EEXIST' })
    expect(String(error)).toContain('can be deleted')
  })
  it('draws each pause with equal jitter under an exponential ceiling', () => {
    expect(retryPauseMs(0, 0)).toBe(1)
    expect(retryPauseMs(0, 1)).toBe(2)
    expect(retryPauseMs(1, 0)).toBe(2)
    expect(retryPauseMs(3, 1)).toBe(16)
    expect(retryPauseMs(1_000, 0)).toBe(8)
    for (let attempt = 0; attempt < 32; attempt++) {
      const ceiling = Math.min(2 * 2 ** Math.min(attempt, 16), 16)
      for (const random of [0, 0.25, 0.5, 0.999]) {
        const pause = retryPauseMs(attempt, random)
        expect(pause).toBeGreaterThanOrEqual(ceiling / 2)
        expect(pause).toBeLessThanOrEqual(ceiling)
      }
    }
  })

  it('times out on a live local owner with a typed error naming the owner', async () => {
    let release = (): void => undefined
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    const holder = withPublicationLock(dir, async () => {
      entered()
      await released
    })
    try {
      await holding
      const error = await timeoutFrom(withPublicationLock(dir, () => Promise.resolve(), 50))
      expect(error.ownerPid).toBe(process.pid)
      expect(error.message).toContain(`held by PID ${String(process.pid)}`)
    } finally {
      release()
      await holder
    }
    // The lock is free again once its owner finishes.
    await expect(withPublicationLock(dir, () => Promise.resolve(7), 50)).resolves.toBe(7)
  })

  it('times out with a typed error when a non-directory entry occupies the lock', async () => {
    await fs.writeFile(path.join(dir, '.vkl'), 'planted')
    const error = await timeoutFrom(withPublicationLock(dir, () => Promise.resolve(), 50))
    expect(error.ownerPid).toBeUndefined()
  })

  it.skipIf(process.platform === 'win32')('does not follow a symlinked owner marker', async () => {
    const lock = path.join(dir, '.vkl')
    await fs.mkdir(lock)
    // The target names a PID that cannot be live; following it would reclaim the lock.
    const target = path.join(dir, 'target')
    await fs.writeFile(target, `2147483647\n${'x'.repeat(4096)}`)
    await fs.symlink(target, path.join(lock, 'priorOwnerMarker'))
    const error = await timeoutFrom(withPublicationLock(dir, () => Promise.resolve(), 50))
    expect(error.message).toContain('an unreadable owner marker')
    await expect(fs.lstat(path.join(lock, 'priorOwnerMarker'))).resolves.toBeDefined()
  })

  it.skipIf(process.platform === 'win32')(
    'does not block on a FIFO planted as the owner marker',
    async () => {
      const lock = path.join(dir, '.vkl')
      await fs.mkdir(lock)
      await promisify(execFile)('mkfifo', [path.join(lock, 'priorOwnerMarker')])
      const started = Date.now()
      const error = await timeoutFrom(withPublicationLock(dir, () => Promise.resolve(), 50))
      expect(error.message).toContain('an unreadable owner marker')
      expect(Date.now() - started).toBeLessThan(5_000)
    },
  )

  it('refuses publication before exposing a file when the lock is stuck', async () => {
    await fs.writeFile(path.join(dir, '.vkl'), 'planted')
    const key = path.join(dir, '.key')
    // Skip the wait budget without changing filesystem or process ownership.
    let now = performance.now()
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => (now += 10_001))
    try {
      await expect(publishFile(key, 'first', 'key', 'ordinary')).rejects.toMatchObject({
        name: 'FilesystemError',
        code: 'EEXIST',
        path: path.join(dir, '.vkl'),
      })
      await expect(fs.lstat(key)).rejects.toMatchObject({ code: 'ENOENT' })
    } finally {
      clock.mockRestore()
    }
  })

  // The linker waits before exposing the destination, so the renamer's
  // earlier decision to publish into the vacant name remains valid.
  it('a linker that races a renamer inside the lock adopts the renamer as winner', async () => {
    const destination = path.join(dir, '.key')
    let checkedAbsent = (): void => undefined
    const renamerChecked = new Promise<void>((resolve) => {
      checkedAbsent = resolve
    })
    let proceed = (): void => undefined
    const linkerStarted = new Promise<void>((resolve) => {
      proceed = resolve
    })
    const renamer = withPublicationLock(dir, async () => {
      await expect(fs.lstat(destination)).rejects.toMatchObject({ code: 'ENOENT' })
      checkedAbsent()
      await linkerStarted
      // Give the linker time to reach publication while the lock is held.
      await new Promise((resolve) => setTimeout(resolve, 100))
      await expect(fs.lstat(destination)).rejects.toMatchObject({ code: 'ENOENT' })
      await fs.writeFile(path.join(dir, 'renamed'), 'renamer')
      await fs.rename(path.join(dir, 'renamed'), destination)
      return true
    })
    await renamerChecked
    const linker = publishFile(destination, 'linker', 'key', 'atomic')
    proceed()

    await expect(renamer).resolves.toBe(true)
    await expect(linker).resolves.toBe(false)
    expect(await fs.readFile(destination, 'utf8')).toBe('renamer')
  })

  // A writer whose link fails with EEXIST adopts the existing file. If a
  // renamer that checked before that file appeared still holds `.vkl`, the
  // file is about to be replaced: the adopter must not read it until then.
  it('an adopter waits for a pending rename before reading the destination', async () => {
    const destination = path.join(dir, '.key')
    await fs.writeFile(destination, 'linker')
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    const renamer = withPublicationLock(dir, async () => {
      entered()
      await new Promise((resolve) => setTimeout(resolve, 100))
      await fs.writeFile(path.join(dir, 'renamed'), 'renamer')
      await fs.rename(path.join(dir, 'renamed'), destination)
    })
    await holding
    await expect(publishFile(destination, 'adopter', 'key', 'atomic')).resolves.toBe(false)
    expect(await fs.readFile(destination, 'utf8')).toBe('renamer')
    await renamer
  })

  it('a linker still wins when the renamer that held the lock saw its file', async () => {
    const destination = path.join(dir, '.key')
    let release = (): void => undefined
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    const holder = withPublicationLock(dir, async () => {
      entered()
      await released
    })
    await holding
    const linker = publishFile(destination, 'linker', 'key', 'atomic')
    await new Promise((resolve) => setTimeout(resolve, 50))
    release()
    await holder
    await expect(linker).resolves.toBe(true)
    expect(await fs.readFile(destination, 'utf8')).toBe('linker')
  })

  // A renamer R holding `.vkl` found the key absent; a linker then published
  // K_L. A writer that reads K_L through the read-first path must not seal
  // under it, because R's rename is about to replace it with K_R.
  it('a writer that reads an existing key waits for a pending rename and re-reads', async () => {
    const keyPath = path.join(dir, '.key')
    const linked = Buffer.alloc(32, 1)
    const renamed = Buffer.alloc(32, 2)
    await fs.writeFile(keyPath, linked)
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    let release = (): void => undefined
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    const renamer = withPublicationLock(dir, async () => {
      entered()
      await released
      await fs.writeFile(path.join(dir, 'renamed'), renamed)
      await fs.rename(path.join(dir, 'renamed'), keyPath)
    })
    await holding
    let settled = false
    const writer = openWrapKeyUnlessSealed(keyPath, 'ordinary', `${keyPath}.r`, {
      dirs: [dir],
    }).finally(() => {
      settled = true
    })
    await new Promise((resolve) => setTimeout(resolve, 100))
    expect(settled).toBe(false)
    release()
    await renamer
    expect(await writer).toEqual(renamed)
  })

  it('a key read before a rename finished is not returned once the lock is free', async () => {
    // The renamer replaced the file and released `.vkl` between the caller's
    // first read and its lock check: the stale first read must not stand.
    const keyPath = path.join(dir, '.key')
    const linked = Buffer.alloc(32, 1)
    const renamed = Buffer.alloc(32, 2)
    await fs.writeFile(keyPath, renamed)
    const discarded: Buffer[] = []
    const result = await settleExistingFile(
      keyPath,
      Buffer.from(linked),
      () => fs.readFile(keyPath),
      (stale) => {
        discarded.push(stale)
      },
    )
    expect(result).toEqual(renamed)
    expect(discarded).toHaveLength(1)
  })

  // `dirname` keeps a `hop/..` spelling, and the kernel resolves `..` from
  // the symlink's target. The `.vkl` probe must look where the lock is taken,
  // not where `path.join` would fold the path lexically.
  it('an adopter finds a pending rename through a symlink/.. spelling of the directory', async () => {
    const vault = path.join(dir, 'real', 'vault')
    await fs.mkdir(path.join(dir, 'real', 'sub'), { recursive: true })
    await fs.mkdir(vault)
    await fs.symlink(path.join('real', 'sub'), path.join(dir, 'hop'))
    const spelled = `${dir}/hop/../vault`
    await fs.writeFile(path.join(vault, '.key'), 'linker')
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    const renamer = withPublicationLock(vault, async () => {
      entered()
      await new Promise((resolve) => setTimeout(resolve, 100))
      await fs.writeFile(path.join(vault, 'renamed'), 'renamer')
      await fs.rename(path.join(vault, 'renamed'), path.join(vault, '.key'))
    })
    await holding
    await expect(publishFile(`${spelled}/.key`, 'adopter', 'key', 'atomic')).resolves.toBe(false)
    expect(await fs.readFile(path.join(vault, '.key'), 'utf8')).toBe('renamer')
    await renamer
  })

  // A renamer holding `.vkl` found `keys.enc` absent; a linker then published
  // its initial state. A process that loads that state must not adopt it,
  // because the rename is about to replace it: tokens it issued would fail
  // after reopening.
  it('loading key state waits for a pending rename of keys.enc and re-reads', async () => {
    const key = (fill: number, id: string) => ({
      id,
      key: new Uint8Array(32).fill(fill),
      createdAt: new Date(),
    })
    const statePath = path.join(dir, 'keys.enc')
    await saveKeyState(dir, { current: key(1, 'linked') })
    const linked = await fs.readFile(statePath)
    await mutateKeyManager(dir, new KeyManager(false), (manager) => {
      manager.hydrate({ current: key(2, 'renamed') })
    })
    await fs.rename(statePath, path.join(dir, 'renamed'))
    await fs.writeFile(statePath, linked)
    let entered = (): void => undefined
    const holding = new Promise<void>((resolve) => {
      entered = resolve
    })
    let release = (): void => undefined
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    const renamer = withPublicationLock(dir, async () => {
      entered()
      await released
      await fs.rename(path.join(dir, 'renamed'), statePath)
    })
    await holding
    let settled = false
    const loader = loadKeyState(dir).finally(() => {
      settled = true
    })
    await new Promise((resolve) => setTimeout(resolve, 100))
    expect(settled).toBe(false)
    release()
    await renamer
    expect((await loader)?.current.id).toBe('renamed')
  })

  it('a writer reading an existing key does not wait when no rename is pending', async () => {
    const keyPath = path.join(dir, '.key')
    const key = Buffer.alloc(32, 3)
    await fs.writeFile(keyPath, key)
    await fs.writeFile(path.join(dir, '.vkl'), 'not a lock')
    expect(await openWrapKeyUnlessSealed(keyPath, 'ordinary', `${keyPath}.r`, {})).toEqual(key)
  })
})
