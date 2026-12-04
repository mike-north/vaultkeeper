/** The `.vkl` lock that serializes the rename fallback on filesystems without hard links. */
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { publishFile } from '../../../src/util/publish-file.js'
import {
  PublicationLockTimeoutError,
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

  it('publishes by hard link without waiting on a stuck lock', async () => {
    await fs.writeFile(path.join(dir, '.vkl'), 'planted')
    const started = Date.now()
    await expect(publishFile(path.join(dir, '.key'), 'first', 'key', 'ordinary')).resolves.toBe(
      true,
    )
    await expect(publishFile(path.join(dir, '.key'), 'second', 'key', 'atomic')).resolves.toBe(
      false,
    )
    expect(Date.now() - started).toBeLessThan(5_000)
    expect(await fs.readFile(path.join(dir, '.key'), 'utf8')).toBe('first')
  })
})
