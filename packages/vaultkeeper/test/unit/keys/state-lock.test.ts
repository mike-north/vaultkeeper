/**
 * Atomic takeover and release of the key-state lock (issues #459, #472, #473).
 *
 * A hook on `node:fs/promises` runs just before the lock path is renamed or
 * unlinked, or just after it is linked into place, so a test can land another
 * writer's action at the exact point the old protocol was vulnerable.
 */
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { FilesystemError } from '../../../src/errors.js'
import {
  LOCK_STALE_AFTER_MS,
  isStaleLock,
  markerCreatedMs,
  withKeyStateLock,
} from '../../../src/keys/state-lock.js'

type LockAction = 'rename' | 'unlink' | 'linked'
type LockHook = (action: LockAction, lockPath: string) => Promise<void> | void

const lockHook = vi.hoisted(() => {
  const state: { hook: LockHook | undefined } = { hook: undefined }
  return state
})

function isLockPath(file: unknown): boolean {
  return path.basename(String(file)) === 'keys.enc.lock'
}

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>()
  return {
    ...actual,
    rename: async (...args: Parameters<typeof actual.rename>): Promise<void> => {
      if (isLockPath(args[0])) await lockHook.hook?.('rename', String(args[0]))
      await actual.rename(...args)
    },
    unlink: async (...args: Parameters<typeof actual.unlink>): Promise<void> => {
      if (isLockPath(args[0])) await lockHook.hook?.('unlink', String(args[0]))
      await actual.unlink(...args)
    },
    link: async (...args: Parameters<typeof actual.link>): Promise<void> => {
      await actual.link(...args)
      if (isLockPath(args[1])) await lockHook.hook?.('linked', String(args[1]))
    },
  }
})

let dir: string
let lockPath: string

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-statelock-'))
  lockPath = path.join(dir, 'keys.enc.lock')
})

afterEach(async () => {
  lockHook.hook = undefined
  await fs.rm(dir, { recursive: true, force: true })
})

function freshMarker(): string {
  return `${String(Date.now())}-${randomBytes(16).toString('hex')}`
}

async function staleLock(marker = '0'): Promise<void> {
  await fs.writeFile(lockPath, marker)
  const old = new Date(Date.now() - 120_000)
  await fs.utimes(lockPath, old, old)
}

async function asideFiles(): Promise<string[]> {
  return (await fs.readdir(dir)).filter((name) => name.startsWith('keys.enc.lock.'))
}

describe('key-state lock markers', () => {
  it('carry a per-holder nonce after their creation time', async () => {
    const seen: string[] = []
    for (let i = 0; i < 2; i++) {
      await withKeyStateLock(dir, async () => {
        seen.push(await fs.readFile(lockPath, 'utf8'))
      })
    }
    expect(seen[0]).not.toBe(seen[1])
    for (const marker of seen) {
      expect(marker).toMatch(/^\d+-[0-9a-f]{32}$/)
      expect(Math.abs(Date.now() - (markerCreatedMs(marker) ?? 0))).toBeLessThan(5_000)
    }
  })

  it('accept the bare timestamps older releases wrote and reject malformed ones', () => {
    const nonce = '0123456789abcdef0123456789abcdef'
    expect(markerCreatedMs('1700000000000')).toBe(1_700_000_000_000)
    expect(markerCreatedMs(`1700000000000-${nonce}`)).toBe(1_700_000_000_000)
    for (const malformed of [
      '',
      '-',
      `-${nonce}`,
      '1700000000000-',
      '1700000000000-xyz',
      `1700000000000-${nonce.toUpperCase()}`,
      `1700000000000-${nonce}0`,
      `1700000000000-${nonce}-1`,
    ]) {
      expect(markerCreatedMs(malformed)).toBeUndefined()
    }
    const now = 10_000_000
    expect(isStaleLock(`${String(now - 1_000)}-${nonce}`, undefined, now)).toBe(false)
    expect(isStaleLock(`${String(now - LOCK_STALE_AFTER_MS - 1)}-${nonce}`, undefined, now)).toBe(
      true,
    )
    // A malformed nonce falls back to the modification time.
    expect(isStaleLock(`${String(now)}-zz`, now - LOCK_STALE_AFTER_MS - 1, now)).toBe(true)
    expect(isStaleLock(`${String(now)}-zz`, undefined, now)).toBe(false)
  })
})

describe('atomic stale-lock takeover', () => {
  it('never removes a lock recreated after the confirmation read (issue #459)', async () => {
    // Another waiter took the stale lock over and a new writer created its
    // lock after this waiter's confirmation read, just before it acts.
    await staleLock()
    const fresh = freshMarker()
    let injected = false
    lockHook.hook = (action) => {
      if (!injected && (action === 'rename' || action === 'unlink')) {
        injected = true
        writeFileSync(lockPath, fresh)
      }
    }
    let ran = false
    const error: unknown = await withKeyStateLock(
      dir,
      () => {
        ran = true
        return Promise.resolve()
      },
      150,
    ).catch((err: unknown) => err)
    expect(injected).toBe(true)
    expect(ran).toBe(false)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error).toMatchObject({ permission: 'lock', code: 'EEXIST' })
    expect(await fs.readFile(lockPath, 'utf8')).toBe(fresh)
    expect(await asideFiles()).toEqual([])
  })

  it('treats a lock replaced right after it was created as contention', async () => {
    // A mistaken taker moved the new lock aside and another writer created
    // its own in the moment the path was empty.
    const other = freshMarker()
    let injected = false
    lockHook.hook = (action) => {
      if (!injected && action === 'linked') {
        injected = true
        writeFileSync(lockPath, other)
      }
    }
    let ran = false
    const error: unknown = await withKeyStateLock(
      dir,
      () => {
        ran = true
        return Promise.resolve()
      },
      100,
    ).catch((err: unknown) => err)
    expect(injected).toBe(true)
    expect(ran).toBe(false)
    expect(error).toMatchObject({ permission: 'lock', code: 'EEXIST' })
    expect(await fs.readFile(lockPath, 'utf8')).toBe(other)
  })

  it('re-creates its own lock moved aside by a mistaken taker', async () => {
    let injected = false
    lockHook.hook = async (action) => {
      if (!injected && action === 'linked') {
        injected = true
        await fs.rm(lockPath)
      }
    }
    let held: string | undefined
    await withKeyStateLock(dir, async () => {
      held = await fs.readFile(lockPath, 'utf8')
    })
    expect(injected).toBe(true)
    expect(held).toMatch(/^\d+-[0-9a-f]{32}$/)
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })
})

describe('release', () => {
  it('never removes a lock taken over while the releaser stalled (issue #473)', async () => {
    const other = freshMarker()
    let armed = false
    await withKeyStateLock(dir, () => {
      // The takeover lands after release decided the lock was its own and
      // before it acts on the lock path.
      armed = true
      lockHook.hook = (action) => {
        if (armed && (action === 'rename' || action === 'unlink')) {
          armed = false
          writeFileSync(lockPath, other)
        }
      }
      return Promise.resolve()
    })
    expect(armed).toBe(false)
    expect(await fs.readFile(lockPath, 'utf8')).toBe(other)
    expect(await asideFiles()).toEqual([])
  })
})

describe('stale lock under many concurrent writers (issue #459)', () => {
  it('never loses an update that reported success', async () => {
    // Random pauses before each lock rename or unlink widen the windows
    // between a waiter's staleness decision and its action, where the race
    // lives.
    lockHook.hook = async () => {
      await new Promise((resolve) => setTimeout(resolve, Math.random() * 3))
    }
    const counterPath = path.join(dir, 'counter')
    const iterations = 15
    const writers = 24
    for (let iteration = 0; iteration < iterations; iteration++) {
      await fs.writeFile(counterPath, '0')
      // Turns stale a few milliseconds from now, while every writer waits.
      await fs.writeFile(lockPath, String(Date.now() - LOCK_STALE_AFTER_MS + 5))
      const outcomes = await Promise.allSettled(
        Array.from({ length: writers }, () =>
          withKeyStateLock(dir, async (confirmHeld) => {
            const value = Number(await fs.readFile(counterPath, 'utf8'))
            await new Promise((resolve) => setTimeout(resolve, Math.random() * 2))
            await confirmHeld()
            const staged = `${counterPath}.${randomBytes(4).toString('hex')}.tmp`
            await fs.writeFile(staged, String(value + 1))
            await fs.rename(staged, counterPath)
          }),
        ),
      )
      const succeeded = outcomes.filter((outcome) => outcome.status === 'fulfilled').length
      for (const outcome of outcomes) {
        if (outcome.status === 'rejected') {
          // A fenced writer reports its failure; that is not a lost update.
          expect(outcome.reason).toMatchObject({ permission: 'lock' })
        }
      }
      expect(Number(await fs.readFile(counterPath, 'utf8'))).toBe(succeeded)
      await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
    }
  }, 60_000)
})
