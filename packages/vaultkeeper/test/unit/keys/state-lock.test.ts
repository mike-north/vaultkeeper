/**
 * Atomic takeover and release of the key-state lock (issues #459, #472, #473).
 *
 * A hook on `node:fs/promises` runs just before the lock path is renamed or
 * unlinked, or just after it is linked into place, so a test can land another
 * writer's action at the exact point the old protocol was vulnerable.
 */
import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { FilesystemError } from '../../../src/errors.js'
import {
  LOCK_STALE_AFTER_MS,
  claimAside,
  isStaleLock,
  markerCreatedMs,
  withKeyStateLock,
} from '../../../src/keys/state-lock.js'

type LockAction = 'rename' | 'unlink' | 'link' | 'linked' | 'read' | 'open'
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
    readFile: async (
      ...args: Parameters<typeof actual.readFile>
    ): ReturnType<typeof actual.readFile> => {
      const target = args[0]
      if (typeof target === 'string' && isLockPath(target)) await lockHook.hook?.('read', target)
      return actual.readFile(...args)
    },
    open: async (...args: Parameters<typeof actual.open>): ReturnType<typeof actual.open> => {
      if (isLockPath(args[0])) await lockHook.hook?.('open', String(args[0]))
      return actual.open(...args)
    },
    link: async (...args: Parameters<typeof actual.link>): Promise<void> => {
      if (isLockPath(args[1])) await lockHook.hook?.('link', String(args[1]))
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

/** `.stale`/`.rel` aside files. Tombstones (`.gone`) are expected after interference. */
async function asideFiles(): Promise<string[]> {
  return (await fs.readdir(dir)).filter(
    (name) => name.startsWith('keys.enc.lock.') && !name.endsWith('.gone'),
  )
}

function nonceOf(marker: string): string {
  return marker.split('-')[1] ?? ''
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

describe('review of #480', () => {
  it("a taken-over releaser never moves its successor's lock", async () => {
    const successor = freshMarker()
    const touched: LockAction[] = []
    await withKeyStateLock(dir, () => {
      // The successor took the lock over while this holder stalled.
      writeFileSync(lockPath, successor)
      lockHook.hook = (action) => {
        if (action !== 'read') touched.push(action)
      }
      return Promise.resolve()
    })
    expect(touched).toEqual([])
    expect(await fs.readFile(lockPath, 'utf8')).toBe(successor)
    expect(await asideFiles()).toEqual([])
  })

  it('adopts its own earlier lock put back by a mistaken taker', async () => {
    const other = freshMarker()
    let reads = 0
    let first: string | undefined
    lockHook.hook = (action) => {
      if (action !== 'read') return
      reads++
      if (reads === 1) {
        // Right after our first create: a taker moves it aside and another
        // writer creates the lock.
        first = readFileSync(lockPath, 'utf8')
        writeFileSync(lockPath, other)
      } else if (reads === 2 && first !== undefined) {
        // That writer released, and the taker's restore of ours landed.
        writeFileSync(lockPath, first)
      }
    }
    let held: string | undefined
    await withKeyStateLock(
      dir,
      async () => {
        held = await fs.readFile(lockPath, 'utf8')
      },
      300,
    )
    expect(first).toMatch(/^\d+-[0-9a-f]{32}$/)
    expect(held).toBe(first)
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('waits out an empty lock being written instead of treating it as contention', async () => {
    let reads = 0
    let links = 0
    let ours: string | undefined
    lockHook.hook = (action) => {
      if (action === 'link') links++
      if (action !== 'read') return
      reads++
      if (reads === 1) {
        ours = readFileSync(lockPath, 'utf8')
        writeFileSync(lockPath, '')
      } else if (reads === 2 && ours !== undefined) {
        writeFileSync(lockPath, ours)
      }
    }
    let held: string | undefined
    await withKeyStateLock(dir, async () => {
      held = await fs.readFile(lockPath, 'utf8')
    })
    // One create attempt: the first one was confirmed, not given up.
    expect(links).toBe(1)
    expect(held).toBe(ours)
  })

  it('reclaims at once a phantom lock whose holder left a tombstone', async () => {
    const phantom = freshMarker()
    await fs.writeFile(lockPath, phantom)
    await fs.writeFile(`${lockPath}.${nonceOf(phantom)}.gone`, '')
    let ran = false
    await withKeyStateLock(
      dir,
      () => {
        ran = true
        return Promise.resolve()
      },
      300,
    )
    expect(ran).toBe(true)
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('leaves an unreadable aside where it is instead of renaming it back', async () => {
    const aside = `${lockPath}.0123456789abcdef.stale`
    await fs.mkdir(aside)
    await expect(claimAside(lockPath, aside, () => true)).rejects.toBeInstanceOf(FilesystemError)
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
    expect((await fs.stat(aside)).isDirectory()).toBe(true)
  })

  it('reports a failed put-back and keeps the aside copy', async () => {
    const live = freshMarker()
    const aside = `${lockPath}.0123456789abcdef.stale`
    await fs.writeFile(aside, live)
    // The lock's directory is gone, so putting it back fails with ENOENT.
    const unreachable = path.join(dir, 'missing', 'keys.enc.lock')
    await expect(claimAside(unreachable, aside, () => false)).rejects.toBeInstanceOf(
      FilesystemError,
    )
    expect(await fs.readFile(aside, 'utf8')).toBe(live)
  })

  it('sweeps stale aside files and tombstones only', async () => {
    const old = new Date(Date.now() - 120_000)
    const staleNames = [
      'keys.enc.lock.0123456789abcdef.stale',
      `keys.enc.lock.${'ab'.repeat(16)}.rel`,
      `keys.enc.lock.${'cd'.repeat(16)}.gone`,
    ]
    const keptNames = ['keys.enc.lock.backup', 'keys.enc.lock.0123456789abcdef.tmp2']
    for (const name of [...staleNames, ...keptNames]) {
      await fs.writeFile(path.join(dir, name), '1')
      await fs.utimes(path.join(dir, name), old, old)
    }
    const fresh = 'keys.enc.lock.fedcba9876543210.stale'
    await fs.writeFile(path.join(dir, fresh), freshMarker())
    // A symbolic link with an aside name is never followed or removed.
    const target = path.join(dir, 'target')
    await fs.writeFile(target, '1')
    await fs.utimes(target, old, old)
    const link = 'keys.enc.lock.1111111111111111.stale'
    await fs.symlink(target, path.join(dir, link))

    await withKeyStateLock(dir, () => Promise.resolve())

    const names = await fs.readdir(dir)
    for (const name of staleNames) expect(names).not.toContain(name)
    for (const name of [...keptNames, fresh, link, 'target']) expect(names).toContain(name)
  })
})

describe('review of #480 (second round)', () => {
  it('tombstones the marker just created when it adopts an earlier one', async () => {
    const other = freshMarker()
    let reads = 0
    let links = 0
    let first: string | undefined
    let second: string | undefined
    lockHook.hook = async (action) => {
      if (action === 'link') {
        links++
        // The other writer releases before our second create.
        if (links === 2) await fs.rm(lockPath, { force: true })
        return
      }
      if (action !== 'read') return
      reads++
      if (reads === 1) {
        // Right after our first create: a taker moves it aside and another
        // writer creates the lock.
        first = readFileSync(lockPath, 'utf8')
        writeFileSync(lockPath, other)
      } else if (reads === 2 && first !== undefined) {
        // Right after our second create: a second taker moves it aside, and
        // the first taker's restore of our first lock lands.
        second = readFileSync(lockPath, 'utf8')
        writeFileSync(lockPath, first)
      }
    }
    let held: string | undefined
    await withKeyStateLock(
      dir,
      async () => {
        held = await fs.readFile(lockPath, 'utf8')
      },
      300,
    )
    lockHook.hook = undefined
    expect(held).toBe(first)
    expect(second).toMatch(/^\d+-[0-9a-f]{32}$/)
    expect(second).not.toBe(first)
    const tombstone = `${lockPath}.${nonceOf(second ?? '')}.gone`
    expect((await fs.stat(tombstone)).isFile()).toBe(true)

    // The second taker's late put-back is reclaimed at once.
    await fs.writeFile(lockPath, second ?? '')
    let ran = false
    await withKeyStateLock(
      dir,
      () => {
        ran = true
        return Promise.resolve()
      },
      300,
    )
    expect(ran).toBe(true)
  })

  it('tombstones the marker in progress when creating or confirming it throws', async () => {
    let links = 0
    let ours: string | undefined
    lockHook.hook = async (action) => {
      if (action === 'linked' && ours === undefined) {
        // A mistaken taker moves our new lock aside...
        ours = readFileSync(lockPath, 'utf8')
        await fs.rm(lockPath)
      } else if (action === 'link' && ++links === 2) {
        // ...and re-creating it fails for a reason other than contention.
        throw Object.assign(new Error('simulated link failure'), { code: 'EIO' })
      } else if (action === 'open') {
        throw Object.assign(new Error('simulated create failure'), { code: 'EIO' })
      }
    }
    const error: unknown = await withKeyStateLock(dir, () => Promise.resolve(), 300).catch(
      (err: unknown) => err,
    )
    lockHook.hook = undefined
    expect(error).toBeInstanceOf(FilesystemError)
    expect(ours).toMatch(/^\d+-[0-9a-f]{32}$/)
    // A taker may still put it back; the tombstone lets the next writer
    // reclaim it at once.
    const tombstone = `${lockPath}.${nonceOf(ours ?? '')}.gone`
    expect((await fs.stat(tombstone)).isFile()).toBe(true)
  })

  it('never takes over a live lock because of other tombstones', async () => {
    const live = freshMarker()
    await fs.writeFile(lockPath, live)
    for (let i = 0; i < 3; i++) {
      await fs.writeFile(`${lockPath}.${nonceOf(freshMarker())}.gone`, '')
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
    expect(ran).toBe(false)
    expect(error).toMatchObject({ permission: 'lock', code: 'EEXIST' })
    expect(await fs.readFile(lockPath, 'utf8')).toBe(live)
  })

  it('sweeps stale lock-creation staging files only', async () => {
    const old = new Date(Date.now() - 120_000)
    const staleNames = ['keys.enc.lock.0123456789abcdef.tmp', 'keys.enc.lock.fedcba9876543210.tmp']
    const keptNames = [
      'keys.enc.lock.1123456789ABCDEF.tmp', // Keep a distinct name on case-insensitive volumes.
      'keys.enc.lock.0123456789abcdef0.tmp',
      'keys.enc.lock.0123456789abcdef.tmpx',
    ]
    for (const name of [...staleNames, ...keptNames]) {
      await fs.writeFile(path.join(dir, name), name === staleNames[1] ? '' : '1')
      await fs.utimes(path.join(dir, name), old, old)
    }
    const fresh = 'keys.enc.lock.00112233445566ff.tmp'
    await fs.writeFile(path.join(dir, fresh), freshMarker())

    await withKeyStateLock(dir, () => Promise.resolve())

    const names = await fs.readdir(dir)
    for (const name of staleNames) expect(names).not.toContain(name)
    for (const name of [...keptNames, fresh]) expect(names).toContain(name)
  })
})

describe('stale lock under many concurrent writers (issue #459)', () => {
  it('never loses an update that reported success (two writers by default)', async () => {
    // A smoke test: the deterministic interleaving tests above are the
    // regression guarantee for each race. Measured against the pre-#459
    // protocol, 24 writers in this shape first lost an update at iteration 5,
    // 41, 50, 54 and 71 in five of six runs (none within 200 in the sixth).
    //
    // The TypeScript library has no OS file lock, so it runs the marker
    // protocol alone and keeps the residual window documented in
    // state-lock.ts: a holder between its fence and its rename can lose an
    // update if a mistaken taker moved its lock aside and a third writer
    // created the lock before the taker put it back. By default this test
    // therefore runs two writers, which cannot hit the residual: with two
    // writers the mistaken taker is the only other writer, and it is busy
    // putting the lock back, so no third writer can acquire in the gap. The
    // default run cannot flake on the residual. It still runs concurrent
    // stale-lock takeover against the real filesystem and checks for lost
    // updates and leftover files, but it rarely provokes races: against the
    // pre-#459 protocol, two writers lost nothing in 300 iterations.
    //
    // Set VAULTKEEPER_LOCK_STRESS_ITERATIONS (for example to 200) to run 24
    // writers for that many iterations as a stress test. There a lost update
    // is possible, rarely, and is that documented residual, not a regression.
    //
    // Random pauses before each lock rename or unlink widen the windows
    // between a waiter's staleness decision and its action, where the race
    // lives.
    lockHook.hook = async (action) => {
      if (action !== 'rename' && action !== 'unlink') return
      await new Promise((resolve) => setTimeout(resolve, Math.random() * 3))
    }
    const counterPath = path.join(dir, 'counter')
    const stressIterations = process.env.VAULTKEEPER_LOCK_STRESS_ITERATIONS
    const iterations = stressIterations === undefined ? 50 : Number(stressIterations)
    const writers = stressIterations === undefined ? 2 : 24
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
      expect(succeeded).toBeGreaterThanOrEqual(1)
      // No lock and no aside file may be left once every writer finished; a
      // phantom lock would block the next writer until it went stale.
      await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
      expect(await asideFiles()).toEqual([])
    }
  }, 600_000)
})
