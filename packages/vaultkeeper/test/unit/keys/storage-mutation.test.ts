/**
 * Locked read-modify-write of an existing key store (issue #382).
 *
 * `mutateKeyManager` must start from `keys.enc` as it is once the
 * `keys.enc.lock` lock is held — never from the caller's in-memory copy — so a
 * vault opened before another writer revoked or rotated a key cannot write the
 * revoked key back, and must carry the Rust core's lease-revocation metadata
 * forward byte-for-byte.
 */
import { writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { DecryptionError, FilesystemError, RotationInProgressError } from '../../../src/errors.js'
import { createToken, decryptToken } from '../../../src/jwe/token.js'
import { KeyManager } from '../../../src/keys/manager.js'
import {
  initializeKeyState,
  loadKeyState,
  mutateKeyManager,
  saveKeyState,
} from '../../../src/keys/storage.js'
import { isStaleLock, withKeyStateLock } from '../../../src/keys/state-lock.js'
import { decryptGcm, encryptGcm } from '../../../src/util/at-rest.js'
import type { KeyMaterial } from '../../../src/keys/types.js'
import type { VaultClaims } from '../../../src/types.js'

let dir: string

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-keymutate-'))
})

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true })
})

/** Open a manager the way `VaultKeeper.init` does for a persisted store. */
async function openManager(): Promise<KeyManager> {
  const manager = new KeyManager(false)
  const loaded = await loadKeyState(dir)
  if (loaded !== undefined) {
    manager.hydrate(loaded)
    return manager
  }
  await manager.init()
  manager.hydrate(await initializeKeyState(dir, manager.snapshot()))
  return manager
}

async function readPlaintext(): Promise<string> {
  const wrap = await fs.readFile(path.join(dir, '.keys.wrap'))
  try {
    return decryptGcm(wrap, await fs.readFile(path.join(dir, 'keys.enc'), 'utf8'))
  } finally {
    wrap.fill(0)
  }
}

async function writePlaintext(json: string): Promise<void> {
  const wrap = await fs.readFile(path.join(dir, '.keys.wrap'))
  try {
    await fs.writeFile(path.join(dir, 'keys.enc'), encryptGcm(wrap, json), { mode: 0o600 })
  } finally {
    wrap.fill(0)
  }
}

function makeKey(id: string, byte: number): KeyMaterial {
  return { id, key: new Uint8Array(32).fill(byte), createdAt: new Date() }
}

describe('saveKeyState is create-only', () => {
  it('refuses to replace an existing store with a stale snapshot', async () => {
    const stale = { current: makeKey('k-stale', 0x11) }
    await saveKeyState(dir, stale)
    const before = await fs.readFile(path.join(dir, 'keys.enc'))

    const error: unknown = await saveKeyState(dir, { current: makeKey('k-other', 0x22) }).catch(
      (err: unknown) => err,
    )
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error).toMatchObject({ permission: 'write', code: 'EEXIST' })
    expect(await fs.readFile(path.join(dir, 'keys.enc'))).toEqual(before)
  })
})

describe('mutateKeyManager', () => {
  it('rotates from the on-disk key, so a stale instance cannot restore a revoked key', async () => {
    const stale = await openManager()
    const operator = await openManager()
    const revokedId = stale.getCurrentKey().id

    await mutateKeyManager(dir, operator, (manager) => {
      manager.revokeKey()
    })
    const replacementId = operator.getCurrentKey().id
    expect(replacementId).not.toBe(revokedId)

    await mutateKeyManager(dir, stale, (manager) => {
      manager.rotateKey(60_000)
    })
    const persisted = await loadKeyState(dir)
    expect(persisted?.previous?.id).toBe(replacementId)
    expect(persisted?.current.id).not.toBe(revokedId)
    expect(stale.findKeyById(revokedId)).toBeUndefined()
    expect(stale.getCurrentKey().id).toBe(persisted?.current.id)
  })

  it('sees a rotation another writer already made and writes nothing', async () => {
    const first = await openManager()
    const second = await openManager()
    await mutateKeyManager(dir, first, (manager) => {
      manager.rotateKey(60_000)
    })
    const before = await fs.readFile(path.join(dir, 'keys.enc'))
    await expect(
      mutateKeyManager(dir, second, (manager) => {
        manager.rotateKey(60_000)
      }),
    ).rejects.toBeInstanceOf(RotationInProgressError)
    expect(await fs.readFile(path.join(dir, 'keys.enc'))).toEqual(before)
    await expect(fs.stat(path.join(dir, 'keys.enc.lock'))).rejects.toMatchObject({
      code: 'ENOENT',
    })
  })

  it('carries Rust lease metadata forward exactly and advances revStateGen', async () => {
    const manager = await openManager()
    const metadata =
      '"jti":[{"jti":"brace } and comma ,","exp":18446744073709551615}],' +
      '"keyGenerations":{"signer":18446744073709551615}'
    const original = await readPlaintext()
    await writePlaintext(`${original.slice(0, -1)},"revStateGen":18446744073709551614,${metadata}}`)

    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.rotateKey(60_000)
    })
    const rotated = await readPlaintext()
    expect(rotated).toContain(metadata)
    expect(rotated).toContain('"revStateGen":18446744073709551615')

    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    const saturated = await readPlaintext()
    expect(saturated).toContain(metadata)
    expect(saturated).toContain('"revStateGen":18446744073709551615')
  })

  it('adds revStateGen to a store that has none yet', async () => {
    const manager = await openManager()
    expect(await readPlaintext()).not.toContain('revStateGen')
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    expect(await readPlaintext()).toContain('"revStateGen":1')
  })

  it('fails closed on a corrupt store and leaves it untouched', async () => {
    const manager = await openManager()
    const statePath = path.join(dir, 'keys.enc')
    await fs.writeFile(statePath, 'not-an-envelope')
    await expect(
      mutateKeyManager(dir, manager, (fresh) => {
        fresh.revokeKey()
      }),
    ).rejects.toBeInstanceOf(DecryptionError)
    expect(await fs.readFile(statePath, 'utf8')).toBe('not-an-envelope')
  })

  it('waits while another writer holds a fresh lock', async () => {
    const manager = await openManager()
    const lockPath = path.join(dir, 'keys.enc.lock')
    await fs.writeFile(lockPath, String(Date.now()))
    let settled = false
    const update = mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    }).finally(() => {
      settled = true
    })
    await new Promise((resolve) => setTimeout(resolve, 150))
    expect(settled).toBe(false)
    await fs.unlink(lockPath)
    await update
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('takes over a lock abandoned by a crashed writer', async () => {
    const manager = await openManager()
    const lockPath = path.join(dir, 'keys.enc.lock')
    // An epoch-0 marker is always older than the 30s stale threshold.
    await fs.writeFile(lockPath, '0')
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('does not take over a fresh lock whose marker it does not recognise', async () => {
    const lockPath = path.join(dir, 'keys.enc.lock')
    await fs.writeFile(lockPath, 'not-a-timestamp')
    let ran = false
    const error: unknown = await withKeyStateLock(
      dir,
      () => {
        ran = true
        return Promise.resolve()
      },
      200,
    ).catch((err: unknown) => err)
    expect(ran).toBe(false)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error).toMatchObject({ permission: 'lock', code: 'EEXIST' })
    const message = error instanceof Error ? error.message : ''
    expect(message).toContain('do not delete it by hand')
    expect(await fs.readFile(lockPath, 'utf8')).toBe('not-a-timestamp')
  })

  it.each([
    ['empty', ''],
    ['non-numeric', 'not-a-timestamp'],
  ])('takes over an abandoned lock with an %s marker once the file is stale', async (_, marker) => {
    // A writer killed between creating the lock and writing its marker.
    const manager = await openManager()
    const lockPath = path.join(dir, 'keys.enc.lock')
    await fs.writeFile(lockPath, marker)
    const old = new Date(Date.now() - 120_000)
    await fs.utimes(lockPath, old, old)
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('takes over a lock whose marker is far in the future (clock stepped back)', async () => {
    const manager = await openManager()
    const lockPath = path.join(dir, 'keys.enc.lock')
    await fs.writeFile(lockPath, String(Date.now() + 3_600_000))
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    await expect(fs.stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('judges staleness on both sides of the threshold', () => {
    const now = 10_000_000
    expect(isStaleLock(String(now - 1_000), undefined, now)).toBe(false)
    expect(isStaleLock(String(now + 1_000), undefined, now)).toBe(false)
    expect(isStaleLock(String(now - 30_001), undefined, now)).toBe(true)
    expect(isStaleLock(String(now + 30_001), undefined, now)).toBe(true)
    expect(isStaleLock('', undefined, now)).toBe(false)
    expect(isStaleLock('', now - 1_000, now)).toBe(false)
    expect(isStaleLock('', now - 30_001, now)).toBe(true)
    expect(isStaleLock('', now + 3_600_000, now)).toBe(true)
  })

  it('publishes the lock with its marker and leaves no temp file behind', async () => {
    const lockPath = path.join(dir, 'keys.enc.lock')
    await withKeyStateLock(dir, async () => {
      expect(await fs.readFile(lockPath, 'utf8')).toMatch(/^\d+-[0-9a-f]{32}$/)
      if (process.platform !== 'win32') expect((await fs.stat(lockPath)).mode & 0o777).toBe(0o600)
      expect((await fs.readdir(dir)).filter((name) => name.startsWith('keys.enc.lock'))).toEqual([
        'keys.enc.lock',
      ])
    })
    expect(await fs.readdir(dir)).toEqual([])
  })

  it('writes nothing when its lock was taken over mid-update', async () => {
    const manager = await openManager()
    const lockPath = path.join(dir, 'keys.enc.lock')
    const before = await fs.readFile(path.join(dir, 'keys.enc'))
    const error: unknown = await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
      // Another writer reclaimed this lock as stale and now holds it.
      writeFileSync(lockPath, '99999999999999')
    }).catch((err: unknown) => err)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error).toMatchObject({ permission: 'lock' })
    expect(error instanceof Error ? error.message : '').toContain('taken over')
    expect(await fs.readFile(path.join(dir, 'keys.enc'))).toEqual(before)
    expect(await fs.readFile(lockPath, 'utf8')).toBe('99999999999999')
  })

  it('writes nothing when keys.enc changed after it was read under the lock', async () => {
    const manager = await openManager()
    const statePath = path.join(dir, 'keys.enc')
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
    })
    const other = await fs.readFile(statePath)
    const error: unknown = await mutateKeyManager(dir, manager, (fresh) => {
      fresh.revokeKey()
      // A second writer admitted by the takeover race published first.
      writeFileSync(statePath, `${other.toString('utf8')} `)
    }).catch((err: unknown) => err)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error).toMatchObject({ permission: 'lock' })
    expect(error instanceof Error ? error.message : '').toContain('changed')
    expect((await fs.readFile(statePath, 'utf8')).trimEnd()).toBe(other.toString('utf8'))
  })

  it('leaves a lock that another writer took over in place on release', async () => {
    const lockPath = path.join(dir, 'keys.enc.lock')
    await withKeyStateLock(dir, async () => {
      // Another writer reclaimed this lock as stale and now holds it.
      await fs.writeFile(lockPath, '99999999999999')
    })
    expect(await fs.readFile(lockPath, 'utf8')).toBe('99999999999999')
  })

  it('reports a release failure after a saved update', async () => {
    const lockPath = path.join(dir, 'keys.enc.lock')
    const error: unknown = await withKeyStateLock(dir, async () => {
      // Make the lock undeletable by replacing it with a non-empty directory
      // that carries the same name — reading it as a marker then fails.
      await fs.rm(lockPath)
      await fs.mkdir(path.join(lockPath, 'child'), { recursive: true })
    }).catch((err: unknown) => err)
    expect(error).toBeInstanceOf(FilesystemError)
    const message = error instanceof Error ? error.message : ''
    expect(message).toContain('was saved')
  })

  it('wipes displaced key material without interrupting an in-flight token operation', async () => {
    const manager = await openManager()
    const original = manager.getCurrentKey()
    const claims = {
      jti: 'test',
      exp: 2000000000,
      iat: 1,
      sub: 'test',
      exe: 'dev',
      use: null,
      tid: 1,
      ref: 'test',
    } satisfies VaultClaims
    const token = createToken(original.key, claims, { kid: original.id })
    await mutateKeyManager(dir, manager, (fresh) => {
      fresh.rotateKey(60_000)
    })
    expect([...original.key]).toEqual(new Array<number>(32).fill(0))
    const previous = manager.getPreviousKey()
    expect(previous?.id).toBe(original.id)
    expect(await decryptToken(previous?.key ?? new Uint8Array(32), await token)).toEqual(claims)
  })
})

// Issue #383: the fencing re-read under the lock uses the same non-blocking,
// regular-file-only read as the load, so a FIFO swapped in for keys.enc
// cannot hang a writer that holds the key-state lock.
describe.skipIf(process.platform === 'win32')('fencing re-read of keys.enc', () => {
  it('refuses to publish over a FIFO swapped in during the update', async () => {
    const { execFileSync } = await import('node:child_process')
    const live = await openManager()
    const statePath = path.join(dir, 'keys.enc')
    const error: unknown = await mutateKeyManager(dir, live, (manager) => {
      writeFileSync(`${statePath}.moved`, '')
      execFileSync('mv', [statePath, `${statePath}.moved`])
      execFileSync('mkfifo', [statePath])
      manager.revokeKey()
    }).catch((err: unknown) => err)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error instanceof Error ? error.message : '').toMatch(/changed while this update/)
    expect((await fs.lstat(statePath)).isFIFO()).toBe(true)
  })
})
