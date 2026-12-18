/**
 * Tests for the FileBackend signing contract (SigningBackend).
 *
 * Covers key generation, public-key export, backend-side signing, the signing
 * key namespace isolation from secrets, and the not-found / duplicate paths.
 *
 * @see https://csrc.nist.gov/pubs/fips/204/final (ML-DSA)
 */

import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import * as crypto from 'node:crypto'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { FileBackend } from '../../../src/backend/file-backend.js'
import { isSigningBackend } from '../../../src/backend/types.js'
import {
  SigningKeyNotFoundError,
  SigningKeyAlreadyExistsError,
  FilesystemError,
  InvalidKeyMaterialError,
  DecryptionError,
} from '../../../src/errors.js'
import { encryptGcm, readWrapKey } from '../../../src/util/at-rest.js'

/** A contender may need to retry after the first enrollment releases the lock. */
async function enrollWithRetry(
  [firstId, secondId]: readonly [string, string],
  [first, second]: readonly [FileBackend, FileBackend],
): Promise<void> {
  const [left, right] = await Promise.allSettled([
    first.generateSigningKey(firstId, 'ML-DSA-87'),
    second.generateSigningKey(secondId, 'ML-DSA-87'),
  ])
  if (left.status === 'rejected') {
    expect(left.reason).toMatchObject({ code: 'EEXIST', permission: 'lock' })
    await first.generateSigningKey(firstId, 'ML-DSA-87')
  }
  if (right.status === 'rejected') {
    expect(right.reason).toMatchObject({ code: 'EEXIST', permission: 'lock' })
    await second.generateSigningKey(secondId, 'ML-DSA-87')
  }
}

// Simulate a partial write on the signing identity's file, including an implementation
// that writes the final path directly. Writes outside the signing directory remain real.
const diskFull = vi.hoisted(() => ({
  dir: '',
  error: Object.assign(new Error('disk full'), { code: 'ENOSPC' }),
}))

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>()
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>): Promise<fs.FileHandle> => {
      const handle = await actual.open(...args)
      const parent = typeof args[0] === 'string' ? path.dirname(args[0]) : ''
      if (
        diskFull.dir !== '' &&
        (parent === diskFull.dir || path.dirname(parent) === diskFull.dir)
      ) {
        vi.spyOn(handle, 'writeFile').mockImplementation(async () => {
          await handle.write('partial')
          throw diskFull.error
        })
      }
      return handle
    },
    writeFile: async (...args: Parameters<typeof actual.writeFile>): Promise<void> => {
      if (typeof args[0] === 'string' && path.dirname(args[0]) === diskFull.dir) {
        await actual.writeFile(args[0], 'partial', args[2])
        throw diskFull.error
      }
      await actual.writeFile(...args)
    },
  }
})

/** Compute the on-disk encrypted-key path the FileBackend uses for a signing id. */
function signingKeyFile(dir: string, id: string): string {
  const safeId = Buffer.from(id, 'utf8').toString('hex')
  return path.join(dir, 'signing-keys', `${safeId}.pem.enc`)
}

let storageDir: string
let backend: FileBackend

beforeEach(async () => {
  storageDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-signing-')))
  backend = new FileBackend(storageDir)
})

afterEach(async () => {
  diskFull.dir = ''
  await fs.rm(storageDir, { recursive: true, force: true })
})

const ID = 'signing-key:approval'

describe('FileBackend signing contract', () => {
  it('refuses a signing identity while its encrypted private key has a second name', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const publicKey = await backend.getPublicKey(ID)
    const identity = signingKeyFile(storageDir, ID)
    const alias = path.join(storageDir, 'identity-alias')
    await fs.link(identity, alias)
    await expect(backend.getPublicKey(ID)).rejects.toMatchObject({
      name: FilesystemError.name,
      path: identity,
      code: 'EMLINK',
    })
    await fs.unlink(alias)
    await expect(backend.getPublicKey(ID)).resolves.toEqual(publicKey)
  })

  it('is recognized as a signing backend', () => {
    expect(isSigningBackend(backend)).toBe(true)
  })

  it('generateSigningKey + getPublicKey yields a valid SPKI PEM ML-DSA-87 key', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const pub = await backend.getPublicKey(ID)

    expect(pub.algorithm).toBe('ML-DSA-87')
    expect(pub.publicKeyPem).toContain('-----BEGIN PUBLIC KEY-----')
    // kid is base64url(sha384(spki der)) — 64 base64url chars for a 48-byte digest.
    expect(pub.kid).toMatch(/^[A-Za-z0-9_-]{64}$/)
    const key = crypto.createPublicKey(pub.publicKeyPem)
    expect(key.asymmetricKeyType).toBe('ml-dsa-87')
  })

  it('kid is stable across repeated getPublicKey calls', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const a = await backend.getPublicKey(ID)
    const b = await backend.getPublicKey(ID)
    expect(a.kid).toBe(b.kid)
  })

  it('signForKey produces a signature the exported public key verifies', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const pub = await backend.getPublicKey(ID)
    const data = Buffer.from('sign-me', 'utf8')
    const { signature: sig } = await backend.signForKey(ID, pub.kid, pub.algorithm, data)
    const ok = crypto.verify(null, data, crypto.createPublicKey(pub.publicKeyPem), sig)
    expect(ok).toBe(true)
  })

  it('rejects an unsupported algorithm', async () => {
    // Runtime guard for a value the type system would reject at compile time.
    await expect(
      // @ts-expect-error — deliberately passing an unsupported algorithm
      backend.generateSigningKey(ID, 'ES256'),
    ).rejects.toThrow(/ML-DSA-87/)
  })

  it('refuses to overwrite an existing signing key with a typed already-exists error', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const pubBefore = await backend.getPublicKey(ID)
    await expect(backend.generateSigningKey(ID, 'ML-DSA-87')).rejects.toBeInstanceOf(
      SigningKeyAlreadyExistsError,
    )
    await expect(backend.generateSigningKey(ID, 'ML-DSA-87')).rejects.toMatchObject({
      keyName: 'approval',
    })
    // The original key must be untouched (kid unchanged) after the refusal.
    const pubAfter = await backend.getPublicKey(ID)
    expect(pubAfter.kid).toBe(pubBefore.kid)
  })

  it('returns one successful enrollment whose public key survives reopening', async () => {
    async function enroll(writer: FileBackend) {
      await writer.generateSigningKey(ID, 'ML-DSA-87')
      return writer.getPublicKey(ID)
    }

    const [first, second] = await Promise.allSettled([
      enroll(backend),
      enroll(new FileBackend(storageDir)),
    ])
    const [winner, loser] = first.status === 'fulfilled' ? [first, second] : [second, first]
    expect(winner.status).toBe('fulfilled')
    expect(loser.status).toBe('rejected')
    if (winner.status === 'fulfilled' && loser.status === 'rejected') {
      const error: unknown = loser.reason
      if (!(error instanceof SigningKeyAlreadyExistsError)) {
        expect(error).toMatchObject({ code: 'EEXIST', permission: 'lock' })
      }
      await expect(enroll(new FileBackend(storageDir))).rejects.toBeInstanceOf(
        SigningKeyAlreadyExistsError,
      )
      expect(await new FileBackend(storageDir).getPublicKey(ID)).toEqual(winner.value)
    }
  })

  it('leaves the label available for retry after a partial write', async () => {
    diskFull.dir = path.dirname(signingKeyFile(storageDir, ID))
    await expect(backend.generateSigningKey(ID, 'ML-DSA-87')).rejects.toMatchObject({
      name: 'FilesystemError',
      code: 'ENOSPC',
      cause: diskFull.error,
    })
    expect(await fs.readdir(diskFull.dir)).toEqual([])
    diskFull.dir = ''

    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const publicKey = await new FileBackend(storageDir).getPublicKey(ID)
    expect(publicKey.algorithm).toBe('ML-DSA-87')
  })

  it('uses a single wrapping key when different labels are created in a fresh store', async () => {
    const other = new FileBackend(storageDir)
    const otherId = 'signing-key:other'
    await enrollWithRetry([ID, otherId], [backend, other])

    const reopened = new FileBackend(storageDir)
    const [first, second] = await Promise.all([
      reopened.getPublicKey(ID),
      reopened.getPublicKey(otherId),
    ])
    expect(first.kid).not.toBe(second.kid)
  })

  it('does not replace a repaired wrapping key while another enrollment is using it', async () => {
    await fs.writeFile(path.join(storageDir, '.key'), Buffer.alloc(1))
    const other = new FileBackend(storageDir)
    const results = await Promise.allSettled([
      backend.generateSigningKey(ID, 'ML-DSA-87'),
      other.generateSigningKey(ID, 'ML-DSA-87'),
    ])

    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1)
    const reopened = new FileBackend(storageDir)
    expect((await reopened.getPublicKey(ID)).algorithm).toBe('ML-DSA-87')
  })

  it('recovers an interrupted wrapping-key repair and keeps the selected key', async () => {
    const keyPath = path.join(storageDir, '.key')
    const candidatePath = path.join(storageDir, '.k.r')
    const candidate = Buffer.alloc(32, 0x42)
    await fs.writeFile(keyPath, Buffer.alloc(1))
    await fs.writeFile(candidatePath, candidate, { mode: 0o600 })

    // Both enrollments must finish using the candidate selected before the interruption.
    const other = new FileBackend(storageDir)
    const otherId = 'signing-key:other'
    await enrollWithRetry([ID, otherId], [backend, other])

    expect(await fs.readFile(keyPath)).toEqual(candidate)
    await expect(fs.stat(candidatePath)).rejects.toMatchObject({ code: 'ENOENT' })
    const reopened = new FileBackend(storageDir)
    expect(await reopened.getPublicKey(ID)).toEqual(await backend.getPublicKey(ID))
    expect(await reopened.getPublicKey(otherId)).toEqual(await other.getPublicKey(otherId))
  })

  // Parity with the Rust core's open_key_for_write_unless_sealed: the master key
  // seals both secrets and signing identities, so neither kind of write may
  // replace or recreate it while either kind of record exists.
  it.each([
    { key: 'malformed', record: 'secret' },
    { key: 'malformed', record: 'signing' },
    { key: 'missing', record: 'secret' },
    { key: 'missing', record: 'signing' },
  ])(
    'enrollment refuses a $key master key while a $record record exists',
    async ({ key, record }) => {
      const keyPath = path.join(storageDir, '.key')
      if (record === 'secret') {
        await backend.store('existing', 'value')
      } else {
        await backend.generateSigningKey('signing-key:existing', 'ML-DSA-87')
      }
      const original = await fs.readFile(keyPath)
      if (key === 'malformed') {
        await fs.appendFile(keyPath, '\n')
      } else {
        await fs.unlink(keyPath)
      }

      const error: unknown = await backend
        .generateSigningKey(ID, 'ML-DSA-87')
        .catch((err: unknown) => err)
      expect(error).toBeInstanceOf(DecryptionError)
      expect(error).toMatchObject({ path: keyPath })
      expect(error instanceof Error ? error.message : '').toContain('sealed records depend on it')
      if (key === 'malformed') {
        expect(await fs.readFile(keyPath)).toEqual(Buffer.concat([original, Buffer.from('\n')]))
      } else {
        await expect(fs.stat(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })
      }
      await expect(fs.stat(signingKeyFile(storageDir, ID))).rejects.toMatchObject({
        code: 'ENOENT',
      })

      // Restoring the original key recovers every existing record.
      await fs.writeFile(keyPath, original, { mode: 0o600 })
      if (record === 'secret') {
        expect(await backend.retrieve('existing')).toBe('value')
      } else {
        expect((await backend.getPublicKey('signing-key:existing')).algorithm).toBe('ML-DSA-87')
      }
    },
  )

  it('a non-ENOENT probe failure surfaces a typed FilesystemError, never a silent overwrite', async () => {
    // Make the signing-key directory path a regular FILE so that probing for a
    // key underneath it fails with ENOTDIR (a non-ENOENT error) rather than
    // "not found". A transient/permission-style probe failure must be surfaced,
    // not mistaken for "absent" — which could clobber an existing key.
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-file-signing-blocked-'))
    try {
      await fs.writeFile(path.join(dir, 'signing-keys'), 'not a directory', 'utf8')
      const blocked = new FileBackend(dir)
      await expect(blocked.generateSigningKey(ID, 'ML-DSA-87')).rejects.toBeInstanceOf(
        FilesystemError,
      )
    } finally {
      await fs.rm(dir, { recursive: true, force: true })
    }
  })

  it('getPublicKey throws SigningKeyNotFoundError for a missing key', async () => {
    await expect(backend.getPublicKey('signing-key:missing')).rejects.toBeInstanceOf(
      SigningKeyNotFoundError,
    )
    await expect(backend.getPublicKey('signing-key:missing')).rejects.toMatchObject({
      keyName: 'missing',
    })
  })

  it('signForKey throws SigningKeyNotFoundError for a missing key', async () => {
    await expect(
      backend.signForKey('signing-key:missing', 'missing', 'ML-DSA-87', Buffer.from('x')),
    ).rejects.toBeInstanceOf(SigningKeyNotFoundError)
  })

  it('does not recreate a missing wrapping key while reading an enrolled signing key', async () => {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const keyPath = path.join(storageDir, '.key')
    await fs.unlink(keyPath)

    await expect(backend.getPublicKey(ID)).rejects.toBeInstanceOf(DecryptionError)
    await expect(
      backend.signForKey(ID, 'unavailable', 'ML-DSA-87', Buffer.from('payload')),
    ).rejects.toBeInstanceOf(DecryptionError)
    await expect(fs.stat(keyPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  // Corrupt/tampered on-disk key material (decrypts cleanly but is not a valid
  // private key) must surface as a typed VaultError, never a raw Node crypto
  // exception. We simulate it by writing validly-encrypted non-PEM content under
  // the same wrap key the backend uses.
  async function corruptStoredKey(): Promise<void> {
    await backend.generateSigningKey(ID, 'ML-DSA-87')
    const wrapKey = await readWrapKey(path.join(storageDir, '.key'))
    await fs.writeFile(signingKeyFile(storageDir, ID), encryptGcm(wrapKey, 'not a private key'), {
      mode: 0o600,
    })
  }

  it('getPublicKey throws a typed InvalidKeyMaterialError for corrupt stored key material', async () => {
    await corruptStoredKey()
    await expect(backend.getPublicKey(ID)).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })

  it('signForKey throws a typed InvalidKeyMaterialError for corrupt stored key material', async () => {
    await corruptStoredKey()
    await expect(
      backend.signForKey(ID, 'unavailable', 'ML-DSA-87', Buffer.from('payload')),
    ).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })
})

describe('FileBackend signing-key namespace isolation', () => {
  // AC1: signing keys occupy a distinct namespace and cannot be read as secrets.
  it('a signing key is never returned by retrieve/exists/list as a secret', async () => {
    await backend.generateSigningKey('signing-key:iso', 'ML-DSA-87')

    // Neither the bare name nor the namespaced id is a readable secret.
    await expect(backend.retrieve('iso')).rejects.toBeTruthy()
    await expect(backend.retrieve('signing-key:iso')).rejects.toBeTruthy()
    expect(await backend.exists('iso')).toBe(false)
    expect(await backend.exists('signing-key:iso')).toBe(false)
    expect(await backend.list()).not.toContain('signing-key:iso')
    expect(await backend.list()).not.toContain('iso')
  })

  it('a secret and a signing key can share a name without colliding', async () => {
    await backend.store('shared', 'the-secret-value')
    await backend.generateSigningKey('signing-key:shared', 'ML-DSA-87')

    // The secret still reads back as itself; the signing key is untouched.
    expect(await backend.retrieve('shared')).toBe('the-secret-value')
    const pub = await backend.getPublicKey('signing-key:shared')
    expect(pub.algorithm).toBe('ML-DSA-87')
  })
})
