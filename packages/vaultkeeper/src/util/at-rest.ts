/**
 * Shared AES-256-GCM helpers for encrypting data at rest under a locally
 * stored wrapping key.
 *
 * @remarks
 * These primitives back both the encrypted {@link FileBackend} secret store and
 * the persisted {@link KeyManager} key material. Keeping a single implementation
 * ensures every at-rest write in the codebase uses the same authenticated
 * cipher (AES-256-GCM, never AES-CBC) and the same on-disk envelope, rather than
 * re-deriving crypto per consumer.
 *
 * Envelope format (all parts base64, colon-separated):
 *   `<iv>:<authTag>:<ciphertext>`
 *
 * @internal
 */

import * as fs from 'node:fs/promises'
import * as crypto from 'node:crypto'
import * as path from 'node:path'
import { toFilesystemError, DecryptionError } from '../errors.js'

import { hasErrorCode, publishFile, settleExistingFile } from './publish-file.js'

const GCM_IV_BYTES = 12
const GCM_KEY_BYTES = 32
const GCM_TAG_LENGTH_BITS = 128

/**
 * Encrypt `plaintext` with AES-256-GCM under `key`, returning the
 * `iv:authTag:ciphertext` envelope described in the module docs.
 *
 * @param key - 32-byte AES-256 wrapping key.
 * @param plaintext - UTF-8 string to encrypt.
 * @internal
 */
export function encryptGcm(key: Buffer, plaintext: string): string {
  const iv = crypto.randomBytes(GCM_IV_BYTES)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
    authTagLength: GCM_TAG_LENGTH_BITS / 8,
  })
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const authTag = cipher.getAuthTag()
  return [iv.toString('base64'), authTag.toString('base64'), encrypted.toString('base64')].join(':')
}

/**
 * Decrypt an `iv:authTag:ciphertext` envelope produced by {@link encryptGcm}.
 *
 * @param key - The same 32-byte AES-256 wrapping key used to encrypt.
 * @param encoded - The colon-separated envelope.
 * @param path - The path of the encrypted entry being decrypted, for
 * attribution on a thrown {@link DecryptionError}. Callers that don't yet
 * have a path (e.g. an in-memory envelope) may omit it.
 * @returns The decrypted UTF-8 plaintext.
 * @throws {DecryptionError} If the envelope is malformed or authentication fails.
 * @internal
 */
export function decryptGcm(key: Buffer, encoded: string, path = ''): string {
  const parts = encoded.split(':')
  if (parts.length !== 3) {
    throw new DecryptionError('Invalid encrypted envelope: expected iv:authTag:ciphertext', path)
  }
  const [ivB64, authTagB64, ciphertextB64] = parts
  if (ivB64 === undefined || authTagB64 === undefined || ciphertextB64 === undefined) {
    throw new DecryptionError('Invalid encrypted envelope: missing part', path)
  }
  const iv = Buffer.from(ivB64, 'base64')
  const authTag = Buffer.from(authTagB64, 'base64')
  const ciphertext = Buffer.from(ciphertextB64, 'base64')

  try {
    // Inside the try from createDecipheriv onward: the iv and authTag lengths
    // come from the on-disk envelope, so a truncated/corrupt entry can make
    // createDecipheriv or setAuthTag throw a native RangeError/TypeError —
    // not just decipher.final()'s auth-tag failure.
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_LENGTH_BITS / 8,
    })
    decipher.setAuthTag(authTag)
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return decrypted.toString('utf8')
  } catch (err) {
    // Wrap every native crypto failure so the documented
    // @throws {DecryptionError} contract holds on every path.
    throw new DecryptionError(
      `Failed to decrypt envelope: ${err instanceof Error ? err.message : String(err)}`,
      path,
    )
  }
}

/** Read an existing key without creating a replacement. */
export async function readWrapKey(keyPath: string): Promise<Buffer> {
  const key = await readKeyIfPresent(keyPath)
  if (key === undefined) throw new DecryptionError('Missing key material', keyPath)
  return key
}

async function readKeyIfPresent(keyPath: string): Promise<Buffer | undefined> {
  let key: Buffer
  try {
    key = await fs.readFile(keyPath)
  } catch (err) {
    if (hasErrorCode(err, 'ENOENT')) return undefined
    throw toFilesystemError(err, 'wrapping key file', keyPath, 'read')
  }
  if (key.byteLength === GCM_KEY_BYTES) return key
  key.fill(0)
  throw new DecryptionError('Invalid key material: expected 32 bytes', keyPath)
}

/**
 * Read a key a writer is about to seal under. A present key may be a linker's
 * file that a pending rename-fallback writer will replace, so it is confirmed
 * once `.vkl` settles before anything is sealed under it.
 */
async function readKeyForWrite(keyPath: string): Promise<Buffer | undefined> {
  const key = await readKeyIfPresent(keyPath)
  if (key === undefined) return undefined
  return settleExistingFile(
    keyPath,
    key,
    () => readKeyIfPresent(keyPath),
    (stale) => stale?.fill(0),
  )
}

/** Enrollment requires a no-replace publisher with hard-link support. @internal */
export type WrapKeyPublication = 'ordinary' | 'atomic'

/** Publish a fresh key, or adopt the one a concurrent creator published first. */
async function createWrapKey(keyPath: string, mode: WrapKeyPublication): Promise<Buffer> {
  const candidate = crypto.randomBytes(GCM_KEY_BYTES)
  try {
    if (await publishFile(keyPath, candidate, 'wrapping key file', mode))
      return Buffer.from(candidate)
  } finally {
    candidate.fill(0)
  }
  return readWrapKey(keyPath)
}

/** Where the sealed records that depend on a key live. @internal */
export interface SealedRecords {
  /** Individual records sealed under the key. */
  readonly files?: readonly string[]
  /** Directories whose `*.enc` entries are sealed under the key. */
  readonly dirs?: readonly string[]
}

/** Every location named for abandonment: each file, and `*.enc` in each directory. */
function sealedLocations(sealed: SealedRecords): string {
  return [
    ...(sealed.files ?? []),
    ...(sealed.dirs ?? []).map((dir) => path.join(dir, '*.enc')),
  ].join(', ')
}

/**
 * Name one existing record, or `undefined` when nothing depends on the key yet.
 * A location that cannot be inspected may hold records, so it counts as one.
 */
async function firstSealedRecord(sealed: SealedRecords): Promise<string | undefined> {
  for (const file of sealed.files ?? []) {
    try {
      await fs.lstat(file)
      return file
    } catch (error) {
      if (!hasErrorCode(error, 'ENOENT'))
        return `${file} (could not be inspected: ${String(error)})`
    }
  }
  for (const dir of sealed.dirs ?? []) {
    let names: string[]
    try {
      names = await fs.readdir(dir)
    } catch (error) {
      if (hasErrorCode(error, 'ENOENT')) continue
      return `${dir} (could not be listed: ${String(error)})`
    }
    const record = names.find((name) => name.endsWith('.enc'))
    if (record !== undefined) return path.join(dir, record)
  }
  return undefined
}

/**
 * Open a key for a write, creating or repairing it only while no sealed
 * record depends on it. Replacing a malformed key, or creating a fresh one in
 * place of a missing key, under an existing record would make that record
 * permanently undecryptable, so both cases fail closed with a typed
 * {@link DecryptionError}. Mirrors the Rust core's
 * `open_key_for_write_unless_sealed`.
 *
 * @internal
 */
export async function openWrapKeyUnlessSealed(
  keyPath: string,
  mode: WrapKeyPublication,
  repairPath: string,
  sealed: SealedRecords,
): Promise<Buffer> {
  let reason: string
  let malformed: boolean
  try {
    const existing = await readKeyForWrite(keyPath)
    if (existing !== undefined) return existing
    reason = 'Missing key material'
    malformed = false
  } catch (error) {
    if (!(error instanceof DecryptionError)) throw error
    reason = error.message
    malformed = true
  }
  const record = await firstSealedRecord(sealed)
  if (record === undefined) {
    return malformed ? repairWrapKey(keyPath, repairPath, mode) : createWrapKey(keyPath, mode)
  }
  // A concurrent writer may have created or repaired the key, then sealed its
  // first record under it, since the read above.
  const raced = await readKeyForWrite(keyPath).catch((error: unknown) => {
    // A malformed key still refuses below; a lock or filesystem error must
    // not turn into advice to delete records when the key may exist.
    if (error instanceof DecryptionError) return undefined
    throw error
  })
  if (raced !== undefined) return raced
  throw new DecryptionError(
    `${reason}. Refusing to ${malformed ? 'replace it' : 'create a new key'} because sealed ` +
      `records depend on it (for example ${record}); restore the original key file from a backup, ` +
      `or, to abandon them, delete the records sealed under it (${sealedLocations(sealed)}; ` +
      'they cannot be decrypted without this key)',
    keyPath,
  )
}

/** All repairers install the same complete candidate, including after interruption. */
async function repairWrapKey(
  keyPath: string,
  repairPath: string,
  mode: WrapKeyPublication,
): Promise<Buffer> {
  let candidate: Buffer = crypto.randomBytes(GCM_KEY_BYTES)
  try {
    if (!(await publishFile(repairPath, candidate, 'wrapping key repair', mode))) {
      candidate.fill(0)
      try {
        const selected = await readKeyIfPresent(repairPath)
        if (selected === undefined) return await readWrapKey(keyPath)
        candidate = selected
      } catch (error) {
        if (error instanceof DecryptionError) return await readWrapKey(keyPath)
        throw error
      }
    }

    let active: Buffer
    try {
      active = await readWrapKey(keyPath)
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      await publishFile(keyPath, candidate, 'wrapping key repair', 'replace')
      active = Buffer.from(candidate)
    }
    // Publish the active key before releasing the candidate selected by peers.
    await fs.unlink(repairPath).catch(() => undefined)
    return active
  } finally {
    candidate.fill(0)
  }
}
