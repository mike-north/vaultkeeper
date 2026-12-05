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
import { constants as fsConstants } from 'node:fs'
import * as crypto from 'node:crypto'
import * as path from 'node:path'
import { toFilesystemError, DecryptionError, FilesystemError } from '../errors.js'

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
  const plaintext = decryptGcmBuffer(key, encoded, path)
  try {
    return plaintext.toString('utf8')
  } finally {
    plaintext.fill(0)
  }
}

/**
 * Authenticate an at-rest envelope without exposing its plaintext.
 *
 * Ownership probes need the authentication decision, not the protected value.
 * Keeping that decision byte-oriented avoids creating an immutable JavaScript
 * string and guarantees every plaintext buffer is cleared before returning.
 *
 * @internal
 */
export function authenticateGcm(key: Buffer, encoded: string, path = ''): boolean {
  let plaintext: Buffer | undefined
  try {
    plaintext = decryptGcmBuffer(key, encoded, path)
    return true
  } catch {
    return false
  } finally {
    plaintext?.fill(0)
  }
}

/** Canonical padded standard base64, as the Rust core's strict decoder accepts. */
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u

/**
 * Whether `encoded` is structurally an `iv:authTag:ciphertext` envelope:
 * three strict base64 parts with a 12-byte IV and a 16-byte tag. Mirrors the
 * Rust core's envelope parser, so both runtimes skip key lookups for the same
 * malformed entries.
 *
 * @internal
 */
export function isGcmEnvelope(encoded: string): boolean {
  const parts = encoded.split(':')
  if (parts.length !== 3 || !parts.every((part) => STRICT_BASE64.test(part))) return false
  const [iv = '', authTag = ''] = parts
  return (
    Buffer.byteLength(iv, 'base64') === GCM_IV_BYTES &&
    Buffer.byteLength(authTag, 'base64') === GCM_TAG_LENGTH_BITS / 8
  )
}

/** Decrypt to zeroizable bytes; callers own and must clear the returned buffer. */
function decryptGcmBuffer(key: Buffer, encoded: string, path: string): Buffer {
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

  const plaintextChunks: Buffer[] = []
  try {
    // Inside the try from createDecipheriv onward: the iv and authTag lengths
    // come from the on-disk envelope, so a truncated/corrupt entry can make
    // createDecipheriv or setAuthTag throw a native RangeError/TypeError —
    // not just decipher.final()'s auth-tag failure.
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_LENGTH_BITS / 8,
    })
    decipher.setAuthTag(authTag)
    // Track unauthenticated plaintext before final() can reject the envelope.
    plaintextChunks.push(decipher.update(ciphertext))
    plaintextChunks.push(decipher.final())
    return Buffer.concat(plaintextChunks)
  } catch (err) {
    // Wrap every native crypto failure so the documented
    // @throws {DecryptionError} contract holds on every path.
    throw new DecryptionError(
      `Failed to decrypt envelope: ${err instanceof Error ? err.message : String(err)}`,
      path,
    )
  } finally {
    for (const chunk of plaintextChunks) {
      chunk.fill(0)
    }
  }
}

/**
 * Signing requires no-replace publication. Ordinary storage can also use sequential filesystems.
 * @internal
 */
export type WrapKeyPublication = 'atomic' | 'sequential-fallback'

/** A rename consumes the stage. Other outcomes leave it to clean up. */
type StagedPublication = 'linked' | 'exists' | 'renamed'

/** Reserve a private sibling on the same filesystem as the destination. */
async function openPrivateStage(
  dest: string,
  resource: string,
): Promise<{ temp: string; file: Awaited<ReturnType<typeof fs.open>> }> {
  const dir = path.dirname(dest)
  for (let attempt = 0; ; attempt++) {
    const regular = attempt === 0
    // Preserve the four-byte budget of .key and .enc at the path limit. The
    // compact name has no dot, so it cannot name a live key, repair or entry.
    const name = regular
      ? `.${crypto.randomBytes(9).toString('base64url')}`
      : crypto.randomBytes(3).toString('base64url')
    const temp = path.join(dir, name)
    try {
      return { temp, file: await fs.open(temp, 'wx', 0o600) }
    } catch (err) {
      if (err instanceof Error && 'code' in err) {
        if (regular && err.code === 'ENAMETOOLONG') continue
        // The compact namespace has fewer names. Retry a collision without
        // touching the other writer's file, while bounding the attempts.
        if (!regular && err.code === 'EEXIST' && attempt < 3) continue
      }
      throw toFilesystemError(err, resource, dest, 'write')
    }
  }
}

/** Give the publisher exclusive ownership of a complete, owner-only sibling file. */
async function withPrivateStage(
  dest: string,
  content: string | Buffer,
  resource: string,
  publish: (temp: string) => Promise<StagedPublication>,
): Promise<StagedPublication> {
  const { temp, file } = await openPrivateStage(dest, resource)
  let result: StagedPublication | undefined
  try {
    try {
      await file.writeFile(content)
      if (process.platform !== 'win32') await file.chmod(0o600)
    } catch (err) {
      await file.close().catch(() => undefined)
      throw err
    }
    await file.close()
    result = await publish(temp)
    return result
  } catch (err) {
    throw toFilesystemError(err, resource, dest, 'write')
  } finally {
    // A rename released the stage path, so it could now belong to another writer.
    if (result !== 'renamed') await fs.unlink(temp).catch(() => undefined)
  }
}

/**
 * Publish a complete private file without replacement. Ordinary wrapping keys
 * may opt into a sequential rename when the filesystem lacks hard links.
 * @internal
 */
export async function writeFileIfAbsent(
  dest: string,
  content: string | Buffer,
  resource: string,
  publication: WrapKeyPublication = 'atomic',
): Promise<boolean> {
  const result = await withPrivateStage(dest, content, resource, async (temp) => {
    try {
      await fs.link(temp, dest)
      return 'linked'
    } catch (err) {
      if (!(err instanceof Error && 'code' in err)) throw err
      if (err.code === 'EEXIST') return 'exists'
      // libuv can report the Windows exFAT link failure as EISDIR.
      const unavailable =
        err.code === 'ENOTSUP' ||
        err.code === 'EOPNOTSUPP' ||
        err.code === 'ENOSYS' ||
        err.code === 'EPERM' ||
        (process.platform === 'win32' && err.code === 'EISDIR')
      if (publication === 'atomic' || !unavailable) throw err
    }

    // An owned sibling can still be renamed when the filesystem refuses to
    // link it with EPERM. Signing requires the hard link's no-replace guarantee.
    try {
      await fs.lstat(dest)
      return 'exists'
    } catch (err) {
      if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) throw err
    }
    await fs.rename(temp, dest)
    return 'renamed'
  })
  return result !== 'exists'
}

/**
 * Replace `dest` with a complete private file by renaming a sibling over it.
 *
 * @remarks
 * The rename replaces whatever directory entry `dest` names, including a
 * symbolic or hard link, instead of writing through it to another file.
 * @internal
 */
export async function replaceFile(
  dest: string,
  content: string | Buffer,
  resource: string,
): Promise<void> {
  await withPrivateStage(dest, content, resource, async (temp) => {
    await fs.rename(temp, dest)
    return 'renamed'
  })
}

/**
 * Open flags that never follow a link at the final path component, and never
 * block on a FIFO planted at the path. Windows has neither flag; there
 * {@link readRegularFile} instead requires the opened handle to be the same
 * file its `lstat` inspected.
 */
const NO_FOLLOW_READ_FLAGS =
  process.platform === 'win32'
    ? fsConstants.O_RDONLY
    : fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK

function notRegularFile(filePath: string, resource: string): FilesystemError {
  return new FilesystemError(
    `Refusing to use ${resource} at ${filePath}: it is not a regular file`,
    filePath,
    'read',
    Object.assign(new Error('Not a regular file'), { code: 'ELOOP' }),
  )
}

/**
 * Read a regular file through one handle, without following a link.
 *
 * @remarks
 * The file is opened with `O_NOFOLLOW` (on Windows, which lacks it, the
 * opened handle must have the identity `lstat` saw before opening) and the
 * opened handle itself is checked to be a regular file before it is read, so
 * a link or special file swapped in at `filePath` is refused (as a
 * {@link FilesystemError} with code `ELOOP`) rather than followed to another
 * file, such as a wrapping key.
 *
 * @returns The file contents, or `undefined` when the file does not exist.
 * @internal
 */
export async function readRegularFile(
  filePath: string,
  resource: string,
): Promise<Buffer | undefined> {
  let handle: Awaited<ReturnType<typeof fs.open>>
  // Windows cannot open without following a link, so the regular file that
  // `lstat` inspected is pinned by identity and the opened handle must match.
  let inspected: { readonly dev: bigint; readonly ino: bigint } | undefined
  try {
    if (process.platform === 'win32') {
      const linkStat = await fs.lstat(filePath, { bigint: true })
      if (!linkStat.isFile()) throw notRegularFile(filePath, resource)
      inspected = { dev: linkStat.dev, ino: linkStat.ino }
    }
    handle = await fs.open(filePath, NO_FOLLOW_READ_FLAGS)
  } catch (err) {
    if (err instanceof FilesystemError) throw err
    if (err instanceof Error && 'code' in err && err.code === 'ENOENT') return undefined
    throw toFilesystemError(err, resource, filePath, 'read')
  }
  try {
    const opened = await handle.stat({ bigint: true })
    if (!opened.isFile()) throw notRegularFile(filePath, resource)
    // A link swapped in after `lstat` opens its target, which has another
    // identity. Without a file identity the swap cannot be ruled out: refuse.
    if (
      inspected !== undefined &&
      (inspected.ino === 0n || opened.ino !== inspected.ino || opened.dev !== inspected.dev)
    ) {
      throw notRegularFile(filePath, resource)
    }
    return await handle.readFile()
  } catch (err) {
    if (err instanceof FilesystemError) throw err
    throw toFilesystemError(err, resource, filePath, 'read')
  } finally {
    await handle.close().catch(() => undefined)
  }
}

/** Reads a key file, returning `undefined` when it does not exist. */
type KeyFileReader = (filePath: string, resource: string) => Promise<Buffer | undefined>

/** Read a key file the way {@link KeyManager} always has: following links. */
async function readFollowingLinks(filePath: string, resource: string): Promise<Buffer | undefined> {
  try {
    return await fs.readFile(filePath)
  } catch (err) {
    if (err instanceof Error && 'code' in err && err.code === 'ENOENT') return undefined
    throw toFilesystemError(err, resource, filePath, 'read')
  }
}

/**
 * Read the 32-byte wrapping key at `keyPath`, generating and persisting a fresh
 * random one (mode `0o600`) when the file does not yet exist **or** holds a
 * value that is not exactly 32 bytes.
 *
 * @remarks
 * Regenerating on a wrong-length key is safe, not data loss: a wrapping key of
 * the wrong length cannot decrypt anything it previously encrypted (the AES-256
 * cipher requires a 32-byte key), so any ciphertext under a corrupt key is
 * already unrecoverable. Without this guard, a truncated/corrupt key file would
 * make {@link encryptGcm} throw "Invalid key length" on every write, wedging the
 * consumer instead of degrading to a fresh key.
 *
 * The caller is responsible for ensuring the parent directory exists. The
 * returned {@link Buffer} holds key material; zero it after use where practical.
 *
 * @param keyPath - Absolute path to the wrapping-key file.
 * @param publication - Whether initial creation or repair requires atomic
 * no-replace publication. Signing must use the atomic mode.
 * @param candidatePath - The selected repair candidate's stable sibling path.
 * The default suffix matches Rust for shared `.keys.wrap` repairs.
 * @param options - `noFollow` reads the key and repair candidate without
 * following a link (see {@link readRegularFile}). The file store sets it,
 * because a writer of its directory could otherwise plant a link that copies
 * another key into its own. The config directory's `.keys.wrap` is still read
 * through links, as Rust reads it.
 * @internal
 */
export async function getOrCreateWrapKey(
  keyPath: string,
  publication: WrapKeyPublication = 'sequential-fallback',
  candidatePath = `${keyPath}.r`,
  options: { readonly noFollow?: boolean } = {},
): Promise<Buffer> {
  const read = options.noFollow === true ? readRegularFile : readFollowingLinks
  const existing = await read(keyPath, 'wrapping key file')

  if (existing?.byteLength === GCM_KEY_BYTES) return existing
  if (existing !== undefined) {
    existing.fill(0)
    return repairWrapKey(keyPath, candidatePath, publication, read)
  }

  const key = crypto.randomBytes(GCM_KEY_BYTES)
  let published = false
  try {
    published = await writeFileIfAbsent(keyPath, key, 'wrapping key file', publication)
    if (published) return key
  } finally {
    if (!published) key.fill(0)
  }

  return readValidWrapKey(keyPath, read)
}

async function readValidWrapKey(keyPath: string, read: KeyFileReader): Promise<Buffer> {
  const key = await read(keyPath, 'wrapping key file')
  if (key === undefined) {
    throw toFilesystemError(
      Object.assign(new Error('No such file'), { code: 'ENOENT' }),
      'wrapping key file',
      keyPath,
      'read',
    )
  }
  if (key.byteLength === GCM_KEY_BYTES) return key
  key.fill(0)
  throw new DecryptionError('Invalid wrapping key length', keyPath)
}

/** Resume any published repair so every writer uses the same selected key. */
async function repairWrapKey(
  keyPath: string,
  candidatePath: string,
  publication: WrapKeyPublication,
  read: KeyFileReader,
): Promise<Buffer> {
  let candidate: Buffer = crypto.randomBytes(GCM_KEY_BYTES)
  let returnCandidate = false
  try {
    if (!(await writeFileIfAbsent(candidatePath, candidate, 'wrapping key repair', publication))) {
      candidate.fill(0)
      try {
        candidate = await readValidWrapKey(candidatePath, read)
      } catch (err) {
        // The selected candidate can disappear after a peer installs it.
        if (err instanceof FilesystemError && err.code === 'ENOENT') {
          return await readValidWrapKey(keyPath, read)
        }
        throw err
      }
    }

    let active: Buffer
    try {
      active = await readValidWrapKey(keyPath, read)
    } catch (err) {
      if (!(err instanceof DecryptionError)) throw err
      await installWrapKeyRepair(keyPath, candidate)
      active = candidate
    }
    // Only remove the shared candidate once a complete active key is available.
    await fs.unlink(candidatePath).catch(() => undefined)
    returnCandidate = active === candidate
    return active
  } finally {
    if (!returnCandidate) candidate.fill(0)
  }
}

/** Install a private copy of the selected key so a delayed writer cannot rename a reused candidate path. */
async function installWrapKeyRepair(keyPath: string, candidate: Buffer): Promise<void> {
  await withPrivateStage(keyPath, candidate, 'wrapping key repair', async (temp) => {
    await fs.rename(temp, keyPath)
    return 'renamed'
  })
}
