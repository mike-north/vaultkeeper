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
import { decodeSecret } from './decode-secret.js'

import { decodeKeyFile, encodeKeyFile } from './key-unlock.js'
import {
  afterPublicationSettles,
  hasErrorCode,
  publishFile,
  publishKeyFile,
  settleExistingFile,
} from './publish-file.js'

const GCM_IV_BYTES = 12
const GCM_KEY_BYTES = 32
const GCM_TAG_LENGTH_BITS = 128

/** A key file is 32 bytes; anything past this is refused without being read. */
const MAX_KEY_FILE_BYTES = 1024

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
    return decodeSecret(plaintext, path)
  } finally {
    plaintext.fill(0)
  }
}

/**
 * Prefix of a current-format entry envelope: `v2:iv:authTag:ciphertext`. The
 * envelope is bound to the entry it belongs to by feeding the entry id to the
 * cipher as associated data, so an entry moved or copied under another name
 * no longer opens. Mirrors `vaultkeeper-store-format`.
 */
const ENTRY_V2_PREFIX = 'v2'
const ENTRY_V2_AAD_DOMAIN = 'vaultkeeper:file-entry:v2\0'

function entryAad(id: string): Buffer {
  return Buffer.concat([Buffer.from(ENTRY_V2_AAD_DOMAIN, 'utf8'), Buffer.from(id, 'utf8')])
}

/**
 * Encrypt a stored secret as a current-format (`v2`) entry bound to `id`.
 *
 * @param key - 32-byte AES-256 store key.
 * @param id - The entry id the envelope is bound to.
 * @param plaintext - UTF-8 string to encrypt.
 * @internal
 */
export function encryptEntry(key: Buffer, id: string, plaintext: string): string {
  const iv = crypto.randomBytes(GCM_IV_BYTES)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
    authTagLength: GCM_TAG_LENGTH_BITS / 8,
  })
  cipher.setAAD(entryAad(id))
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const authTag = cipher.getAuthTag()
  return [
    ENTRY_V2_PREFIX,
    iv.toString('base64'),
    authTag.toString('base64'),
    encrypted.toString('base64'),
  ].join(':')
}

/**
 * Decrypt a current-format entry for `id`. An entry in an older format is
 * refused with an instruction to migrate the store.
 *
 * @throws {DecryptionError} If the envelope is malformed, older, bound to a
 * different id, or fails authentication.
 * @internal
 */
export function decryptEntry(key: Buffer, id: string, encoded: string, path = ''): string {
  if (!encoded.startsWith(`${ENTRY_V2_PREFIX}:`)) {
    throw new DecryptionError(
      'The secret is stored in an older file store format. Run `vaultkeeper migrate --offline` before reading it',
      path,
    )
  }
  const plaintext = decryptGcmBuffer(key, encoded, path, id)
  try {
    return decodeSecret(plaintext, path)
  } finally {
    plaintext.fill(0)
  }
}

/**
 * The entry id a file store entry path belongs to: the hex stem of its file
 * name, decoded. An unparseable name yields `undefined`, so no id-bound entry
 * is proven under it.
 *
 * @internal
 */
export function entryIdFromPath(entryPath: string): string | undefined {
  const base = entryPath.split(/[\\/]/u).pop() ?? ''
  const stem = base.split('.')[0] ?? ''
  if (stem.length === 0 || stem.length % 2 !== 0 || !/^[0-9a-f]+$/iu.test(stem)) return undefined
  return Buffer.from(stem, 'hex').toString('utf8')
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
export function authenticateGcm(
  key: Buffer,
  encoded: string,
  path = '',
  entryId?: string,
): boolean {
  let plaintext: Buffer | undefined
  try {
    plaintext = decryptGcmBuffer(key, encoded, path, entryId)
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
  if (parts.length === 4 && parts[0] === ENTRY_V2_PREFIX) parts.shift()
  if (parts.length !== 3 || !parts.every((part) => STRICT_BASE64.test(part))) return false
  const [iv = '', authTag = ''] = parts
  return (
    Buffer.byteLength(iv, 'base64') === GCM_IV_BYTES &&
    Buffer.byteLength(authTag, 'base64') === GCM_TAG_LENGTH_BITS / 8
  )
}

/**
 * Whether {@link decryptGcm} could authenticate `encoded` under some key:
 * three colon-separated parts whose lenient base64 decoding (the decoder
 * {@link decryptGcm} uses, which tolerates a trailing newline or missing
 * padding) yields a non-empty IV and a 16-byte tag. Broader than
 * {@link isGcmEnvelope}, so a key-dependency scan never skips a record this
 * runtime can still decrypt.
 *
 * @internal
 */
export function mayDecryptAsGcmEnvelope(encoded: string): boolean {
  const parts = encoded.split(':')
  if (parts.length === 4 && parts[0] === ENTRY_V2_PREFIX) parts.shift()
  if (parts.length !== 3) return false
  const [iv = '', authTag = ''] = parts
  return (
    Buffer.from(iv, 'base64').byteLength > 0 &&
    Buffer.from(authTag, 'base64').byteLength === GCM_TAG_LENGTH_BITS / 8
  )
}

/** Decrypt to zeroizable bytes; callers own and must clear the returned buffer. */
function decryptGcmBuffer(key: Buffer, encoded: string, path: string, entryId?: string): Buffer {
  const parts = encoded.split(':')
  let aad: Buffer | undefined
  if (parts[0] === ENTRY_V2_PREFIX) {
    if (parts.length !== 4 || Buffer.from(parts[1] ?? '', 'base64').byteLength !== GCM_IV_BYTES) {
      throw new DecryptionError(
        'Invalid encrypted envelope: expected v2:iv:authTag:ciphertext',
        path,
      )
    }
    if (entryId === undefined) {
      throw new DecryptionError('Entry envelope needs the entry id it is bound to', path)
    }
    aad = entryAad(entryId)
    parts.shift()
  }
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
    if (aad !== undefined) decipher.setAAD(aad)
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
 * How a key file is read. `noFollow` reads it without following a link (see
 * {@link readRegularFile}). The file store sets it, because a writer of its
 * directory could otherwise plant a link that copies another key into its
 * own. The config directory's `.keys.wrap` is still read through links, as
 * Rust reads it.
 *
 * @internal
 */
export interface KeyReadOptions {
  readonly noFollow?: boolean
  /** Refuse staging aliases and keep the decoded key out of the process cache. */
  readonly readOnly?: boolean
}

/** Keep the caller's write policy with key enrollment and repair. */
interface KeyWriteOptions extends KeyReadOptions {
  readonly dangerouslySkipAclCheck?: boolean
  /** An earlier no-follow probe found no key. Enrollment still uses an
   * exclusive publish and reopens a key installed before it could publish. */
  readonly keyWasMissing?: boolean
}

/**
 * Read an existing key without creating a replacement.
 *
 * @internal
 */
export async function readWrapKey(keyPath: string, options: KeyReadOptions = {}): Promise<Buffer> {
  const key = await readKeyIfPresent(keyPath, options, options.readOnly !== true)
  if (key === undefined) throw new DecryptionError('Missing key material', keyPath)
  return key
}

async function readKeyIfPresent(
  keyPath: string,
  options: KeyReadOptions = {},
  settleHardLinks = true,
): Promise<Buffer | undefined> {
  // One non-blocking open, checked with fstat, so a FIFO or device in place
  // of the key is neither read nor blocked on (issue #383); the size cap keeps
  // an oversized file from being read into memory.
  const result = await readFileThroughHandle(keyPath, 'wrapping key file', {
    follow: options.noFollow !== true,
    maxBytes: MAX_KEY_FILE_BYTES,
    settleHardLinks,
  })
  switch (result.kind) {
    case 'absent':
      return undefined
    case 'not-regular':
      // Not malformed key material that a writer may repair: something else
      // occupies the key's path, so neither read nor replace it.
      throw notRegularKeyFile(keyPath)
    case 'too-large':
      throw new DecryptionError('Invalid key material: expected 32 bytes', keyPath)
    case 'file':
      break
  }
  const stored = result.data
  try {
    return decodeKeyFile(stored, keyPath, undefined, options.readOnly !== true)
  } finally {
    stored.fill(0)
  }
}

/**
 * Read a key a writer is about to seal under. A present key may be a linker's
 * file that a pending rename-fallback writer will replace, so it is confirmed
 * once `.vkl` settles before anything is sealed under it.
 */
async function readKeyForWrite(
  keyPath: string,
  options: KeyReadOptions,
): Promise<Buffer | undefined> {
  const key = await readKeyIfPresent(keyPath, options)
  if (key === undefined) return undefined
  return settleExistingFile(
    keyPath,
    key,
    () => readKeyIfPresent(keyPath, options, false),
    (stale) => stale?.fill(0),
  )
}

/** Enrollment requires a no-replace publisher with hard-link support. @internal */
export type WrapKeyPublication = 'ordinary' | 'atomic'

/** Publish a fresh key, or adopt the one a concurrent creator published first. */
async function createWrapKey(
  keyPath: string,
  mode: WrapKeyPublication,
  options: KeyWriteOptions,
): Promise<Buffer> {
  const candidate = crypto.randomBytes(GCM_KEY_BYTES)
  try {
    if (
      await publishKeyFile(
        keyPath,
        encodeKeyFile(candidate, keyPath),
        'wrapping key file',
        mode,
        options.dangerouslySkipAclCheck,
      )
    )
      return Buffer.from(candidate)
  } finally {
    candidate.fill(0)
  }
  return readWrapKey(keyPath, options)
}

/** A directory of records sealed under a key. @internal */
export interface SealedDir {
  readonly path: string
  /** Filename suffixes of the records sealed under the key. */
  readonly suffixes: readonly string[]
  /**
   * Whether an entry is proven to be sealed under another key that shares
   * this directory and suffix. Only a proven entry is not counted; one that
   * cannot be classified (the callback rejects) still counts as a record.
   */
  readonly isForeign?: (entryPath: string) => Promise<boolean>
}

/** Where the sealed records that depend on a key live. @internal */
export interface SealedRecords {
  /** Individual records sealed under the key. */
  readonly files?: readonly string[]
  /** Directories of records sealed under the key; a bare path means its `*.enc` entries. */
  readonly dirs?: readonly (string | SealedDir)[]
}

function sealedDir(dir: string | SealedDir): SealedDir {
  return typeof dir === 'string' ? { path: dir, suffixes: ['.enc'] } : dir
}

/** Every location named for abandonment: each file, and each record pattern in each directory. */
function sealedLocations(sealed: SealedRecords): string {
  return [
    ...(sealed.files ?? []),
    ...(sealed.dirs ?? []).flatMap((dir) => {
      const { path: dirPath, suffixes } = sealedDir(dir)
      return suffixes.map((suffix) => path.join(dirPath, `*${suffix}`))
    }),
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
  for (const entry of sealed.dirs ?? []) {
    const dir = sealedDir(entry)
    let names: string[]
    try {
      names = await fs.readdir(dir.path)
    } catch (error) {
      if (hasErrorCode(error, 'ENOENT')) continue
      return `${dir.path} (could not be listed: ${String(error)})`
    }
    for (const name of names) {
      if (!dir.suffixes.some((suffix) => name.endsWith(suffix))) continue
      const record = path.join(dir.path, name)
      // An entry that is gone, or is not an envelope at all, is not sealed
      // under any key. One that cannot be read (or is a link) still counts.
      const content = await readRegularFile(record, 'sealed record').then(
        (data) => (data === undefined ? 'absent' : data.toString('utf8')),
        () => 'unreadable',
      )
      if (content === 'absent') continue
      // Skip only what the decryptor could never parse: a record with a
      // trailing newline or unpadded base64 still depends on the key.
      if (content !== 'unreadable' && !mayDecryptAsGcmEnvelope(content)) continue
      if (dir.isForeign !== undefined && (await dir.isForeign(record).catch(() => false))) {
        continue
      }
      return record
    }
  }
  return undefined
}

/**
 * Whether `encoded` authenticates under the 32-byte key at `keyPath`, read
 * without following a link. A missing, linked, or malformed key proves
 * nothing, so it reports `false`.
 *
 * @internal
 */
export async function authenticatesUnderKeyFile(
  keyPath: string,
  encoded: string,
  entryId?: string,
): Promise<boolean> {
  if (!isGcmEnvelope(encoded)) return false
  let key: Buffer | undefined
  try {
    key = await readRegularFile(keyPath, 'encryption key')
  } catch {
    return false
  }
  if (key === undefined) return false
  try {
    const opened = decodeKeyFile(key, keyPath)
    try {
      return opened.byteLength === GCM_KEY_BYTES && authenticateGcm(opened, encoded, '', entryId)
    } finally {
      opened.fill(0)
    }
  } catch (error) {
    // Malformed key material proves nothing; a locked store is not proof.
    if (error instanceof DecryptionError) return false
    throw error
  } finally {
    key.fill(0)
  }
}

/**
 * Replace `dest` with a complete private file by renaming a sibling over it.
 *
 * @remarks
 * The rename replaces whatever directory entry `dest` names, including a
 * symbolic or hard link, instead of writing through it to another file.
 * Callers can supply a destination check that runs once the stage is ready.
 * @internal
 */
export async function replaceFile(
  dest: string,
  content: string | Buffer,
  resource: string,
  beforeReplace?: () => Promise<void>,
  stageDirectory?: string,
): Promise<void> {
  await publishFile(dest, content, resource, 'replace', undefined, beforeReplace, stageDirectory)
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

/** Open flags for {@link readFileThroughHandle} with `follow`: links are followed, FIFOs never block. */
const FOLLOW_READ_FLAGS =
  process.platform === 'win32'
    ? fsConstants.O_RDONLY
    : fsConstants.O_RDONLY | fsConstants.O_NONBLOCK

/** How {@link readFileThroughHandle} opens and bounds a read. @internal */
export interface HandleReadOptions {
  /**
   * Follow a link at the final path component (as the Rust core does for
   * `keys.enc` and the config directory's `.keys.wrap`). Default `false`.
   */
  readonly follow?: boolean
  /** Refuse a file larger than this many bytes without reading all of it. */
  readonly maxBytes?: number
  /** Skip waiting again when the caller has already settled publication. */
  readonly settleHardLinks?: boolean
}

/**
 * What {@link readFileThroughHandle} found at a path. `not-regular` and
 * `too-large` are reported before any content is read.
 * @internal
 */
export type HandleReadResult =
  | { readonly kind: 'absent' }
  | { readonly kind: 'file'; readonly data: Buffer }
  | { readonly kind: 'not-regular' }
  | { readonly kind: 'too-large' }

/** Read at most `maxBytes + 1` bytes, so a file that grew past the cap is still refused. */
async function readBounded(
  handle: Awaited<ReturnType<typeof fs.open>>,
  maxBytes: number,
): Promise<Buffer | undefined> {
  const chunks: Buffer[] = []
  let total = 0
  try {
    for (;;) {
      const chunk = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total))
      chunks.push(chunk)
      const { bytesRead } = await handle.read(chunk, 0, chunk.byteLength, null)
      if (bytesRead === 0) break
      total += bytesRead
      if (total > maxBytes) return undefined
      if (bytesRead < chunk.byteLength) chunks[chunks.length - 1] = chunk.subarray(0, bytesRead)
    }
    return Buffer.concat(chunks, total)
  } finally {
    for (const chunk of chunks) chunk.fill(0)
  }
}

/**
 * Open `filePath` once, check the opened handle with `fstat`, and read it
 * only when it is a regular file within `maxBytes`.
 *
 * @remarks
 * The open never blocks on a FIFO (`O_NONBLOCK`), and unless `follow` is set
 * it never follows a link at the final path component (`O_NOFOLLOW`; on
 * Windows, which lacks it, the opened handle must have the identity `lstat`
 * saw before opening). Because the type and size checks apply to the handle
 * that is then read, a directory, FIFO, device or oversized file swapped in
 * at `filePath` is reported rather than read.
 *
 * @throws {FilesystemError} When the path cannot be opened or read for any
 *   reason other than being absent.
 * @internal
 */
export async function readFileThroughHandle(
  filePath: string,
  resource: string,
  options: HandleReadOptions = {},
): Promise<HandleReadResult> {
  try {
    return await readOnceThroughHandle(filePath, resource, options)
  } catch (err) {
    if (
      !(err instanceof FilesystemError && err.code === 'EMLINK') ||
      options.settleHardLinks === false
    ) {
      throw err
    }
    // Reopen after the publisher drops its staging name. A persistent alias
    // still fails the same opened-handle check and is never removed by a reader.
    return afterPublicationSettles(filePath, () =>
      readOnceThroughHandle(filePath, resource, options),
    )
  }
}

/** Inspect and consume the same inode, independent of later pathname swaps. */
async function readOnceThroughHandle(
  filePath: string,
  resource: string,
  options: HandleReadOptions,
): Promise<HandleReadResult> {
  const follow = options.follow === true
  let handle: Awaited<ReturnType<typeof fs.open>>
  // Windows cannot open without following a link, so the regular file that
  // `lstat` inspected is pinned by identity and the opened handle must match.
  let inspected: { readonly dev: bigint; readonly ino: bigint } | undefined
  try {
    if (!follow && process.platform === 'win32') {
      const linkStat = await fs.lstat(filePath, { bigint: true })
      if (!linkStat.isFile()) return { kind: 'not-regular' }
      inspected = { dev: linkStat.dev, ino: linkStat.ino }
    }
    handle = await fs.open(filePath, follow ? FOLLOW_READ_FLAGS : NO_FOLLOW_READ_FLAGS)
  } catch (err) {
    if (hasErrorCode(err, 'ENOENT')) return { kind: 'absent' }
    // O_NOFOLLOW reports a link at the final component as ELOOP.
    if (!follow && hasErrorCode(err, 'ELOOP')) return { kind: 'not-regular' }
    throw toFilesystemError(err, resource, filePath, 'read')
  }
  try {
    const opened = await handle.stat({ bigint: true })
    if (!opened.isFile()) return { kind: 'not-regular' }
    // A link swapped in after `lstat` opens its target, which has another
    // identity. Without a file identity the swap cannot be ruled out: refuse.
    if (
      inspected !== undefined &&
      (inspected.ino === 0n || opened.ino !== inspected.ino || opened.dev !== inspected.dev)
    ) {
      return { kind: 'not-regular' }
    }
    if (opened.nlink > 1n) throw hardLinkedFile(filePath, resource)
    const maxBytes = options.maxBytes
    if (maxBytes !== undefined && opened.size > BigInt(maxBytes)) return { kind: 'too-large' }
    const data =
      maxBytes === undefined ? await handle.readFile() : await readBounded(handle, maxBytes)
    if (data === undefined) return { kind: 'too-large' }
    try {
      if ((await handle.stat({ bigint: true })).nlink > 1n) throw hardLinkedFile(filePath, resource)
      return { kind: 'file', data }
    } catch (err) {
      data.fill(0)
      throw err
    }
  } catch (err) {
    if (err instanceof FilesystemError) throw err
    throw toFilesystemError(err, resource, filePath, 'read')
  } finally {
    await handle.close().catch(() => undefined)
  }
}

/** An extra name can expose this inode outside the vault, including after an interrupted publication. @internal */
export function hardLinkedFile(filePath: string, resource: string): FilesystemError {
  const locate =
    process.platform === 'win32'
      ? 'run `fsutil hardlink list "<file>"` using the resolved file path.'
      : 'run `find "<mount-point>" -xdev -samefile "<file>" -print` using the filesystem mount point and the resolved file path.'
  return new FilesystemError(
    `Refusing to read ${resource} at ${filePath} because it has more than one hard link. ` +
      'A second name can expose secret material or let the file be changed from outside the store. ' +
      `Stop vaultkeeper writers. To find the other name, ${locate} ` +
      'Then remove the extra link if it is a verified staging file. Otherwise restore the original file from a trusted backup as an independent copy.',
    filePath,
    'read',
    Object.assign(new Error('File has multiple hard links'), { code: 'EMLINK' }),
  )
}

/**
 * A wrapping key path occupied by a directory, FIFO, device, or (when read
 * without following links) a link. Typed as a {@link FilesystemError}, not a
 * {@link DecryptionError}, so {@link openWrapKeyUnlessSealed} refuses it
 * instead of repairing it as malformed key material.
 * @internal
 */
export function notRegularKeyFile(keyPath: string): FilesystemError {
  return new FilesystemError(
    `Refusing to use wrapping key file at ${keyPath}: it is not a regular file, so ` +
      'vaultkeeper will not read or replace it. Move it aside and restore the original 32-byte ' +
      'key file from a backup; the records sealed under it cannot be decrypted without it',
    keyPath,
    'read',
    Object.assign(new Error('Not a regular file'), { code: 'ELOOP' }),
  )
}

/**
 * Read a regular file through one handle, without following a link.
 *
 * @remarks
 * See {@link readFileThroughHandle}: a link or special file swapped in at
 * `filePath` is refused (as a {@link FilesystemError} with code `ELOOP`)
 * rather than followed to another file, such as a wrapping key.
 *
 * @returns The file contents, or `undefined` when the file does not exist.
 * @internal
 */
export async function readRegularFile(
  filePath: string,
  resource: string,
): Promise<Buffer | undefined> {
  const result = await readFileThroughHandle(filePath, resource)
  switch (result.kind) {
    case 'absent':
      return undefined
    case 'file':
      return result.data
    case 'not-regular':
    case 'too-large':
      throw notRegularFile(filePath, resource)
  }
}

/**
 * Open a key for a write, creating or repairing it only while no sealed
 * record depends on it. Replacing a malformed key, or creating a fresh one in
 * place of a missing key, under an existing record would make that record
 * permanently undecryptable, so both cases fail closed with a typed
 * {@link DecryptionError}. Mirrors the Rust core's
 * `open_key_for_write_unless_sealed`.
 *
 * Creation publishes by hard link (or, without hard links, by a `.vkl`-guarded
 * rename) and repair installs by rename, which never write through a link.
 *
 * @internal
 */
export async function openWrapKeyUnlessSealed(
  keyPath: string,
  mode: WrapKeyPublication,
  repairPath: string,
  sealed: SealedRecords,
  options: KeyWriteOptions = {},
): Promise<Buffer> {
  let reason: string
  let malformed: boolean
  try {
    const existing =
      options.keyWasMissing === true ? undefined : await readKeyForWrite(keyPath, options)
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
    return malformed
      ? repairWrapKey(keyPath, repairPath, mode, options)
      : createWrapKey(keyPath, mode, options)
  }
  // A concurrent writer may have created or repaired the key, then sealed its
  // first record under it, since the read above.
  const raced = await readKeyForWrite(keyPath, options).catch((error: unknown) => {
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
  options: KeyWriteOptions,
): Promise<Buffer> {
  let candidate: Buffer = crypto.randomBytes(GCM_KEY_BYTES)
  try {
    if (
      !(await publishKeyFile(
        repairPath,
        encodeKeyFile(candidate, repairPath),
        'wrapping key repair',
        mode,
        options.dangerouslySkipAclCheck,
      ))
    ) {
      candidate.fill(0)
      try {
        const selected = await readKeyIfPresent(repairPath, options)
        if (selected === undefined) return await readWrapKey(keyPath, options)
        candidate = selected
      } catch (error) {
        if (error instanceof DecryptionError) return await readWrapKey(keyPath, options)
        throw error
      }
    }

    let active: Buffer
    try {
      active = await readWrapKey(keyPath, options)
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error
      await publishKeyFile(
        keyPath,
        encodeKeyFile(candidate, keyPath),
        'wrapping key repair',
        'replace',
        options.dangerouslySkipAclCheck,
      )
      active = Buffer.from(candidate)
    }
    // Publish the active key before releasing the candidate selected by peers.
    await fs.unlink(repairPath).catch(() => undefined)
    return active
  } finally {
    candidate.fill(0)
  }
}
