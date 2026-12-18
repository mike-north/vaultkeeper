/**
 * Unlocking the key that opens a file store.
 *
 * A store key never rests next to the entries it protects in the clear. It is
 * wrapped under a key derived from a passphrase with Argon2id, and only the
 * wrapped form is written. A plain 32-byte key file is accepted only when the
 * environment explicitly opts in for development.
 *
 * Wrapped key file (ASCII, one line, shared with the Rust core):
 *
 * `vkkey1:argon2id:<m_kib>:<t>:<p>:<salt>:<iv>:<ciphertext||tag>`
 *
 * Each binary field is base64. The wrapping key is
 * `Argon2id(passphrase, salt, m, t, p)` truncated to 32 bytes; the key is
 * sealed with AES-256-GCM, authenticating the header text as associated data
 * so the parameters cannot be altered without detection.
 */

import * as crypto from 'node:crypto'
import { BackendLockedError, DecryptionError } from '../errors.js'

const PREFIX = 'vkkey1:argon2id:'
const KEY_BYTES = 32
const SALT_BYTES = 16
const IV_BYTES = 12
const TAG_BYTES = 16

/** Largest parameters accepted from a key file, so a planted file cannot demand unbounded work. */
const MAX_MEMORY_KIB = 256 * 1024
const MAX_ITERATIONS = 8
const MAX_LANES = 4

/** Default Argon2id cost: 19 MiB, two passes, one lane (OWASP minimum profile). */
const DEFAULT_MEMORY_KIB = 19 * 1024
const DEFAULT_ITERATIONS = 2

/** Environment variable holding the passphrase that wraps store keys. @internal */
export const PASSPHRASE_ENV = 'VAULTKEEPER_PASSPHRASE'
/** Environment variable that permits plain key files, for development only. @internal */
export const DEV_PLAIN_KEY_ENV = 'VAULTKEEPER_DEV_PLAIN_KEY'
/** Test hook: override the Argon2id cost for newly wrapped keys as `<m_kib>,<t>`. @internal */
export const KDF_COST_ENV = 'VAULTKEEPER_KDF_COST'

/**
 * How store keys are opened right now.
 *
 * @internal
 */
export interface KeyUnlock {
  readonly passphrase: string | undefined
  readonly allowPlainKey: boolean
  readonly memoryKib: number
  readonly iterations: number
}

/** Read the unlock settings from the environment. @internal */
export function currentKeyUnlock(env: NodeJS.ProcessEnv = process.env): KeyUnlock {
  const passphrase = env.VAULTKEEPER_PASSPHRASE
  const [memory, passes] = (env.VAULTKEEPER_KDF_COST ?? '').split(',').map(Number)
  const validCost =
    memory !== undefined &&
    passes !== undefined &&
    Number.isInteger(memory) &&
    Number.isInteger(passes) &&
    memory > 0 &&
    passes > 0
  return {
    passphrase: passphrase === undefined || passphrase === '' ? undefined : passphrase,
    allowPlainKey: env.VAULTKEEPER_DEV_PLAIN_KEY === '1',
    memoryKib: validCost ? Math.min(Math.max(memory, 8), MAX_MEMORY_KIB) : DEFAULT_MEMORY_KIB,
    iterations: validCost ? Math.min(passes, MAX_ITERATIONS) : DEFAULT_ITERATIONS,
  }
}

/**
 * Unwrapped keys already derived by this process, so one command that reads a
 * key file many times (listing a store) runs Argon2id once. An entry is keyed
 * by a digest of the exact file bytes and the passphrase, so a changed file or
 * a different passphrase never hits. Holds a few keys, oldest dropped first,
 * zeroed on eviction. Entries live until evicted or the process ends, so a
 * long-lived host holds up to eight unwrapped keys.
 */
const keyCache = new Map<string, Buffer>()
const KEY_CACHE_ENTRIES = 8

function cacheId(file: Buffer, passphrase: string): string {
  return crypto
    .createHash('sha256')
    .update(String(file.byteLength))
    .update(':')
    .update(file)
    .update(passphrase)
    .digest('hex')
}

function cachePut(id: string, key: Buffer): void {
  const previous = keyCache.get(id)
  if (previous !== undefined) {
    previous.fill(0)
    keyCache.delete(id)
  }
  if (keyCache.size >= KEY_CACHE_ENTRIES) {
    const oldest = keyCache.keys().next()
    if (oldest.done !== true) {
      keyCache.get(oldest.value)?.fill(0)
      keyCache.delete(oldest.value)
    }
  }
  keyCache.set(id, Buffer.from(key))
}

/** Whether `bytes` is a wrapped key file. @internal */
export function isWrappedKeyFile(bytes: Buffer): boolean {
  return bytes.subarray(0, PREFIX.length).toString('latin1') === PREFIX
}

function derive(
  passphrase: string,
  salt: Buffer,
  memory: number,
  passes: number,
  parallelism: number,
): Buffer {
  const message = Buffer.from(passphrase, 'utf8')
  try {
    return crypto.argon2Sync('argon2id', {
      message,
      nonce: salt,
      memory,
      passes,
      parallelism,
      tagLength: KEY_BYTES,
    })
  } catch {
    // Not a malformed-key error: a transient failure must never reach key repair.
    throw new BackendLockedError('Argon2id derivation failed for the store key', false)
  } finally {
    message.fill(0)
  }
}

/** Turn a key into the bytes written to a key file. @internal */
export function encodeKeyFile(
  key: Buffer,
  keyPath: string,
  unlock: KeyUnlock = currentKeyUnlock(),
): Buffer {
  if (unlock.passphrase === undefined) {
    if (unlock.allowPlainKey) return Buffer.from(key)
    throw new BackendLockedError(
      `The store key at ${keyPath} must be protected by a passphrase. Set ${PASSPHRASE_ENV}, ` +
        `or set ${DEV_PLAIN_KEY_ENV}=1 for development only`,
      false,
    )
  }
  const salt = crypto.randomBytes(SALT_BYTES)
  const iv = crypto.randomBytes(IV_BYTES)
  const header = `${PREFIX}${String(unlock.memoryKib)}:${String(unlock.iterations)}:1:${salt.toString('base64')}`
  const wrapping = derive(unlock.passphrase, salt, unlock.memoryKib, unlock.iterations, 1)
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', wrapping, iv)
    cipher.setAAD(Buffer.from(header))
    const sealed = Buffer.concat([cipher.update(key), cipher.final(), cipher.getAuthTag()])
    const file = Buffer.from(`${header}:${iv.toString('base64')}:${sealed.toString('base64')}`)
    return file
  } finally {
    wrapping.fill(0)
  }
}

/** Recover a 32-byte key from the bytes of a key file. @internal */
export function decodeKeyFile(
  bytes: Buffer,
  keyPath: string,
  unlock: KeyUnlock = currentKeyUnlock(),
  cache = true,
): Buffer {
  const invalid = (detail: string): DecryptionError =>
    new DecryptionError(`Invalid key material: ${detail}`, keyPath)
  if (!isWrappedKeyFile(bytes)) {
    if (bytes.byteLength !== KEY_BYTES) throw invalid('expected 32 bytes')
    if (!unlock.allowPlainKey || unlock.passphrase !== undefined) {
      throw new BackendLockedError(
        `The store key at ${keyPath} is not protected by a passphrase and plain keys are ` +
          `refused. Re-create the store under a passphrase (a key that rested in plain form ` +
          `should be rotated), or set ${DEV_PLAIN_KEY_ENV}=1 without a passphrase for development only`,
        false,
      )
    }
    return Buffer.from(bytes)
  }
  const fields = bytes.toString('latin1').trimEnd().split(':')
  if (fields.length !== 8) throw invalid('malformed wrapped key')
  const [, , rawM, rawT, rawP, rawSalt, rawIv, rawSealed] = fields
  if (
    rawM === undefined ||
    rawT === undefined ||
    rawP === undefined ||
    rawSalt === undefined ||
    rawIv === undefined ||
    rawSealed === undefined
  ) {
    throw invalid('malformed wrapped key')
  }
  const number = (value: string, max: number): number => {
    const parsed = /^\d{1,10}$/.test(value) ? Number(value) : 0
    if (parsed < 1 || parsed > max) throw invalid('Argon2id parameters out of range')
    return parsed
  }
  const memory = number(rawM, MAX_MEMORY_KIB)
  const passes = number(rawT, MAX_ITERATIONS)
  const parallelism = number(rawP, MAX_LANES)
  if (![rawSalt, rawIv, rawSealed].every((f) => /^[A-Za-z0-9+/]+={0,2}$/.test(f))) {
    throw invalid('bad base64')
  }
  const salt = Buffer.from(rawSalt, 'base64')
  const iv = Buffer.from(rawIv, 'base64')
  const sealed = Buffer.from(rawSealed, 'base64')
  if (
    salt.byteLength !== SALT_BYTES ||
    iv.byteLength !== IV_BYTES ||
    sealed.byteLength !== KEY_BYTES + TAG_BYTES
  ) {
    throw invalid('wrapped key has the wrong field sizes')
  }
  if (unlock.passphrase === undefined) {
    throw new BackendLockedError(
      `The store key at ${keyPath} is passphrase-protected. Set ${PASSPHRASE_ENV} to unlock it`,
      false,
    )
  }
  const id = cache ? cacheId(bytes, unlock.passphrase) : undefined
  const cached = id === undefined ? undefined : keyCache.get(id)
  if (cached !== undefined) return Buffer.from(cached)
  const header = fields.slice(0, 6).join(':')
  const wrapping = derive(unlock.passphrase, salt, memory, passes, parallelism)
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', wrapping, iv)
    decipher.setAAD(Buffer.from(header))
    decipher.setAuthTag(sealed.subarray(KEY_BYTES))
    const head = decipher.update(sealed.subarray(0, KEY_BYTES))
    try {
      const key = Buffer.concat([head, decipher.final()])
      if (id !== undefined) cachePut(id, key)
      return key
    } finally {
      head.fill(0)
    }
  } catch {
    throw new BackendLockedError(`Wrong passphrase for the store key at ${keyPath}`, false)
  } finally {
    wrapping.fill(0)
  }
}

/**
 * Decode a key file only to prove ownership of a record. Malformed key
 * material proves nothing (`undefined`); a locked store still throws.
 *
 * @internal
 */
export function decodeKeyFileForProof(
  bytes: Buffer,
  keyPath: string,
  cache = true,
): Buffer | undefined {
  try {
    return decodeKeyFile(bytes, keyPath, undefined, cache)
  } catch (error) {
    if (error instanceof DecryptionError) return undefined
    throw error
  }
}

/** Drop every cached key (tests). @internal */
export function clearKeyCache(): void {
  for (const key of keyCache.values()) key.fill(0)
  keyCache.clear()
}
