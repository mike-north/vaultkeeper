/**
 * YubiKey backend implementation.
 *
 * @remarks
 * Stores secrets protected by a YubiKey using the `ykman` CLI tool.
 * Secrets are encrypted using AES-256-GCM with a key derived from the
 * YubiKey's HMAC-SHA1 challenge-response (slot 2) via HKDF-SHA-384.
 *
 * Encrypted file format (version 2, all parts base64-encoded, colon-separated):
 *   2:<iv>:<authTag>:<ciphertext>
 *
 * The leading version prefix allows format migrations and enables detection
 * of legacy CBC files (which lack this prefix). Version 1 files (HKDF-SHA-256
 * key derivation) are refused with guidance to re-store the secret.
 */

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import * as crypto from 'node:crypto'
import { execCommandFull } from '../util/exec.js'
import {
  SecretNotFoundError,
  PluginNotFoundError,
  DeviceNotPresentError,
  DecryptionError,
  SetupError,
  ExecError,
} from '../errors.js'
import type { ListableBackend, PresenceCapableBackend, BackendCapabilities } from './types.js'

const YKMAN_INSTALL_URL = 'https://developers.yubico.com/yubikey-manager/'
const STORAGE_DIR_NAME = path.join('.vaultkeeper', 'yubikey')
const METADATA_FILE = 'metadata.json'
const DEVICE_TIMEOUT_MS = 5000

/** AES-256-GCM constants */
const GCM_IV_BYTES = 12
const GCM_KEY_BYTES = 32
const GCM_TAG_LENGTH_BITS = 128

/** Version prefix written at the start of every encrypted file. Version 2 derives the key with HKDF-SHA-384. */
const FORMAT_VERSION = '2'

/**
 * The previous format, whose key was derived with HKDF-SHA-256. Recognised
 * only so it can be refused with re-store guidance; never decrypted.
 */
const RETIRED_FORMAT_VERSION_HKDF_SHA256 = '1'

interface YubikeyMetadata {
  entries: Record<string, string>
}

/**
 * Resolve the storage directory for a YubikeyBackend instance.
 *
 * When `configuredPath` is provided (from `BackendConfig.path`), encrypted
 * secrets are stored directly under that directory. Otherwise the default
 * `$HOME/.vaultkeeper/yubikey` location is used.
 */
function resolveStorageDir(configuredPath?: string): string {
  // Config validation (see validateConfig) rejects empty/whitespace-only
  // paths, so any defined value here is guaranteed non-blank.
  if (configuredPath !== undefined) {
    return configuredPath
  }
  return path.join(os.homedir(), STORAGE_DIR_NAME)
}

function getEntryPath(storageDir: string, id: string): string {
  const safeId = Buffer.from(id, 'utf8').toString('hex')
  return path.join(storageDir, `${safeId}.enc`)
}

function isStringRecord(value: unknown): value is Record<string, string> {
  if (value === null || typeof value !== 'object') {
    return false
  }
  return Object.values(value).every((v) => typeof v === 'string')
}

async function loadMetadata(storageDir: string): Promise<YubikeyMetadata> {
  const metaPath = path.join(storageDir, METADATA_FILE)
  try {
    const raw = await fs.readFile(metaPath, 'utf8')
    const parsed: unknown = JSON.parse(raw)
    if (
      parsed !== null &&
      typeof parsed === 'object' &&
      'entries' in parsed &&
      isStringRecord(parsed.entries)
    ) {
      return { entries: parsed.entries }
    }
    return { entries: {} }
  } catch {
    return { entries: {} }
  }
}

async function saveMetadata(storageDir: string, metadata: YubikeyMetadata): Promise<void> {
  const metaPath = path.join(storageDir, METADATA_FILE)
  await fs.writeFile(metaPath, JSON.stringify(metadata, null, 2), { mode: 0o600 })
}

/** Expected byte length of a YubiKey HMAC-SHA1 response (20 bytes = 40 hex chars). */
const HMAC_RESPONSE_HEX_LENGTH = 40

/** Regex for a valid HMAC-SHA1 hex response: exactly 40 lowercase or uppercase hex digits. */
const HMAC_RESPONSE_RE = /^[0-9a-fA-F]{40}$/

/**
 * Derive a 256-bit AES key from the YubiKey HMAC-SHA1 response using HKDF-SHA-384.
 *
 * The HMAC-SHA1 response is 20 bytes — too short and too biased to use
 * directly as an AES-256 key. HKDF expands it to exactly 32 bytes while
 * binding the key to the secret `id` via the `info` field.
 *
 * Throws if `hmacResponse` is not exactly 40 hex characters (20 bytes), which
 * would indicate a malformed or truncated ykman response.
 */
function deriveKey(hmacResponse: string, id: string): Buffer {
  const trimmed = hmacResponse.trim()
  if (!HMAC_RESPONSE_RE.test(trimmed)) {
    throw new SetupError(
      `Invalid YubiKey HMAC response: expected exactly ${String(HMAC_RESPONSE_HEX_LENGTH)} hex characters (20 bytes), got ${String(trimmed.length)} characters`,
      'ykman',
    )
  }
  // The ykman response is a hex string; convert to raw bytes as the IKM.
  const ikm = Buffer.from(trimmed, 'hex')
  const info = Buffer.from(`vaultkeeper-yubikey:${id}`, 'utf8')
  // Node's hkdfSync returns an ArrayBuffer; wrap without copying.
  const keyMaterial = crypto.hkdfSync('sha384', ikm, Buffer.alloc(0), info, GCM_KEY_BYTES)
  return Buffer.from(keyMaterial)
}

/**
 * Encrypt `plaintext` with AES-256-GCM using `key`.
 * Returns a versioned, colon-separated string: `2:<iv>:<authTag>:<ciphertext>`
 * (all binary fields base64-encoded).
 *
 * The key and all intermediate buffers are zeroed in the finally block,
 * guaranteeing cleanup even if `createCipheriv` or `cipher.final()` throws.
 */
function encryptGcm(key: Buffer, plaintext: string): string {
  const iv = crypto.randomBytes(GCM_IV_BYTES)
  let encrypted: Buffer | undefined
  let authTag: Buffer | undefined
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_LENGTH_BITS / 8,
    })
    encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
    authTag = cipher.getAuthTag()

    return [
      FORMAT_VERSION,
      iv.toString('base64'),
      authTag.toString('base64'),
      encrypted.toString('base64'),
    ].join(':')
  } finally {
    // Zero all secret material regardless of success or failure.
    key.fill(0)
    iv.fill(0)
    encrypted?.fill(0)
    authTag?.fill(0)
  }
}

/**
 * Decrypt a versioned GCM blob produced by `encryptGcm`.
 *
 * Version detection distinguishes three cases:
 * - First segment is a number matching `FORMAT_VERSION` → current format, proceed.
 * - First segment is `RETIRED_FORMAT_VERSION_HKDF_SHA256` → an entry written
 *   before the move to HKDF-SHA-384; throw a re-store error.
 * - First segment is a different number → unsupported future version, throw a
 *   clear "unsupported version N" error.
 * - First segment is not a number at all → legacy/corrupt format (e.g. an
 *   AES-256-CBC file written before this implementation), throw a migration error.
 *
 * The key buffer is always zeroed in a finally block, guaranteeing cleanup even
 * if `createDecipheriv` or `setAuthTag` throws before the decrypt attempt.
 *
 * @param path - The path of the encrypted entry, for attribution on a thrown
 * {@link DecryptionError}.
 */
function decryptGcm(key: Buffer, encoded: string, path: string): string {
  const parts = encoded.split(':')
  const versionSegment = parts[0] ?? ''

  // Determine whether the first segment is a numeric version prefix at all.
  const parsedVersion = parseInt(versionSegment, 10)
  const isNumericVersion = String(parsedVersion) === versionSegment && !Number.isNaN(parsedVersion)

  if (!isNumericVersion) {
    // No recognisable version prefix — treat as legacy CBC or corrupt file.
    key.fill(0)
    throw new DecryptionError(
      'Encrypted file uses a legacy format (AES-256-CBC). ' +
        'Delete the secret and re-store it to migrate to AES-256-GCM.',
      path,
    )
  }

  if (versionSegment === RETIRED_FORMAT_VERSION_HKDF_SHA256) {
    key.fill(0)
    throw new DecryptionError(
      'Encrypted file uses format version 1 (HKDF-SHA-256 key derivation), which is no longer ' +
        'supported. Delete the secret and store it again to re-encrypt it under version 2 ' +
        '(HKDF-SHA-384).',
      path,
    )
  }

  if (versionSegment !== FORMAT_VERSION) {
    // A future format version this binary does not know how to decode.
    key.fill(0)
    throw new DecryptionError(
      `Unsupported encrypted file version: ${versionSegment}. ` +
        `This vaultkeeper build only supports version ${FORMAT_VERSION}. ` +
        'Upgrade vaultkeeper to read this secret.',
      path,
    )
  }

  if (parts.length !== 4) {
    key.fill(0)
    throw new DecryptionError(
      `Invalid encrypted file format: expected ${FORMAT_VERSION}:iv:authTag:ciphertext`,
      path,
    )
  }

  const [_version, ivB64, authTagB64, ciphertextB64] = parts
  if (ivB64 === undefined || authTagB64 === undefined || ciphertextB64 === undefined) {
    key.fill(0)
    throw new DecryptionError('Invalid encrypted file format: missing part', path)
  }

  let decrypted: Buffer | undefined
  try {
    const iv = Buffer.from(ivB64, 'base64')
    const authTag = Buffer.from(authTagB64, 'base64')
    const ciphertext = Buffer.from(ciphertextB64, 'base64')

    // createDecipheriv/setAuthTag sit inside this try too: the iv and
    // authTag lengths come from the on-disk file, so a truncated/corrupt
    // entry can throw a native RangeError/TypeError before decryption even
    // starts — every native crypto failure must wrap as DecryptionError.
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
        authTagLength: GCM_TAG_LENGTH_BITS / 8,
      })
      decipher.setAuthTag(authTag)
      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    } catch (err) {
      throw new DecryptionError(
        `GCM authentication failed — ciphertext may be tampered or corrupt: ${err instanceof Error ? err.message : String(err)}`,
        path,
      )
    }

    const plaintext = decrypted.toString('utf8')
    return plaintext
  } finally {
    // Zero all secret material regardless of success or failure.
    key.fill(0)
    decrypted?.fill(0)
  }
}

/**
 * YubiKey backend via `ykman` CLI.
 *
 * @remarks
 * Requires ykman to be installed and a YubiKey to be connected.
 * Secrets are stored in files encrypted using AES-256-GCM. The encryption
 * key is derived from the YubiKey's HMAC-SHA1 challenge-response (slot 2)
 * via HKDF-SHA-384, binding each secret to its `id`.
 *
 * @internal
 */
export class YubikeyBackend implements ListableBackend, PresenceCapableBackend {
  readonly type = 'yubikey'
  readonly displayName = 'YubiKey'

  readonly #storageDir: string

  /**
   * Whether the configured challenge-response slot enforces a touch for every
   * operation. When `true`, each `store`/`retrieve`/`delete` requires a fresh
   * physical tap (see {@link YubikeyBackend.getCapabilities}). Sourced from
   * configuration, not hardcoded by type — a slot without a touch policy
   * reports `false`.
   */
  readonly #requireTouch: boolean

  /**
   * @param storageDir - Directory in which encrypted secrets and metadata are
   *   stored. Sourced from `BackendConfig.path`. Defaults to
   *   `$HOME/.vaultkeeper/yubikey`.
   * @param requireTouch - Whether the configured challenge-response slot
   *   enforces a touch-per-operation policy. Defaults to `false`. Sourced from
   *   the operator's configuration and must match the physical slot's policy
   *   (verify with `ykman otp info`); it governs the value reported by
   *   {@link YubikeyBackend.getCapabilities}.
   */
  constructor(storageDir?: string, requireTouch = false) {
    this.#storageDir = resolveStorageDir(storageDir)
    this.#requireTouch = requireTouch
  }

  /**
   * Report this instance's capabilities.
   *
   * @remarks
   * `presencePerUse` is `true` only when the configured slot enforces a
   * touch-per-operation policy (`requireTouch`). A slot without a touch
   * policy reports `false`; the answer is never derived from the backend
   * `type` alone. Truth-basis: the reported value comes from the
   * operator-declared `touchPolicy` configuration; confirm it matches the
   * physical slot with `ykman otp info` (a manual verification).
   *
   * **Operation coverage (issue #326):** the touch-per-operation policy only
   * actually fires for {@link YubikeyBackend.store} and
   * {@link YubikeyBackend.retrieve} — both perform the HMAC-SHA1
   * challenge-response (`ykman otp calculate 2 ...`) that demands the
   * physical tap. {@link YubikeyBackend.delete} only calls
   * `requireDevice()` (a presence *probe*: is a YubiKey plugged in at all)
   * plus a filesystem unlink — it never invokes challenge-response, so it
   * never actually demands a fresh touch. Reporting
   * `presenceEnforcedOperations` omitted (meaning "all keyed operations")
   * would therefore be dishonest: a caller relying on `presencePerUse` to
   * mean "deleting this secret requires a physical touch" would be misled.
   * This reports `presenceEnforcedOperations: ['read', 'store']`, excluding
   * `'delete'`, so a `--require-presence-per-use` delete fails closed
   * instead of silently succeeding with no touch. `'sign'` does not apply —
   * this backend does not implement signing.
   */
  getCapabilities(): Promise<BackendCapabilities> {
    if (this.#requireTouch) {
      return Promise.resolve({
        presencePerUse: true,
        presenceEnforcedOperations: ['read', 'store'],
      })
    }
    return Promise.resolve({ presencePerUse: false })
  }

  async isAvailable(): Promise<boolean> {
    try {
      const result = await execCommandFull('ykman', ['--version'])
      if (result.exitCode !== 0) {
        return false
      }
      // Also verify a YubiKey is connected
      const listResult = await execCommandFull('ykman', ['list'])
      return listResult.exitCode === 0 && listResult.stdout.trim() !== ''
    } catch {
      return false
    }
  }

  private async requireDevice(): Promise<void> {
    const available = await this.isAvailable()
    if (!available) {
      const hasYkman = await execCommandFull('ykman', ['--version']).then(
        (r) => r.exitCode === 0,
        () => false,
      )
      if (!hasYkman) {
        throw new PluginNotFoundError('ykman is not installed', 'ykman', YKMAN_INSTALL_URL)
      }
      throw new DeviceNotPresentError('No YubiKey device detected', DEVICE_TIMEOUT_MS)
    }
  }

  /**
   * Perform the YubiKey HMAC-SHA1 challenge-response for `id` and return the
   * raw hex response string. Throws on device failure.
   */
  private async challengeResponse(id: string): Promise<string> {
    const challenge = Buffer.from(`vaultkeeper:${id}`, 'utf8').toString('hex')
    const responseResult = await execCommandFull('ykman', ['otp', 'calculate', '2', challenge])
    if (responseResult.exitCode !== 0) {
      throw new ExecError(`YubiKey challenge-response failed: ${responseResult.stderr}`, 'ykman')
    }
    return responseResult.stdout.trim()
  }

  async store(id: string, secret: string): Promise<void> {
    await this.requireDevice()

    const storageDir = this.#storageDir
    await fs.mkdir(storageDir, { recursive: true, mode: 0o700 })

    const hmacResponse = await this.challengeResponse(id)
    const key = deriveKey(hmacResponse, id)
    const encrypted = encryptGcm(key, secret)

    const entryPath = getEntryPath(storageDir, id)
    await fs.writeFile(entryPath, encrypted, { mode: 0o600 })

    const metadata = await loadMetadata(storageDir)
    metadata.entries[id] = entryPath
    await saveMetadata(storageDir, metadata)
  }

  async retrieve(id: string): Promise<string> {
    await this.requireDevice()

    const storageDir = this.#storageDir
    const entryPath = getEntryPath(storageDir, id)

    try {
      await fs.access(entryPath)
    } catch {
      throw new SecretNotFoundError(`Secret not found in YubiKey store: ${id}`)
    }

    const encoded = await fs.readFile(entryPath, 'utf8')
    const hmacResponse = await this.challengeResponse(id)
    const key = deriveKey(hmacResponse, id)

    return decryptGcm(key, encoded, entryPath)
  }

  async delete(id: string): Promise<void> {
    await this.requireDevice()

    const storageDir = this.#storageDir
    const entryPath = getEntryPath(storageDir, id)

    try {
      await fs.unlink(entryPath)
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        throw new SecretNotFoundError(`Secret not found in YubiKey store: ${id}`)
      }
      throw err
    }

    const metadata = await loadMetadata(storageDir)
    // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
    delete metadata.entries[id]
    await saveMetadata(storageDir, metadata)
  }

  async exists(id: string): Promise<boolean> {
    const storageDir = this.#storageDir
    const entryPath = getEntryPath(storageDir, id)

    try {
      await fs.access(entryPath)
      return true
    } catch {
      return false
    }
  }

  async list(): Promise<string[]> {
    const storageDir = this.#storageDir
    const metadata = await loadMetadata(storageDir)
    return Object.keys(metadata.entries)
  }
}
