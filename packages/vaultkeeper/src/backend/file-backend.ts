/**
 * Encrypted file fallback backend implementation.
 *
 * @remarks
 * Stores secrets encrypted with AES-256-GCM using Node.js native crypto.
 * Each secret is stored as an individual encrypted file under
 * `<configDir>/file/`, where `configDir` is the same resolved config
 * directory used for the config file and key material (see
 * {@link getDefaultConfigDir}). A randomly generated key stored in a
 * protected file is used for encryption.
 *
 * Encrypted file format (all parts base64-encoded, colon-separated):
 *   <iv>:<authTag>:<ciphertext>
 *
 * @remarks Back-compat (issue #99)
 * Prior to this fix, the default storage directory was
 * `$HOME/.vaultkeeper/file`, independent of the resolved config directory.
 * When no explicit `path` is configured, reads (`retrieve`/`exists`/`delete`/
 * `list`) transparently fall back to that legacy location if an entry is not
 * found under the new default, so secrets stored there before this change
 * remain reachable. Writes (`store`) always target the new location — the
 * legacy directory is never written to going forward.
 */

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import * as crypto from 'node:crypto'
import {
  SecretNotFoundError,
  FilesystemError,
  DecryptionError,
  toFilesystemError,
  SigningKeyNotFoundError,
  SigningKeyAlreadyExistsError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
} from '../errors.js'
import {
  encryptGcm,
  decryptGcm,
  authenticateGcm,
  getOrCreateWrapKey,
  writeFileIfAbsent,
} from '../util/at-rest.js'
import { getDefaultConfigDir } from '../config.js'
import type { ListableBackend, SigningBackend } from './types.js'
import type { SigningAlgorithm, SigningPublicKey } from '../types.js'
import type { WrapKeyPublication } from '../util/at-rest.js'

const STORAGE_DIR_NAME = 'file'
const KEY_FILE = '.key'
/** Established cross-runtime filename suffix for encrypted secret entries. */
const SECRET_SUFFIX = '.enc'
/**
 * Secret-only suffix used by Rust when a directory can also contain native
 * signing identities. The envelope and directory key remain identical to an
 * established `.enc` entry; only the suffix reserves a distinct namespace.
 */
const SECRET_ONLY_SUFFIX = '.sec'
/**
 * Rust-core HKDF derivations for native file-backend signing identities: the
 * current ML-DSA seal key, and the v1 key that sealed classical (Ed25519)
 * identities from earlier versions, which are still signing entries.
 */
const NATIVE_SIGNING_HKDF_DERIVATIONS = [
  { digest: 'sha384', info: 'vaultkeeper-core/backend/file/signing-key/v2' },
  { digest: 'sha256', info: 'vaultkeeper-core/backend/file/signing-key/v1' },
] as const
/** Rust-native signing directory and wrapping-key names under the config dir. */
const NATIVE_SIGNING_DIR_NAME = 'signing'
const NATIVE_WRAP_FILE = '.keys.wrap'
const NATIVE_WRAP_REPAIR_FILE = '.keys.wrap.r'
/** All writers select the same repair candidate, with the same path budget as `.key`. */
const KEY_REPAIR_FILE = '.k.r'
/**
 * Subdirectory (under the secret storage dir) holding encrypted signing-key
 * private material. Kept separate from the `.enc` secret files so a signing key
 * can never be read through {@link FileBackend.retrieve} or surface in
 * {@link FileBackend.list}.
 */
const SIGNING_DIR_NAME = 'signing-keys'
/** Namespace prefix for signing-key identifiers (see {@link SigningBackend}). */
const SIGNING_KEY_PREFIX = 'signing-key:'
/** Signing algorithms this backend can generate keys for. */
const SUPPORTED_SIGNING_ALGORITHMS: readonly SigningAlgorithm[] = ['ML-DSA-87']
/** The `node:crypto` key type that backs `'ML-DSA-87'`. */
const ML_DSA_87_KEY_TYPE = 'ml-dsa-87'

/** Compute the stable kid for an SPKI-DER public key: base64url(sha384(der)). */
function computeKid(spkiDer: Buffer): string {
  return crypto.createHash('sha384').update(spkiDer).digest('base64url')
}

/** Strip the namespace prefix to recover the caller-facing signing-key name. */
function displayKeyName(id: string): string {
  return id.startsWith(SIGNING_KEY_PREFIX) ? id.slice(SIGNING_KEY_PREFIX.length) : id
}

/**
 * Pre-#99 default storage directory, kept as a read-only fallback.
 *
 * @remarks
 * Computed lazily (not as a module-level constant) so it reflects
 * `os.homedir()` at construction time rather than at module load time —
 * matching the existing lazy-resolution pattern the rest of this module
 * relies on for testability.
 */
function legacyStorageDir(): string {
  return path.join(os.homedir(), '.vaultkeeper', 'file')
}

/**
 * Resolve the storage directory for a FileBackend instance.
 *
 * When `configuredPath` is provided (from `BackendConfig.path`), secrets are
 * stored directly under that directory. Otherwise the default is
 * `<configDir>/file`, where `configDir` is the resolved config directory
 * (the value passed to the backend factory, or `getDefaultConfigDir()` when
 * constructing a `FileBackend` directly without one).
 */
function resolveStorageDir(configuredPath?: string, configDir?: string): string {
  // Config validation (see validateConfig) rejects empty/whitespace-only
  // paths, so any defined value here is guaranteed non-blank.
  if (configuredPath !== undefined) {
    return configuredPath
  }
  return path.join(configDir ?? getDefaultConfigDir(), STORAGE_DIR_NAME)
}

function getEntryPath(storageDir: string, id: string, suffix: string = SECRET_SUFFIX): string {
  const safeId = Buffer.from(id, 'utf8').toString('hex')
  return path.join(storageDir, `${safeId}${suffix}`)
}

/** Prefer the unambiguous secret namespace before the established filename. */
function getEntryPaths(storageDir: string, id: string): readonly string[] {
  return [
    getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX),
    getEntryPath(storageDir, id, SECRET_SUFFIX),
  ]
}

/** Decode a filename stem only when it is canonical hex for valid UTF-8. */
function decodeEntryId(encodedId: string): string | undefined {
  if (!/^(?:[0-9a-fA-F]{2})*$/u.test(encodedId)) {
    return undefined
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(encodedId, 'hex'))
  } catch {
    return undefined
  }
}

async function ensureStorageDir(storageDir: string): Promise<void> {
  try {
    await fs.mkdir(storageDir, { recursive: true, mode: 0o700 })
  } catch (err) {
    // With `recursive: true`, mkdir never throws EEXIST for a directory that
    // already exists — that case resolves silently. An EEXIST here means
    // `storageDir` itself already exists as something other than a
    // directory (e.g. a regular file), a genuine collision that must
    // surface rather than be swallowed as if the directory were ready.
    throw new FilesystemError(
      `Failed to create storage directory: ${storageDir}`,
      storageDir,
      'rwx',
      err,
    )
  }
}

/** Ordinary secrets and signing identities share one wrapping key and repair candidate. */
async function getOrCreateKey(
  storageDir: string,
  publication: WrapKeyPublication = 'sequential-fallback',
): Promise<Buffer> {
  return getOrCreateWrapKey(
    path.join(storageDir, KEY_FILE),
    publication,
    path.join(storageDir, KEY_REPAIR_FILE),
  )
}

/**
 * Encrypted file fallback backend.
 *
 * @remarks
 * Available on all platforms. Stores secrets as AES-256-GCM encrypted files
 * using Node.js native crypto — no external tools required.
 * Not as secure as OS-native keystores, but provides a portable fallback.
 *
 * @internal
 */
export class FileBackend implements ListableBackend, SigningBackend {
  readonly type = 'file'
  readonly displayName = 'Encrypted File Store'

  readonly #storageDir: string
  /** Config root containing Rust-native signing wrapping state, when known. */
  readonly #configDir: string | undefined
  /** Directory holding encrypted signing-key private material. */
  readonly #signingDir: string
  /**
   * Pre-#99 default storage directory, consulted as a read-only fallback
   * when `storageDir` was not explicitly configured. `undefined` when an
   * explicit `storageDir` was given — an explicit path never falls back.
   */
  readonly #legacyStorageDir: string | undefined

  /**
   * @param storageDir - Directory in which encrypted secrets are stored.
   *   Sourced from `BackendConfig.path`. Defaults to `<configDir>/file`.
   * @param configDir - Resolved config directory, used to compute the
   *   default `storageDir` when one is not explicitly provided. Ignored when
   *   `storageDir` is given. Defaults to `getDefaultConfigDir()`.
   */
  constructor(storageDir?: string, configDir?: string) {
    this.#storageDir = resolveStorageDir(storageDir, configDir)
    this.#configDir = configDir ?? (storageDir === undefined ? getDefaultConfigDir() : undefined)
    this.#legacyStorageDir = storageDir === undefined ? legacyStorageDir() : undefined
    this.#signingDir = path.join(this.#storageDir, SIGNING_DIR_NAME)
  }

  async isAvailable(): Promise<boolean> {
    // Node.js crypto is always available; check we can create the storage dir.
    try {
      await ensureStorageDir(this.#storageDir)
      return true
    } catch {
      return false
    }
  }

  async store(id: string, secret: string): Promise<void> {
    const storageDir = this.#storageDir
    await ensureStorageDir(storageDir)
    const key = await getOrCreateKey(storageDir)
    const secretOnlyPath = getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX)
    let entryPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
    try {
      await fs.access(secretOnlyPath)
      // Preserve the namespace chosen by the Rust backend when updating a
      // cross-runtime entry; creating a second `.enc` entry would make the
      // older `.sec` value continue to win on reads.
      entryPath = secretOnlyPath
    } catch (err) {
      if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
        throw toFilesystemError(err, 'secret file', secretOnlyPath, 'read')
      }
      const establishedPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
      let encoded: string | undefined
      try {
        encoded = await fs.readFile(establishedPath, 'utf8')
      } catch (readErr) {
        if (!(readErr instanceof Error && 'code' in readErr && readErr.code === 'ENOENT')) {
          throw toFilesystemError(readErr, 'secret file', establishedPath, 'read')
        }
      }
      if (encoded === undefined) {
        // In the live signing directory the established filename is reserved
        // for native signing enrollment, which may publish it concurrently.
        if (await this.#sharesSigningDirectory(storageDir)) {
          entryPath = secretOnlyPath
        }
      } else if (
        !(await this.#authenticateSecretEntry(storageDir, encoded, establishedPath)) &&
        ((await this.#isNativeSigningEnvelope(encoded)) ||
          (await this.#sharesSigningDirectory(storageDir)) ||
          (await this.#repairCandidateMayExist()))
      ) {
        // A native signing identity owns the established filename, or it may
        // (shared signing directory, or a pending `.keys.wrap.r` repair whose
        // key could own the ciphertext). Select the cross-runtime secret-only
        // namespace instead of overwriting it.
        entryPath = secretOnlyPath
      }
    }
    const encrypted = encryptGcm(key, secret)
    try {
      await fs.writeFile(entryPath, encrypted, { mode: 0o600 })
    } catch (err) {
      throw toFilesystemError(err, 'secret file', entryPath, 'write')
    }
  }

  /**
   * Attempt to read and decrypt the entry for `id` from `storageDir`.
   * Returns `undefined` (rather than throwing) when the entry does not
   * exist in `storageDir`, so callers can probe a fallback location.
   */
  async #tryRetrieveFrom(storageDir: string, id: string): Promise<string | undefined> {
    for (const entryPath of getEntryPaths(storageDir, id)) {
      let encoded: string
      try {
        encoded = await fs.readFile(entryPath, 'utf8')
      } catch (err) {
        if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
          continue
        }
        throw toFilesystemError(err, 'secret file', entryPath, 'read')
      }

      if (entryPath.endsWith(SECRET_SUFFIX)) {
        if (await this.#authenticateSecretEntry(storageDir, encoded, entryPath)) {
          const key = await getOrCreateKey(storageDir)
          try {
            return decryptGcm(key, encoded, entryPath)
          } catch (err) {
            throw new DecryptionError(
              `Failed to decrypt secret: ${err instanceof Error ? err.message : String(err)}`,
              entryPath,
            )
          } finally {
            key.fill(0)
          }
        }
        if (await this.#isNativeSigningEnvelope(encoded)) {
          continue
        }
      }

      const key = await getOrCreateKey(storageDir)
      try {
        return decryptGcm(key, encoded, entryPath)
      } catch (err) {
        throw new DecryptionError(
          `Failed to decrypt secret: ${err instanceof Error ? err.message : String(err)}`,
          entryPath,
        )
      }
    }
    return undefined
  }

  async retrieve(id: string): Promise<string> {
    const fromPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
    if (fromPrimary !== undefined) {
      return fromPrimary
    }

    if (this.#legacyStorageDir !== undefined) {
      const fromLegacy = await this.#tryRetrieveFrom(this.#legacyStorageDir, id)
      if (fromLegacy !== undefined) {
        return fromLegacy
      }
    }

    throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
  }

  async delete(id: string): Promise<void> {
    if (await this.#tryDeleteFrom(this.#storageDir, id)) {
      return
    }

    if (this.#legacyStorageDir !== undefined) {
      if (await this.#tryDeleteFrom(this.#legacyStorageDir, id)) {
        return
      }
    }

    throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
  }

  /** Delete every authenticated secret filename while preserving signing data. */
  async #tryDeleteFrom(storageDir: string, id: string): Promise<boolean> {
    let deleted = false
    const [secretOnlyPath, establishedPath] = getEntryPaths(storageDir, id)
    if (secretOnlyPath === undefined || establishedPath === undefined) {
      throw new FilesystemError('File backend entry namespaces are incomplete.', storageDir, 'read')
    }

    let secretOnlyExists = false
    try {
      await fs.access(secretOnlyPath)
      secretOnlyExists = true
    } catch (err) {
      if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
        throw toFilesystemError(err, 'secret file', secretOnlyPath, 'read')
      }
    }

    let encoded: string
    try {
      encoded = await fs.readFile(establishedPath, 'utf8')
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        if (!secretOnlyExists) {
          return false
        }
        try {
          await fs.unlink(secretOnlyPath)
          return true
        } catch (unlinkError) {
          if (
            unlinkError instanceof Error &&
            'code' in unlinkError &&
            unlinkError.code === 'ENOENT'
          ) {
            return false
          }
          throw toFilesystemError(unlinkError, 'secret file', secretOnlyPath, 'delete')
        }
      }
      throw toFilesystemError(err, 'secret file', establishedPath, 'read')
    }

    if (await this.#authenticateSecretEntry(storageDir, encoded, establishedPath)) {
      try {
        await fs.unlink(establishedPath)
        deleted = true
      } catch (err) {
        if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
          throw toFilesystemError(err, 'secret file', establishedPath, 'delete')
        }
      }
    } else if (await this.#isNativeSigningEnvelope(encoded)) {
      // A native signing identity owns the established filename; keep it.
    } else if (await this.#sharesSigningDirectory(storageDir)) {
      // In the live signing directory an unauthenticated established entry is
      // reserved for signing recovery by layout; only `.sec` is ours.
    } else if (secretOnlyExists) {
      // The older filename may become readable again when key repair or a
      // transient access fault clears. Preserve the current `.sec` value and
      // fail closed rather than reporting deletion that can later resurrect it.
      throw new DecryptionError('Failed to authenticate secret before deletion.', establishedPath)
    } else if (!(await this.#repairCandidateMayExist())) {
      // A corrupt secret with no newer copy: deleting it is the recovery path.
      try {
        await fs.unlink(establishedPath)
        return true
      } catch (err) {
        if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
          return false
        }
        throw toFilesystemError(err, 'secret file', establishedPath, 'delete')
      }
    }

    if (!secretOnlyExists) {
      return deleted
    }
    try {
      await fs.unlink(secretOnlyPath)
      return true
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        return true
      }
      throw toFilesystemError(err, 'secret file', secretOnlyPath, 'delete')
    }
  }

  async exists(id: string): Promise<boolean> {
    if (await this.#entryExists(this.#storageDir, id)) {
      return true
    }
    if (this.#legacyStorageDir !== undefined) {
      return this.#entryExists(this.#legacyStorageDir, id)
    }
    return false
  }

  async #entryExists(storageDir: string, id: string): Promise<boolean> {
    const secretOnlyPath = getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX)
    try {
      await fs.access(secretOnlyPath)
      return true
    } catch {
      // Continue to the established namespace. Retrieval remains the
      // operation that preserves detailed secret-file diagnostics.
    }

    const establishedPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
    let encoded: string
    try {
      encoded = await fs.readFile(establishedPath, 'utf8')
    } catch {
      return false
    }
    if (await this.#authenticateSecretEntry(storageDir, encoded, establishedPath)) {
      return true
    }
    return !(await this.#isNativeSigningEnvelope(encoded))
  }

  async list(): Promise<string[]> {
    const ids = new Set<string>()
    for (const storageDir of [this.#storageDir, this.#legacyStorageDir].filter(
      (dir): dir is string => dir !== undefined,
    )) {
      for (const id of await this.#listEntries(storageDir)) {
        ids.add(id)
      }
    }
    return Array.from(ids)
  }

  async #listEntries(storageDir: string): Promise<string[]> {
    let entries: string[]
    try {
      entries = await fs.readdir(storageDir)
    } catch {
      return []
    }
    const ids = new Set<string>()
    for (const entry of entries) {
      const suffix = [SECRET_ONLY_SUFFIX, SECRET_SUFFIX].find((candidate) =>
        entry.endsWith(candidate),
      )
      if (suffix !== undefined) {
        if (suffix === SECRET_SUFFIX) {
          const entryPath = path.join(storageDir, entry)
          let encoded: string
          try {
            encoded = await fs.readFile(entryPath, 'utf8')
          } catch {
            // Preserve list's established best-effort contract when an entry
            // disappears or becomes unreadable during directory traversal.
            continue
          }
          const authenticated = await this.#authenticateSecretEntry(storageDir, encoded, entryPath)
          if (!authenticated && (await this.#isNativeSigningEnvelope(encoded))) {
            continue
          }
        }
        const id = decodeEntryId(entry.slice(0, -suffix.length))
        if (id !== undefined) {
          ids.add(id)
        }
      }
    }
    return Array.from(ids)
  }

  /** Authenticate an envelope with the directory's existing secret key only. */
  async #authenticateSecretEntry(
    storageDir: string,
    encoded: string,
    entryPath: string,
  ): Promise<boolean> {
    const keyPath = path.join(storageDir, KEY_FILE)
    let key: Buffer
    try {
      key = await fs.readFile(keyPath)
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        return false
      }
      throw toFilesystemError(err, 'encryption key', keyPath, 'read')
    }

    if (!Buffer.isBuffer(key)) {
      return false
    }

    try {
      return authenticateGcm(key, encoded, entryPath)
    } finally {
      key.fill(0)
    }
  }

  /**
   * Whether `storageDir` resolves to the Rust-native signing directory
   * (`<configDir>/signing`). Mirrors Rust's `SigningOverlap::Shared`: there,
   * the established `.enc` name belongs to signing unless it authenticates as
   * a secret, so new and unauthenticated entries use `.sec`.
   */
  async #sharesSigningDirectory(storageDir: string): Promise<boolean> {
    if (this.#configDir === undefined) {
      return false
    }
    const signingDir = path.join(this.#configDir, NATIVE_SIGNING_DIR_NAME)
    if (path.resolve(storageDir) === path.resolve(signingDir)) {
      return true
    }
    const resolve = async (target: string): Promise<string | undefined> => {
      try {
        const resolved = await fs.realpath(target)
        return typeof resolved === 'string' ? resolved : undefined
      } catch {
        return undefined
      }
    }
    const storageReal = await resolve(storageDir)
    if (storageReal === undefined) {
      return false
    }
    const signingReal = await resolve(signingDir)
    if (signingReal !== undefined) {
      return storageReal === signingReal
    }
    // The signing directory may not exist yet; compare against where it will be.
    const configReal = await resolve(this.#configDir)
    return (
      configReal !== undefined && storageReal === path.join(configReal, NATIVE_SIGNING_DIR_NAME)
    )
  }

  /**
   * Mirrors Rust's `LegacyOwnership::Preserve`: while a `.keys.wrap.r` repair
   * candidate exists (or its presence cannot be ruled out), an established
   * entry that does not authenticate as a secret may be candidate-owned
   * signing ciphertext and must be preserved.
   */
  async #repairCandidateMayExist(): Promise<boolean> {
    if (this.#configDir === undefined) {
      return false
    }
    try {
      await fs.access(path.join(this.#configDir, NATIVE_WRAP_REPAIR_FILE))
      return true
    } catch (err) {
      return !(err instanceof Error && 'code' in err && err.code === 'ENOENT')
    }
  }

  /**
   * Authenticate Rust-native signing ciphertext without exposing private key
   * material, under the active wrapping key or a pending repair candidate.
   */
  async #isNativeSigningEnvelope(encoded: string): Promise<boolean> {
    if (this.#configDir === undefined) {
      return false
    }
    for (const name of [NATIVE_WRAP_FILE, NATIVE_WRAP_REPAIR_FILE]) {
      if (await this.#authenticatesNativeSigning(path.join(this.#configDir, name), encoded)) {
        return true
      }
    }
    return false
  }

  async #authenticatesNativeSigning(wrapPath: string, encoded: string): Promise<boolean> {
    let wrapKey: Buffer
    try {
      wrapKey = await fs.readFile(wrapPath)
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        return false
      }
      throw toFilesystemError(err, 'signing wrapping key', wrapPath, 'read')
    }

    if (!Buffer.isBuffer(wrapKey)) {
      return false
    }

    try {
      if (wrapKey.length !== 32) {
        return false
      }
      for (const { digest, info } of NATIVE_SIGNING_HKDF_DERIVATIONS) {
        const sealKey = Buffer.from(
          crypto.hkdfSync(digest, wrapKey, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
        )
        try {
          if (authenticateGcm(sealKey, encoded)) {
            return true
          }
        } finally {
          sealKey.fill(0)
        }
      }
      return false
    } finally {
      wrapKey.fill(0)
    }
  }

  // --- Signing contract (SigningBackend) ---

  /** On-disk path of the encrypted private key for a signing-key id. */
  #signingKeyPath(id: string): string {
    const safeId = Buffer.from(id, 'utf8').toString('hex')
    return path.join(this.#signingDir, `${safeId}.pem.enc`)
  }

  /**
   * Load and decrypt the PKCS#8 private key PEM for `id`, or throw
   * {@link SigningKeyNotFoundError} when no signing key exists under `id`.
   */
  async #loadSigningKeyPem(id: string): Promise<string> {
    const keyPath = this.#signingKeyPath(id)
    let encoded: string
    try {
      encoded = await fs.readFile(keyPath, 'utf8')
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        throw new SigningKeyNotFoundError(
          `Signing key not found: ${displayKeyName(id)}`,
          displayKeyName(id),
        )
      }
      throw toFilesystemError(err, 'signing key', keyPath, 'read')
    }
    const wrapKey = await getOrCreateKey(this.#storageDir, 'atomic')
    try {
      return decryptGcm(wrapKey, encoded)
    } catch (err) {
      throw new DecryptionError(
        `Failed to decrypt signing key: ${err instanceof Error ? err.message : String(err)}`,
        keyPath,
      )
    } finally {
      wrapKey.fill(0)
    }
  }

  async generateSigningKey(id: string, algorithm: SigningAlgorithm): Promise<void> {
    // Runtime guard for JS callers that may bypass the compile-time type.
    if (!SUPPORTED_SIGNING_ALGORITHMS.includes(algorithm)) {
      throw new InvalidAlgorithmError(
        `Unsupported signing algorithm '${algorithm}'. Supported: ${SUPPORTED_SIGNING_ALGORITHMS.join(', ')}.`,
        algorithm,
        [...SUPPORTED_SIGNING_ALGORITHMS],
      )
    }
    await ensureStorageDir(this.#storageDir)
    try {
      await fs.mkdir(this.#signingDir, { recursive: true, mode: 0o700 })
    } catch (err) {
      throw toFilesystemError(err, 'signing-key directory', this.#signingDir, 'create')
    }

    const keyPath = this.#signingKeyPath(id)
    // Never silently replace an existing signing key — a regenerated key would
    // invalidate every previously exported/pinned public key (a signature-trust
    // break). Probe for an existing key, but distinguish the three outcomes:
    //   - access() succeeds        -> a key exists; refuse (already-exists).
    //   - access() fails w/ ENOENT -> confirmed absent; safe to generate.
    //   - access() fails otherwise -> a transient/permission fault (e.g. EACCES).
    //     Treating that as "absent" could clobber an existing key, so surface it
    //     as a typed FilesystemError instead of proceeding.
    let keyExists = false
    try {
      await fs.access(keyPath)
      keyExists = true
    } catch (err) {
      if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
        throw toFilesystemError(err, 'signing key', keyPath, 'read')
      }
      // ENOENT: confirmed absent — fall through to generation.
    }
    if (keyExists) {
      throw new SigningKeyAlreadyExistsError(
        `Signing key already exists: ${displayKeyName(id)}`,
        displayKeyName(id),
      )
    }

    const { privateKey } = crypto.generateKeyPairSync(ML_DSA_87_KEY_TYPE)
    const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    const wrapKey = await getOrCreateKey(this.#storageDir, 'atomic')
    let encrypted: string
    try {
      encrypted = encryptGcm(wrapKey, pkcs8Pem)
    } finally {
      wrapKey.fill(0)
    }
    if (!(await writeFileIfAbsent(keyPath, encrypted, 'signing key'))) {
      throw new SigningKeyAlreadyExistsError(
        `Signing key already exists: ${displayKeyName(id)}`,
        displayKeyName(id),
      )
    }
  }

  /**
   * Load, decrypt, and parse the private key for `id` into a `KeyObject`.
   *
   * A parse failure means the decrypted-at-rest material is corrupt or tampered
   * (it decrypted cleanly but is not a valid PKCS#8 private key). A key of any
   * type other than ML-DSA-87 — such as a classical Ed25519 key written by an
   * earlier version — is refused the same way, so it can never be used to sign.
   * Both are translated into a typed {@link InvalidKeyMaterialError} — never
   * allowed to surface as a raw Node crypto exception — and the message never
   * echoes any part of the key material.
   */
  async #loadSigningKeyObject(id: string): Promise<crypto.KeyObject> {
    const pkcs8Pem = await this.#loadSigningKeyPem(id)
    let key: crypto.KeyObject | undefined
    try {
      key = crypto.createPrivateKey(pkcs8Pem)
    } catch {
      key = undefined
    }
    if (key?.asymmetricKeyType !== ML_DSA_87_KEY_TYPE) {
      throw new InvalidKeyMaterialError(
        `The stored signing key for "${displayKeyName(id)}" is not a valid ML-DSA-87 private key. ` +
          'It may be corrupt or tampered, or it may be a classical (Ed25519) key from an earlier ' +
          'version, which is no longer supported: delete it and create a new key.',
      )
    }
    return key
  }

  async getPublicKey(id: string): Promise<SigningPublicKey> {
    const privateKey = await this.#loadSigningKeyObject(id)
    const publicKey = crypto.createPublicKey(privateKey)
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' })
    return {
      publicKeyPem,
      algorithm: 'ML-DSA-87',
      kid: computeKid(spkiDer),
    }
  }

  async signWithKey(id: string, data: Buffer): Promise<Buffer> {
    const privateKey = await this.#loadSigningKeyObject(id)
    // ML-DSA: the algorithm is implicit in the key, so pass null. Node signs
    // with the FIPS 204 hedged variant and an empty context, as JOSE requires.
    return crypto.sign(null, data, privateKey)
  }
}
