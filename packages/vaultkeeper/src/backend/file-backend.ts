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
 * @remarks Back-compat (issues #99 and #392)
 * When no explicit `path` is configured, `retrieve` and `exists` fall back to
 * the former default, `$HOME/.vaultkeeper/file`, and `list` includes IDs from
 * both directories. `store` targets the current directory. `delete` clears
 * both lookup locations, so deleting a newer record cannot expose a retired
 * record with the same ID. If the legacy location cannot be probed or
 * unlinked, `delete` still publishes the suppression marker and removes the
 * current entry before surfacing the legacy error. The fallback applies only
 * when the config directory is the machine default; a custom config directory
 * never reads or deletes the legacy store.
 */

import { realpathSync } from 'node:fs'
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
import { encryptGcm, decryptGcm, getOrCreateWrapKey, writeFileIfAbsent } from '../util/at-rest.js'
import { getDefaultConfigDir, getPlatformDefaultConfigDir } from '../config.js'
import type { ListableBackend, SigningBackend } from './types.js'
import type { SigningAlgorithm, SigningPublicKey } from '../types.js'
import type { WrapKeyPublication } from '../util/at-rest.js'

const STORAGE_DIR_NAME = 'file'
const KEY_FILE = '.key'
/** Persistent metadata marker that suppresses the retired fallback location. */
const DELETED_ENTRY_SUFFIX = '.del'
/** Versioned payload for suppression markers created without an entry to move. */
const DELETED_ENTRY_MARKER = 'vaultkeeper:file-deleted:v1\n'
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
 * Pre-#99 default storage directory, kept for lookup and deletion of legacy secrets.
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

/**
 * Decide whether two configured directories currently name the same store.
 *
 * Deletion must not unlink twice through aliases: the second unlink could
 * remove a replacement created after the first. Missing paths are treated as
 * distinct so the entry-level operation remains responsible for its errors.
 */
async function sameStorageDirectory(first: string, second: string): Promise<boolean> {
  if (first === second) {
    return true
  }

  try {
    const [firstRealPath, secondRealPath] = await Promise.all([
      fs.realpath(first),
      fs.realpath(second),
    ])
    return firstRealPath === secondRealPath
  } catch {
    // Let unlink handle missing directories and report errors for the entry path.
    return false
  }
}

/** Classify an entry from metadata without opening a file or following a link. */
async function entryKind(entryPath: string): Promise<'missing' | 'symlink' | 'other'> {
  try {
    const entry = await fs.lstat(entryPath)
    if (entry.isSymbolicLink()) return 'symlink'
    return 'other'
  } catch (err) {
    if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
      return 'missing'
    }
    throw err
  }
}

function getEntryPath(storageDir: string, id: string): string {
  const safeId = Buffer.from(id, 'utf8').toString('hex')
  return path.join(storageDir, `${safeId}.enc`)
}

/** Return the tombstone path paired with an encrypted entry. */
function getDeletionPath(storageDir: string, id: string): string {
  const safeId = Buffer.from(id, 'utf8').toString('hex')
  return path.join(storageDir, `${safeId}${DELETED_ENTRY_SUFFIX}`)
}

/** Collision retries for a stage name; short targets have a small namespace. */
const STAGE_ATTEMPTS = 8

/**
 * Exclusively create a private stage beside `targetPath`. A name collision
 * with another publication retries instead of truncating that writer's
 * stage, so cleanup only ever removes a stage this call created.
 */
async function reserveStage(
  storageDir: string,
  targetPath: string,
  description: string,
): Promise<{ stagePath: string; stage: Awaited<ReturnType<typeof fs.open>> }> {
  const targetName = path.basename(targetPath)
  for (let attempt = 1; ; attempt++) {
    // Keep the sibling no longer than the target so atomic publication does not
    // reduce the backend's macOS path limit. Base64url contains no dot, so the
    // stage cannot masquerade as an encrypted entry during listing.
    const stagePath = path.join(
      storageDir,
      crypto.randomBytes(targetName.length).toString('base64url').slice(0, targetName.length),
    )
    try {
      return { stagePath, stage: await fs.open(stagePath, 'wx', 0o600) }
    } catch (err) {
      const collision = err instanceof Error && 'code' in err && err.code === 'EEXIST'
      if (collision && attempt < STAGE_ATTEMPTS) continue
      throw toFilesystemError(err, description, targetPath, 'write')
    }
  }
}

/** Atomically replace one store file without following the target path. */
async function publishFileAt(
  storageDir: string,
  targetPath: string,
  contents: string,
  description: string,
): Promise<void> {
  await ensureStorageDir(storageDir)
  const { stagePath, stage } = await reserveStage(storageDir, targetPath, description)
  let published = false
  try {
    try {
      await stage.writeFile(contents)
    } finally {
      await stage.close()
    }
    await fs.rename(stagePath, targetPath)
    published = true
  } catch (err) {
    throw toFilesystemError(err, description, targetPath, 'write')
  } finally {
    if (!published) await fs.unlink(stagePath).catch(() => undefined)
  }
}

/** Unlink a current entry this delete owns; a concurrent removal is success. */
async function unlinkIfPresent(entryPath: string): Promise<void> {
  try {
    await fs.unlink(entryPath)
  } catch (err) {
    if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
      throw toFilesystemError(err, 'secret file', entryPath, 'delete')
    }
  }
}

/** Suppress legacy fallback when no current directory entry can be moved. */
async function publishDeletionMarker(storageDir: string, id: string): Promise<void> {
  await publishFileAt(
    storageDir,
    getDeletionPath(storageDir, id),
    DELETED_ENTRY_MARKER,
    'deletion marker',
  )
}

/**
 * Move a current link out of the active namespace without following it,
 * then replace it with the versioned marker. The destination remains as
 * durable evidence that an absent current entry must not resume lookup in the
 * retired legacy directory. A later store is visible at `.enc` without
 * removing that evidence.
 */
async function moveCurrentToDeletionState(storageDir: string, id: string): Promise<void> {
  const currentPath = getEntryPath(storageDir, id)
  const deletionPath = getDeletionPath(storageDir, id)
  try {
    await fs.rename(currentPath, deletionPath)
  } catch (err) {
    if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
      await publishDeletionMarker(storageDir, id)
      return
    }
    throw toFilesystemError(err, 'deletion marker', deletionPath, 'write')
  }
  // Replace the moved link with the versioned marker so `.del` never keeps a
  // reference to (or, if misclassified, the bytes of) any ciphertext.
  await publishDeletionMarker(storageDir, id)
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
 * Compare config directories by identity, not spelling: a trailing slash, a
 * `.` segment or a symlink to the default directory is the same store. A
 * directory that doesn't exist yet is compared by its resolved path, unless
 * its spelling contains `..`.
 */
function sameConfigDir(a: string, b: string): boolean {
  const canonical = (dir: string): string | undefined => {
    try {
      // `.native` returns the on-disk spelling on case-insensitive
      // filesystems (APFS, NTFS), matching Rust's `fs::canonicalize`; the JS
      // implementation keeps the caller's case and would misclassify
      // `~/.config/VaultKeeper` as an isolated directory.
      return realpathSync.native(dir)
    } catch {
      // A missing directory compares by spelling. Lexically collapsing `..`
      // could disagree with the kernel when a parent is a symlink, so such a
      // spelling never matches.
      return /(^|[\\/])\.\.([\\/]|$)/.test(dir) ? undefined : path.resolve(dir)
    }
  }
  const left = canonical(a)
  return left !== undefined && left === canonical(b)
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
  /** Directory holding encrypted signing-key private material. */
  readonly #signingDir: string
  /**
   * Legacy lookup and deletion directory for the default backend. An explicit
   * `storageDir` limits all operations to that directory.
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
    const resolvedConfigDir = configDir ?? getDefaultConfigDir()
    this.#storageDir = resolveStorageDir(storageDir, resolvedConfigDir)
    // Legacy fallback is migration behavior for the machine-default store,
    // not permission to cross a caller-selected config isolation boundary.
    this.#legacyStorageDir =
      storageDir === undefined && sameConfigDir(resolvedConfigDir, getPlatformDefaultConfigDir())
        ? legacyStorageDir()
        : undefined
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
    const entryPath = getEntryPath(storageDir, id)
    const encrypted = encryptGcm(key, secret)
    // Rename is the publication point: readers never observe partial
    // ciphertext, and an existing link is replaced instead of followed.
    await publishFileAt(storageDir, entryPath, encrypted, 'secret file')
  }

  /**
   * Attempt to read and decrypt the entry for `id` from `storageDir`.
   * Returns `undefined` (rather than throwing) when the entry does not
   * exist in `storageDir`, so callers can probe a fallback location.
   */
  async #tryRetrieveFrom(storageDir: string, id: string): Promise<string | undefined> {
    const entryPath = getEntryPath(storageDir, id)

    let encoded: string
    try {
      encoded = await fs.readFile(entryPath, 'utf8')
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        return undefined
      }
      throw toFilesystemError(err, 'secret file', entryPath, 'read')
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

  async retrieve(id: string): Promise<string> {
    const fromPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
    if (fromPrimary !== undefined) {
      return fromPrimary
    }
    if (await FileBackend.#deletionMarkerExists(this.#storageDir, id)) {
      // A store may publish after the first current read but before this
      // marker probe. Current storage always outranks fallback suppression.
      const concurrentPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
      if (concurrentPrimary !== undefined) return concurrentPrimary
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }

    if (this.#legacyStorageDir !== undefined) {
      const fromLegacy = await this.#tryRetrieveFrom(this.#legacyStorageDir, id)
      if (fromLegacy !== undefined) {
        // The marker is monotonic: stores publish a preferred `.enc` without
        // erasing it. Rechecking therefore detects every deletion that became
        // authoritative while this fallback read was in flight.
        if (await FileBackend.#deletionMarkerExists(this.#storageDir, id)) {
          const concurrentPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
          if (concurrentPrimary !== undefined) return concurrentPrimary
          throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
        }
        return fromLegacy
      }
      // Legacy removal and current publication can cross after both initial
      // probes. A final current read preserves continuous availability across
      // that handoff without ever releasing the retired fallback value.
      const concurrentPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
      if (concurrentPrimary !== undefined) return concurrentPrimary
    }

    throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
  }

  async delete(id: string): Promise<void> {
    const currentPath = getEntryPath(this.#storageDir, id)
    const legacyStorageDir = this.#legacyStorageDir
    if (
      legacyStorageDir === undefined ||
      (await sameStorageDirectory(this.#storageDir, legacyStorageDir))
    ) {
      let currentKind: Awaited<ReturnType<typeof entryKind>>
      try {
        currentKind = await entryKind(currentPath)
      } catch (err) {
        throw toFilesystemError(err, 'secret file', currentPath, 'delete')
      }
      if (currentKind === 'missing') {
        throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
      }
      try {
        await fs.unlink(currentPath)
        return
      } catch (err) {
        if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
          throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
        }
        throw toFilesystemError(err, 'secret file', currentPath, 'delete')
      }
    }

    const legacyPath = getEntryPath(legacyStorageDir, id)
    let currentKind: Awaited<ReturnType<typeof entryKind>>
    let legacyKind: Awaited<ReturnType<typeof entryKind>>
    try {
      currentKind = await entryKind(currentPath)
    } catch (err) {
      throw toFilesystemError(err, 'secret file', currentPath, 'delete')
    }
    try {
      legacyKind = await entryKind(legacyPath)
    } catch (err) {
      // A broken legacy store (EACCES, ENOTDIR, ...) must not make the
      // requested id unrevocable. The marker suppresses any legacy copy for
      // every reader, so the current entry is removed and the probe failure is
      // then surfaced: the id is no longer retrievable, but a copy may remain
      // on disk and the caller must learn that cleanup was incomplete. If the
      // marker cannot be published, the current entry is left untouched so
      // the delete stays retryable without exposing the retired value.
      //
      // A current link is moved atomically, as in the normal link branch: a
      // dangling link already reads as absent, so a marker followed by a
      // separate unlink could erase a store published after that observation.
      const legacyError = toFilesystemError(err, 'secret file', legacyPath, 'delete')
      if (currentKind === 'symlink') {
        await moveCurrentToDeletionState(this.#storageDir, id)
      } else {
        await publishDeletionMarker(this.#storageDir, id)
        if (currentKind !== 'missing') await unlinkIfPresent(currentPath)
      }
      throw legacyError
    }

    if (currentKind === 'missing' && legacyKind === 'missing') {
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }

    // A missing current entry or a link requires durable suppression of the
    // retired lookup location. A link is moved atomically so the rename is its
    // only removal event; a later `.enc` store remains authoritative.
    const markerRequired =
      legacyKind !== 'missing' && (currentKind === 'missing' || currentKind === 'symlink')
    if (markerRequired) {
      if (currentKind === 'symlink') {
        await moveCurrentToDeletionState(this.#storageDir, id)
      } else {
        await publishDeletionMarker(this.#storageDir, id)
      }
    }

    if (legacyKind !== 'missing') {
      try {
        await fs.unlink(legacyPath)
      } catch (err) {
        if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) {
          // A legacy unlink failure must not leave the requested id
          // retrievable. Suppress the legacy copy durably, remove the current
          // entry this delete owns, then report the failure.
          const legacyError = toFilesystemError(err, 'secret file', legacyPath, 'delete')
          if (!markerRequired) {
            await publishDeletionMarker(this.#storageDir, id)
            if (currentKind !== 'missing') await unlinkIfPresent(currentPath)
          }
          throw legacyError
        }
      }
    }

    // The persistent marker suppresses only fallback. Any current `.enc`
    // published before or after it remains visible and must survive.
    if (markerRequired) return

    // The snapshot decides whether this delete owns the current entry. A
    // store that creates a previously absent current entry after the snapshot
    // is newer and must survive; an entry present at the snapshot is removed
    // after the legacy copy so fallback can never resurface old data between
    // the two unlinks.
    if (currentKind !== 'missing') await unlinkIfPresent(currentPath)
  }

  async exists(id: string): Promise<boolean> {
    if (await FileBackend.#entryExists(this.#storageDir, id)) return true
    if (await FileBackend.#deletionMarkerExists(this.#storageDir, id)) {
      // Preserve current-entry precedence when a store overlaps the marker
      // probe after the first metadata check reported absence.
      return FileBackend.#entryExists(this.#storageDir, id)
    }
    if (this.#legacyStorageDir === undefined) return false
    if (await FileBackend.#entryExists(this.#legacyStorageDir, id)) return true
    // Recheck current after a negative legacy probe: a store may have
    // completed while deletion retired the fallback location.
    return FileBackend.#entryExists(this.#storageDir, id)
  }

  /** Preserve the backend's historical metadata-only presence probe. */
  static async #entryExists(storageDir: string, id: string): Promise<boolean> {
    try {
      await fs.access(getEntryPath(storageDir, id))
      return true
    } catch {
      return false
    }
  }

  /** Probe deletion authority from metadata without opening any payload. */
  static async #deletionMarkerExists(storageDir: string, id: string): Promise<boolean> {
    const deletionPath = getDeletionPath(storageDir, id)
    try {
      await fs.lstat(deletionPath)
      return true
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') return false
      throw toFilesystemError(err, 'deletion marker', deletionPath, 'read')
    }
  }

  async list(): Promise<string[]> {
    // With fallback active, the current directory carries the suppression
    // markers, so only its absence may read as empty. Any other failure must
    // surface rather than merge legacy IDs without the markers that retire them.
    const current = await FileBackend.#listEntries(
      this.#storageDir,
      this.#legacyStorageDir !== undefined,
    )
    const ids = new Set(current.present)
    if (this.#legacyStorageDir !== undefined) {
      const legacy = await FileBackend.#listEntries(this.#legacyStorageDir, false)
      for (const id of legacy.present) {
        if (!current.deleted.has(id)) ids.add(id)
      }
    }
    return Array.from(ids)
  }

  /** Return entry and tombstone ids from filenames without opening payloads. */
  static async #listEntries(
    storageDir: string,
    strict: boolean,
  ): Promise<{ present: Set<string>; deleted: Set<string> }> {
    let entries: string[]
    try {
      entries = await fs.readdir(storageDir)
    } catch (err) {
      const missing = err instanceof Error && 'code' in err && err.code === 'ENOENT'
      if (strict && !missing) {
        throw toFilesystemError(err, 'secret store directory', storageDir, 'read')
      }
      // An unreadable legacy directory only hides retired IDs; it never
      // resurfaces one the current directory suppresses.
      return { present: new Set(), deleted: new Set() }
    }
    const present = new Set<string>()
    const deleted = new Set<string>()
    for (const filename of entries) {
      if (filename.endsWith('.enc')) {
        present.add(Buffer.from(filename.slice(0, -4), 'hex').toString('utf8'))
      } else if (filename.endsWith(DELETED_ENTRY_SUFFIX)) {
        deleted.add(
          Buffer.from(filename.slice(0, -DELETED_ENTRY_SUFFIX.length), 'hex').toString('utf8'),
        )
      }
    }
    return { present, deleted }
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
