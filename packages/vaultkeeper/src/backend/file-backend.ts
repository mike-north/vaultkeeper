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
 *   v2:<iv>:<authTag>:<ciphertext>, authenticated with the entry ID.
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
  AuthorizationDeniedError,
} from '../errors.js'
import {
  encryptGcm,
  decryptGcm,
  encryptEntry,
  decryptEntry,
  entryIdFromPath,
  authenticateGcm,
  isGcmEnvelope,
  mayDecryptAsGcmEnvelope,
  openWrapKeyUnlessSealed,
  hardLinkedFile,
  readFileThroughHandle,
  readRegularFile,
  readWrapKey,
  replaceFile,
} from '../util/at-rest.js'
import { decodeKeyFileForProof } from '../util/key-unlock.js'
import { afterPublicationSettles, makeOwnerOnlyDir, publishKeyFile } from '../util/publish-file.js'
import { getDefaultConfigDir, getPlatformDefaultConfigDir } from '../config.js'
import {
  migrateFileEntries,
  backupsForDeletion,
  removeMigrationBackup,
  withFileWriter,
} from './file-migration.js'
import type { FileStoreMigrationReport } from '../file-store-migration.js'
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
 * Persistent marker that suppresses the retired fallback location for one ID.
 * It holds a versioned payload, never ciphertext, so it is not a record sealed
 * under the store's key.
 */
const DELETED_ENTRY_SUFFIX = '.del'
/** Versioned payload of a legacy-suppression marker. */
const DELETED_ENTRY_MARKER = 'vaultkeeper:file-deleted:v1\n'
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
 * Pre-#99 default storage directory, kept for lookup and deletion of legacy secrets.
 *
 * @remarks
 * Computed lazily (not as a module-level constant) so it reflects
 * `os.homedir()` at construction time rather than at module load time —
 * matching the existing lazy-resolution pattern the rest of this module
 * relies on for testability.
 */
function legacyStorageDir(): string | undefined {
  // `os.homedir()` returns '' when HOME is set but empty. A relative legacy
  // directory would resolve against the cwd, so no account store is known.
  const home = os.homedir()
  if (home === '' || !path.isAbsolute(home)) return undefined
  return path.join(home, '.vaultkeeper', 'file')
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

/** Return the legacy-suppression marker for `id`; it covers every filename. */
function getDeletionPath(storageDir: string, id: string): string {
  return getEntryPath(storageDir, id, DELETED_ENTRY_SUFFIX)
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

/**
 * Compare config directories by identity, not spelling: a trailing slash, a
 * `.` segment or a symlink to the default directory is the same store. A
 * directory that doesn't exist yet resolves its nearest existing ancestor
 * and re-appends the missing tail, unless that tail contains `..`.
 */
function sameConfigDir(a: string, b: string): boolean {
  const left = canonicalConfigDir(a)
  return left !== undefined && left === canonicalConfigDir(b)
}

/**
 * Resolve `dir` through the filesystem as far as it exists. `undefined` when
 * no ancestor resolves, a lookup fails other than by absence, or the missing
 * tail contains `..` (collapsing it lexically could disagree with the kernel
 * once a parent is created as a symlink).
 */
function canonicalConfigDir(dir: string): string | undefined {
  // Not `path.resolve`: it would collapse `..` lexically before the walk.
  let current = path.isAbsolute(dir) ? dir : `${process.cwd()}${path.sep}${dir}`
  const tail: string[] = []
  for (;;) {
    try {
      // `.native` returns the on-disk spelling on case-insensitive
      // filesystems (APFS, NTFS), matching Rust's `fs::canonicalize`; the JS
      // implementation keeps the caller's case and would misclassify
      // `~/.config/VaultKeeper` as an isolated directory.
      return path.join(realpathSync.native(current), ...tail.reverse())
    } catch (err) {
      if (!isMissing(err)) return undefined
    }
    const name = path.basename(current)
    const parent = path.dirname(current)
    if (name === '..' || parent === current) return undefined
    if (name !== '.' && name !== '') tail.push(name)
    current = parent
  }
}

/** Decode a filename stem only when it is canonical hex for valid UTF-8. */
function decodeEntryId(encodedId: string): string | undefined {
  if (!/^(?:[0-9a-fA-F]{2})*$/u.test(encodedId)) {
    return undefined
  }
  try {
    // Keep a leading U+FEFF: it is part of the ID, which the Rust backend
    // also preserves, and stripping it would name a different entry.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
      Buffer.from(encodedId, 'hex'),
    )
  } catch {
    return undefined
  }
}

function isMissing(err: unknown): boolean {
  return err instanceof Error && 'code' in err && err.code === 'ENOENT'
}

/** A file store entry that is a link or a special file is never followed. */
function notRegularFileError(entryPath: string, resource: string): FilesystemError {
  return new FilesystemError(
    `Refusing to use ${resource} at ${entryPath}: it is not a regular file in the store directory`,
    entryPath,
    'read',
    Object.assign(new Error('Not a regular file'), { code: 'ELOOP' }),
  )
}

function isNotRegularFileError(err: unknown): err is FilesystemError {
  return err instanceof FilesystemError && err.code === 'ELOOP'
}

/** Tell the caller how to finish a delete refused at a linked current entry. */
function linkedEntryDeleteError(err: FilesystemError): FilesystemError {
  return new FilesystemError(
    `Refusing to delete the file store entry at ${err.path}: it is not a regular file in the store directory. ` +
      'Remove the link, then run delete again.',
    err.path,
    err.permission,
    err,
  )
}

/**
 * Whether a regular file exists at `entryPath`, without following a link.
 *
 * @remarks
 * Whoever can write a configured storage directory could otherwise plant a
 * link that makes a secret operation read or replace a file elsewhere, such
 * as a native signing identity or wrapping key in the config directory.
 */
async function regularEntryExists(entryPath: string, resource: string): Promise<boolean> {
  const stats = await checkedEntryMetadata(entryPath, resource)
  if (stats === undefined) return false
  if (!stats.isFile()) throw notRegularFileError(entryPath, resource)
  return true
}

/** Inspect the leaf without opening its payload. A temporary publisher alias
 * must be gone before this entry can authorize a replacement or removal. */
async function checkedEntryMetadata(entryPath: string, resource: string) {
  const inspect = async () => {
    try {
      return await fs.lstat(entryPath)
    } catch (err) {
      if (isMissing(err)) return undefined
      throw toFilesystemError(err, resource, entryPath, 'read')
    }
  }
  const initial = await inspect()
  if (!(initial?.isFile() && initial.nlink > 1)) return initial
  return afterPublicationSettles(entryPath, async () => {
    const settled = await inspect()
    if (settled?.isFile() && settled.nlink > 1) throw hardLinkedFile(entryPath, resource)
    return settled
  })
}

/**
 * Read a regular file, or return `undefined` when it is absent. A link or
 * special file is refused instead of followed, including one swapped in after
 * an earlier check: the read goes through a handle opened without following
 * links. Writes never go through an entry either: they are published by
 * rename (see {@link replaceFile}).
 */
async function readRegularEntry(entryPath: string, resource: string): Promise<Buffer | undefined> {
  return readRegularFile(entryPath, resource)
}

/** Remove a directory entry, reporting whether this call removed it. */
async function unlinkIfPresent(entryPath: string, resource = 'secret file'): Promise<boolean> {
  await checkedEntryMetadata(entryPath, resource)
  try {
    await fs.unlink(entryPath)
    return true
  } catch (err) {
    if (isMissing(err)) return false
    const detail = err instanceof Error ? err.message : String(err)
    throw new FilesystemError(
      `Failed to delete ${resource} at ${entryPath}: ${detail}. Check the file and directory permissions and retry deletion.`,
      entryPath,
      'delete',
      err,
    )
  }
}

/** Suppress the legacy fallback for `id` for every reader. */
async function publishDeletionMarker(storageDir: string, id: string): Promise<void> {
  // Readers test only that the marker name is occupied, so any existing entry
  // (even a directory a rename could not replace) already suppresses.
  if (await deletionMarkerExists(storageDir, id)) return
  await ensureStorageDir(storageDir)
  // An exclusively created private stage is renamed into place, so the
  // marker never holds anything but its versioned payload.
  await replaceFile(getDeletionPath(storageDir, id), DELETED_ENTRY_MARKER, 'deletion marker')
}

/** Probe deletion authority from metadata without opening any payload. */
async function deletionMarkerExists(storageDir: string, id: string): Promise<boolean> {
  const deletionPath = getDeletionPath(storageDir, id)
  try {
    await fs.lstat(deletionPath)
    return true
  } catch (err) {
    if (isMissing(err)) return false
    throw toFilesystemError(err, 'deletion marker', deletionPath, 'read')
  }
}

async function ensureStorageDir(storageDir: string): Promise<void> {
  try {
    await makeOwnerOnlyDir(storageDir)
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

/**
 * Ordinary secrets and signing identities share one wrapping key and repair
 * candidate. Both kinds of record are sealed under it, so the key is never
 * created or repaired while either exists.
 *
 * @param isSigningEntry - Whether an established `.enc` entry in
 * `storageDir` is proven to be a Rust-native signing identity: it
 * authenticates under the seal key derived from `.keys.wrap` or its
 * `.keys.wrap.r` repair candidate, so it is not sealed under this key.
 * Mirrors Rust. Failing to authenticate under this store's own key is no
 * such proof (while that key is missing or malformed nothing authenticates
 * under it), so an entry it cannot prove still counts as a record.
 */
async function getOrCreateKey(
  storageDir: string,
  isSigningEntry: (entryPath: string) => Promise<boolean>,
  dangerouslySkipAclCheck: boolean,
  publication: WrapKeyPublication = 'ordinary',
  keyWasMissing = false,
): Promise<Buffer> {
  // Creation publishes by hard link (or a `.vkl`-guarded rename) and repair by
  // rename, which never write through a link, and the key and its repair
  // candidate are read without following one (see readRegularFile).
  return openWrapKeyUnlessSealed(
    path.join(storageDir, KEY_FILE),
    publication,
    path.join(storageDir, KEY_REPAIR_FILE),
    {
      dirs: [
        {
          path: storageDir,
          suffixes: [SECRET_SUFFIX, SECRET_ONLY_SUFFIX],
          isForeign: isSigningEntry,
        },
        { path: path.join(storageDir, SIGNING_DIR_NAME), suffixes: [SECRET_SUFFIX] },
      ],
    },
    { noFollow: true, dangerouslySkipAclCheck, keyWasMissing },
  )
}

/** Read the store's existing key without following a link, never creating one. */
async function readStoreKey(storageDir: string): Promise<Buffer> {
  return readWrapKey(path.join(storageDir, KEY_FILE), { noFollow: true })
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
  /** Config root containing Rust-native signing wrapping state. */
  readonly #configDir: string
  /** Directory holding encrypted signing-key private material. */
  readonly #signingDir: string
  /** Caller opt-in to continue when macOS ACL removal is unavailable. */
  readonly #dangerouslySkipAclCheck: boolean
  /**
   * Legacy lookup and deletion directory for the machine-default backend.
   * `undefined` when an explicit `storageDir` or a custom config directory
   * was given: those never read or delete the legacy store.
   */
  readonly #legacyStorageDir: string | undefined

  /**
   * @param storageDir - Directory in which encrypted secrets are stored.
   *   Sourced from `BackendConfig.path`. Defaults to `<configDir>/file`.
   * @param configDir - Resolved config directory, used to compute the
   *   default `storageDir` when one is not explicitly provided, and to locate
   *   the native signing directory and wrapping keys whose entries a secret
   *   operation must never claim. Defaults to `getDefaultConfigDir()`, also
   *   when `storageDir` is given, so an explicit storage path keeps that
   *   protection.
   * @param dangerouslySkipAclCheck - Explicit waiver of staging ACL removal.
   */
  constructor(storageDir?: string, configDir?: string, dangerouslySkipAclCheck = false) {
    this.#dangerouslySkipAclCheck = dangerouslySkipAclCheck
    this.#configDir = configDir ?? getDefaultConfigDir()
    this.#storageDir = resolveStorageDir(storageDir, this.#configDir)
    // Legacy fallback is migration behavior for the machine-default store,
    // not permission to cross a caller-selected config isolation boundary.
    this.#legacyStorageDir =
      storageDir === undefined && sameConfigDir(this.#configDir, getPlatformDefaultConfigDir())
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
    // Probe first-use absence before queuing. Enrollment checks for sealed
    // records under the lock and an exclusive publish adopts a key created
    // by the preceding writer. An existing key is opened under the lock.
    const keyWasMissing = await readFileThroughHandle(
      path.join(storageDir, KEY_FILE),
      'store key',
      {
        maxBytes: 0,
        settleHardLinks: false,
      },
    ).then(
      ({ kind }) => kind === 'absent',
      () => false,
    )
    return withFileWriter(storageDir, (resolved) =>
      this.#storeSecret(resolved, id, secret, keyWasMissing && resolved === storageDir),
    )
  }

  /** Store while registered with the primary directory's migration lock. */
  async #storeSecret(
    storageDir: string,
    id: string,
    secret: string,
    keyWasMissing: boolean,
  ): Promise<void> {
    const secretOnlyPath = getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX)
    let entryPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
    if (await regularEntryExists(secretOnlyPath, 'secret file')) {
      // Preserve the namespace chosen by the Rust backend when updating a
      // cross-runtime entry; creating a second `.enc` entry would make the
      // older `.sec` value continue to win on reads.
      entryPath = secretOnlyPath
    } else {
      const existing = await readRegularEntry(entryPath, 'secret file')
      if (existing === undefined) {
        // In the live signing directory the established filename is reserved
        // for native signing enrollment, which may publish it concurrently.
        if (await this.#sharesSigningDirectory(storageDir)) {
          entryPath = secretOnlyPath
        }
      } else if (
        (await this.#classifyEstablished(storageDir, existing.toString('utf8'), entryPath)) ===
        'reserved'
      ) {
        // A native signing identity owns the established filename, or may own
        // it. Select the cross-runtime secret-only namespace instead.
        entryPath = secretOnlyPath
      }
    }
    const key = await getOrCreateKey(
      storageDir,
      (entryPath) => this.#isProvenSigningEntry(entryPath),
      this.#dangerouslySkipAclCheck,
      'ordinary',
      keyWasMissing,
    )
    let encrypted: string
    try {
      encrypted = encryptEntry(key, id, secret)
    } finally {
      key.fill(0)
    }
    // Confirm the actual destination before replacement, including a .sec
    // selected because the older namespace was reserved.
    await replaceFile(entryPath, encrypted, 'secret file', async () => {
      await checkedEntryMetadata(entryPath, 'secret file')
    })
  }

  /**
   * Attempt to read and decrypt the entry for `id` from `storageDir`.
   * Returns `undefined` (rather than throwing) when the entry does not
   * exist in `storageDir`, so callers can probe a fallback location.
   */
  async #tryRetrieveFrom(storageDir: string, id: string): Promise<string | undefined> {
    for (const entryPath of getEntryPaths(storageDir, id)) {
      const data = await readRegularEntry(entryPath, 'secret file')
      if (data === undefined) {
        continue
      }
      const encoded = data.toString('utf8')
      if (
        entryPath.endsWith(SECRET_SUFFIX) &&
        (await this.#classifyEstablished(storageDir, encoded, entryPath)) === 'reserved'
      ) {
        // Not a secret: return not-found before any key state is created.
        continue
      }

      // Reading never creates or repairs the key the entry was sealed under.
      const key = await readStoreKey(storageDir)
      try {
        return decryptEntry(key, id, encoded, entryPath)
      } catch (err) {
        throw new DecryptionError(
          `Failed to decrypt secret: ${err instanceof Error ? err.message : String(err)}`,
          entryPath,
        )
      } finally {
        key.fill(0)
      }
    }
    return undefined
  }

  async retrieve(id: string): Promise<string> {
    const fromPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
    if (fromPrimary !== undefined) {
      return fromPrimary
    }
    if (this.#legacyStorageDir === undefined) {
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }
    if (await deletionMarkerExists(this.#storageDir, id)) {
      // A store may publish after the first current read but before this
      // marker probe. Current storage always outranks fallback suppression.
      const concurrentPrimary = await this.#tryRetrieveFrom(this.#storageDir, id)
      if (concurrentPrimary !== undefined) return concurrentPrimary
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }

    const fromLegacy = await this.#tryRetrieveFrom(this.#legacyStorageDir, id)
    if (fromLegacy !== undefined) {
      // The marker is monotonic: stores publish a preferred entry without
      // erasing it. Rechecking therefore detects every deletion that became
      // authoritative while this fallback read was in flight.
      if (await deletionMarkerExists(this.#storageDir, id)) {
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

    throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
  }

  async delete(id: string): Promise<void> {
    await ensureStorageDir(this.#storageDir)
    return withFileWriter(this.#storageDir, async (storageDir) => {
      const backups = await backupsForDeletion(storageDir, id, true)
      try {
        await this.#deleteSecret(storageDir, id)
      } catch (error) {
        if (!(error instanceof SecretNotFoundError) || backups.length === 0) throw error
      }
      for (const backup of backups) await removeMigrationBackup(backup)
    })
  }

  /** Retire current and fallback lookup names while registered as a writer. */
  async #deleteSecret(storageDir: string, id: string): Promise<void> {
    const legacyDir = this.#legacyStorageDir
    if (legacyDir === undefined || (await sameStorageDirectory(storageDir, legacyDir))) {
      if (await this.#tryDeleteFrom(storageDir, id)) return
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }

    // Snapshot both locations before mutating either. A store that creates a
    // previously absent current entry after this point is newer and must
    // survive this delete. A current entry that cannot be inspected stops the
    // delete before either location is touched.
    let currentExists: boolean
    try {
      currentExists = await this.#secretEntryPresent(storageDir, id)
    } catch (err) {
      if (!isNotRegularFileError(err)) throw err
      // A linked (or special) current entry is never followed or removed.
      // Once the user removes it, nothing may expose the retired legacy value
      // in its place: suppress and, where possible, retire the legacy copy
      // first. The legacy unlink is best effort; the marker already
      // suppresses it and the link refusal is what the caller must act on.
      await publishDeletionMarker(storageDir, id)
      try {
        await this.#retireFallback(storageDir, legacyDir, id)
      } catch {
        // Reported by the retry the refusal asks for.
      }
      throw linkedEntryDeleteError(err)
    }
    let legacyExists: boolean
    try {
      legacyExists =
        (await this.#secretEntryPresent(legacyDir, id)) ||
        (await backupsForDeletion(legacyDir, id)).length > 0
    } catch (err) {
      // A broken legacy store (EACCES, ENOTDIR, ...) must not make the
      // requested id unrevocable. The marker suppresses any legacy copy for
      // every reader, so the current entry is removed and the probe failure is
      // then surfaced: the id is no longer retrievable, but a copy may remain
      // on disk and the caller must learn that cleanup was incomplete. If the
      // marker cannot be published, the current entry is left untouched so
      // the delete stays retryable without exposing the retired value.
      await publishDeletionMarker(storageDir, id)
      if (currentExists) await this.#tryDeleteFrom(storageDir, id)
      throw err
    }

    if (!currentExists && !legacyExists) {
      throw new SecretNotFoundError(`Secret not found in file store: ${id}`)
    }

    // Without a current entry, the persistent marker suppresses only the
    // legacy location. Any current entry published before or after it
    // remains authoritative and must survive.
    const markerPublished = !currentExists
    if (markerPublished) await publishDeletionMarker(storageDir, id)

    // Retire fallback first so the current credential remains visible until
    // its own unlink and fallback can never resurface between the two.
    try {
      await this.#retireFallback(storageDir, legacyDir, id)
    } catch (err) {
      // A legacy unlink failure must not leave the requested id retrievable.
      // Suppress the legacy copy durably, remove the current entry this
      // delete owns, then report the failure.
      if (!markerPublished) {
        await publishDeletionMarker(storageDir, id)
        await this.#tryDeleteFrom(storageDir, id)
      }
      throw err
    }

    if (currentExists) await this.#tryDeleteFrom(storageDir, id)
  }

  /** A configured store can point at this fallback independently. Its
   * migration must exclude these unlinks and recovery-copy retirement too. */
  async #retireFallback(storageDir: string, legacyDir: string, id: string): Promise<void> {
    // The legacy location is optional. Never create it just to lock a delete.
    const resolved = await fs.realpath(legacyDir).catch((error: unknown) => {
      if (isMissing(error)) return undefined
      throw toFilesystemError(error, 'legacy store directory', legacyDir, 'delete')
    })
    if (resolved === undefined || resolved === storageDir) return
    await withFileWriter(resolved, async (directory) => {
      const backups = await backupsForDeletion(directory, id, true)
      await this.#tryDeleteFrom(directory, id)
      for (const backup of backups) await removeMigrationBackup(backup)
    })
  }

  /**
   * Whether `storageDir` holds a secret entry for `id` that retrieval would
   * return. Unlike {@link FileBackend.exists}, every failure (including a
   * link or an unclassifiable entry) propagates.
   */
  async #secretEntryPresent(storageDir: string, id: string): Promise<boolean> {
    if (await regularEntryExists(getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX), 'secret file')) {
      return true
    }
    const establishedPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
    const established = await readRegularEntry(establishedPath, 'secret file')
    if (established === undefined) return false
    return (
      (await this.#classifyEstablished(
        storageDir,
        established.toString('utf8'),
        establishedPath,
      )) !== 'reserved'
    )
  }

  /** Delete every secret filename for `id` while preserving signing data. */
  async #tryDeleteFrom(storageDir: string, id: string): Promise<boolean> {
    const [secretOnlyPath, establishedPath] = getEntryPaths(storageDir, id)
    if (secretOnlyPath === undefined || establishedPath === undefined) {
      throw new FilesystemError('File backend entry namespaces are incomplete.', storageDir, 'read')
    }

    const secretOnlyExists = await regularEntryExists(secretOnlyPath, 'secret file')
    const established = await readRegularEntry(establishedPath, 'secret file')
    let deleted = false
    if (established !== undefined) {
      const encoded = established.toString('utf8')
      if (secretOnlyExists && (await this.#sharesSigningDirectory(storageDir))) {
        // Unknown ciphertext could be revived by an older store key, but it
        // may also belong to signing. Resolve ownership before either unlink.
        const isEnvelope =
          Buffer.from(encoded, 'utf8').equals(established) && mayDecryptAsGcmEnvelope(encoded)
        const secret =
          isEnvelope &&
          (await this.#authenticateSecretEntry(storageDir, encoded, establishedPath).catch(
            () => false,
          ))
        const signing = isEnvelope && !secret && (await this.#signingForDelete(encoded))
        if (!signing) {
          deleted = await unlinkIfPresent(establishedPath, 'older secret file')
        }
      } else if (
        (await this.#classifyEstablished(storageDir, encoded, establishedPath)) !== 'reserved'
      ) {
        // An authenticated secret, or a damaged one with no possible signing
        // owner. A write under the previous layout could leave two versions:
        // delete the older copy first so a failed delete preserves the current
        // value and a successful one cannot expose a stale value.
        deleted = await unlinkIfPresent(establishedPath)
      } else if (secretOnlyExists && !(await this.#isNativeSigningEnvelope(encoded))) {
        // A pending `.keys.wrap.r` repair may own the older ciphertext, or it
        // may be a secret that becomes readable again once repair completes.
        // Preserve the current `.sec` value and fail closed rather than
        // reporting a deletion that could later resurrect a stale value.
        throw new DecryptionError('Failed to authenticate secret before deletion.', establishedPath)
      }
      // Otherwise the established name belongs, or may belong, to signing.
    }

    if (!secretOnlyExists) {
      return deleted
    }
    return (await unlinkIfPresent(secretOnlyPath)) || deleted
  }

  async exists(id: string): Promise<boolean> {
    if (await this.#entryExists(this.#storageDir, id)) return true
    if (this.#legacyStorageDir === undefined) return false
    if (await deletionMarkerExists(this.#storageDir, id)) {
      // Preserve current-entry precedence when a store overlaps the marker
      // probe after the first check reported absence.
      return this.#entryExists(this.#storageDir, id)
    }
    if (await this.#entryExists(this.#legacyStorageDir, id)) return true
    // Recheck current after a negative legacy probe: a store may have
    // completed while deletion retired the fallback location.
    return this.#entryExists(this.#storageDir, id)
  }

  async #entryExists(storageDir: string, id: string): Promise<boolean> {
    const secretOnlyPath = getEntryPath(storageDir, id, SECRET_ONLY_SUFFIX)
    try {
      if (await regularEntryExists(secretOnlyPath, 'secret file')) {
        return true
      }
    } catch (err) {
      if (isNotRegularFileError(err)) throw err
      // Continue to the established namespace. Retrieval remains the
      // operation that preserves detailed secret-file diagnostics.
    }

    const establishedPath = getEntryPath(storageDir, id, SECRET_SUFFIX)
    let established: Buffer | undefined
    try {
      established = await readRegularEntry(establishedPath, 'secret file')
    } catch (err) {
      if (isNotRegularFileError(err)) throw err
      return false
    }
    if (established === undefined) {
      return false
    }
    return (
      (await this.#classifyEstablished(
        storageDir,
        established.toString('utf8'),
        establishedPath,
      )) !== 'reserved'
    )
  }

  async list(): Promise<string[]> {
    // With fallback active, the current directory carries the suppression
    // markers, so only its absence may read as empty. Any other failure must
    // surface rather than merge legacy IDs without the markers that retire them.
    const current = await this.#listEntries(this.#storageDir, this.#legacyStorageDir !== undefined)
    const ids = new Set(current.present)
    if (this.#legacyStorageDir !== undefined) {
      const legacy = await this.#listEntries(this.#legacyStorageDir, false)
      for (const id of legacy.present) {
        if (!current.deleted.has(id)) ids.add(id)
      }
    }
    return Array.from(ids)
  }

  /** Upgrade only this backend's primary file namespace. */
  async migrate(dryRun: boolean): Promise<FileStoreMigrationReport> {
    // A snapshot can check many entries against the same signing key. Keep
    // that proof material scoped to this migration, including failures.
    const snapshotKeys = new Map<string, Buffer | undefined>()
    try {
      return await migrateFileEntries({
        directory: this.#storageDir,
        dryRun,
        dangerouslySkipAclCheck: this.#dangerouslySkipAclCheck,
        isProvenSigning: (envelope) => this.#isProvenNativeSigningEnvelope(envelope, snapshotKeys),
      })
    } finally {
      for (const key of snapshotKeys.values()) key?.fill(0)
    }
  }

  /** Return secret and suppression-marker IDs in `storageDir`. */
  async #listEntries(
    storageDir: string,
    strict: boolean,
  ): Promise<{ present: Set<string>; deleted: Set<string> }> {
    let entries: string[]
    try {
      entries = await fs.readdir(storageDir)
    } catch (err) {
      if (strict && !isMissing(err)) {
        throw toFilesystemError(err, 'secret store directory', storageDir, 'read')
      }
      // An unreadable legacy directory only hides retired IDs; it never
      // resurfaces one the current directory suppresses.
      return { present: new Set(), deleted: new Set() }
    }
    const ids = new Set<string>()
    const deleted = new Set<string>()
    for (const entry of entries) {
      if (entry.endsWith(DELETED_ENTRY_SUFFIX)) {
        // A marker's name alone suppresses its ID; its payload is never read.
        const id = decodeEntryId(entry.slice(0, -DELETED_ENTRY_SUFFIX.length))
        if (id !== undefined) deleted.add(id)
        continue
      }
      const suffix = [SECRET_ONLY_SUFFIX, SECRET_SUFFIX].find((candidate) =>
        entry.endsWith(candidate),
      )
      if (suffix === undefined) {
        continue
      }
      // Listing is best-effort per entry: an entry that disappears, cannot be
      // read, is a link, or whose ownership cannot be decided is omitted.
      const entryPath = path.join(storageDir, entry)
      try {
        if (suffix === SECRET_ONLY_SUFFIX) {
          if (!(await regularEntryExists(entryPath, 'secret file'))) continue
        } else {
          const established = await readRegularEntry(entryPath, 'secret file')
          if (
            established === undefined ||
            (await this.#classifyEstablished(
              storageDir,
              established.toString('utf8'),
              entryPath,
            )) === 'reserved'
          ) {
            continue
          }
        }
      } catch {
        continue
      }
      const id = decodeEntryId(entry.slice(0, -suffix.length))
      if (id !== undefined) {
        ids.add(id)
      }
    }
    return { present: ids, deleted }
  }

  /**
   * Decide who owns an established `.enc` entry. Mirrors Rust's
   * `classify_legacy`. In the live signing directory, or while a
   * `.keys.wrap.r` repair candidate may own its ciphertext, only
   * authentication under the store's own key proves the entry is a secret.
   * Elsewhere only a positive native-signing proof reserves it, so ordinary
   * operations do not depend on reading `.key`, and a malformed envelope (a
   * damaged secret) needs no key lookup at all. If the signing wrapping key
   * cannot be read, authenticating under the store's own key still proves a
   * secret; otherwise that error stands.
   */
  async #classifyEstablished(
    storageDir: string,
    encoded: string,
    entryPath: string,
  ): Promise<'secret' | 'reserved'> {
    const wellFormed = isGcmEnvelope(encoded)
    if (
      (await this.#sharesSigningDirectory(storageDir)) ||
      (await this.#repairCandidateMayExist())
    ) {
      return wellFormed && (await this.#authenticateSecretEntry(storageDir, encoded, entryPath))
        ? 'secret'
        : 'reserved'
    }
    if (!wellFormed) return 'secret'
    try {
      return (await this.#isNativeSigningEnvelope(encoded)) ? 'reserved' : 'secret'
    } catch (err) {
      const provenSecret = await this.#authenticateSecretEntry(
        storageDir,
        encoded,
        entryPath,
      ).catch(() => false)
      if (provenSecret) return 'secret'
      throw err
    }
  }

  /** Authenticate an envelope with the directory's existing secret key only. */
  async #authenticateSecretEntry(
    storageDir: string,
    encoded: string,
    entryPath: string,
  ): Promise<boolean> {
    const keyPath = path.join(storageDir, KEY_FILE)
    let key: Buffer | undefined
    try {
      key = await readRegularEntry(keyPath, 'encryption key')
    } catch (err) {
      // A linked key cannot authenticate anything as belonging to this store.
      if (isNotRegularFileError(err)) return false
      throw err
    }
    if (key === undefined || !Buffer.isBuffer(key)) {
      return false
    }

    try {
      const opened = decodeKeyFileForProof(key, keyPath)
      if (opened === undefined) return false
      try {
        return authenticateGcm(opened, encoded, entryPath, entryIdFromPath(entryPath))
      } finally {
        opened.fill(0)
      }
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
    for (const name of [NATIVE_WRAP_FILE, NATIVE_WRAP_REPAIR_FILE]) {
      if (await this.#authenticatesNativeSigning(path.join(this.#configDir, name), encoded)) {
        return true
      }
    }
    return false
  }

  /** An ambiguous deletion needs usable signing keys, unless either proves ownership. */
  async #signingForDelete(encoded: string): Promise<boolean> {
    let failure: FilesystemError | undefined
    const candidates: { name: string; mode: 'active' | 'repair' }[] = [
      { name: NATIVE_WRAP_FILE, mode: 'active' },
      { name: NATIVE_WRAP_REPAIR_FILE, mode: 'repair' },
    ]
    for (const { name, mode } of candidates) {
      const wrapPath = path.join(this.#configDir, name)
      try {
        if (await this.#authenticatesNativeSigning(wrapPath, encoded, mode)) return true
      } catch (err) {
        failure ??= new FilesystemError(
          `Cannot classify older entry because signing wrapping key ${wrapPath} is missing, invalid, unreadable, or locked. Restore .keys.wrap if needed, restore or repair the named key, check access and the passphrase, then retry deletion.`,
          wrapPath,
          'read',
          err,
        )
      }
    }
    if (failure !== undefined) throw failure
    return false
  }

  /**
   * Whether the established `.enc` entry at `entryPath`, read without
   * following a link, is proven to be a Rust-native signing identity: it
   * authenticates under the seal key derived from `.keys.wrap` or from the
   * `.keys.wrap.r` repair candidate. Used while the store's own key is missing
   * or malformed, so the ownership classifier (which reserves anything that
   * does not authenticate under that key) cannot be used: every real secret
   * would be reserved. Any error, or a missing wrapping key, proves nothing.
   */
  async #isProvenSigningEntry(entryPath: string): Promise<boolean> {
    if (!entryPath.endsWith(SECRET_SUFFIX)) return false
    const data = await readRegularEntry(entryPath, 'secret file')
    return data !== undefined && (await this.#isProvenNativeSigningEnvelope(data.toString('utf8')))
  }

  /** Check for positive signing ownership even when one wrapping key is unreadable. */
  async #isProvenNativeSigningEnvelope(
    encoded: string,
    snapshotKeys?: Map<string, Buffer | undefined>,
  ): Promise<boolean> {
    for (const name of [NATIVE_WRAP_FILE, NATIVE_WRAP_REPAIR_FILE]) {
      const proven = await this.#authenticatesNativeSigning(
        path.join(this.#configDir, name),
        encoded,
        undefined,
        snapshotKeys,
      ).catch(() => false)
      if (proven) return true
    }
    return false
  }

  async #authenticatesNativeSigning(
    wrapPath: string,
    encoded: string,
    mode?: 'active' | 'repair',
    snapshotKeys?: Map<string, Buffer | undefined>,
  ): Promise<boolean> {
    const key =
      snapshotKeys?.has(wrapPath) === true
        ? snapshotKeys.get(wrapPath)
        : await this.#readSigningProofKey(wrapPath, mode, snapshotKeys !== undefined)
    snapshotKeys?.set(wrapPath, key)
    if (key === undefined) return false
    try {
      for (const { digest, info } of NATIVE_SIGNING_HKDF_DERIVATIONS) {
        const sealKey = Buffer.from(
          crypto.hkdfSync(digest, key, Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
        )
        try {
          if (authenticateGcm(sealKey, encoded)) return true
        } finally {
          sealKey.fill(0)
        }
      }
      return false
    } finally {
      if (snapshotKeys === undefined) key.fill(0)
    }
  }

  /** Unlock the selected signing proof key without promoting a repair candidate. */
  async #readSigningProofKey(
    wrapPath: string,
    mode: 'active' | 'repair' | undefined,
    readOnly: boolean,
  ): Promise<Buffer | undefined> {
    const read = await readFileThroughHandle(wrapPath, 'signing wrapping key', {
      follow: true,
      settleHardLinks: !readOnly,
    })
    if (read.kind === 'absent' && mode !== 'active') return undefined
    if (read.kind !== 'file') {
      const reason = read.kind === 'absent' ? 'is missing' : 'is not a regular file'
      throw new FilesystemError(
        `Could not read signing wrapping key at ${wrapPath} because it ${reason}. Restore the original key from a trusted backup.`,
        wrapPath,
        'read',
        Object.assign(new Error(reason), { code: read.kind === 'absent' ? 'ENOENT' : 'ELOOP' }),
      )
    }
    const wrapKey = read.data

    try {
      const rawWrapKey = decodeKeyFileForProof(wrapKey, wrapPath, !readOnly)
      if (rawWrapKey?.length === 32) return rawWrapKey
      rawWrapKey?.fill(0)
      if (mode !== undefined) throw new DecryptionError('Invalid signing wrapping key.', wrapPath)
      return undefined
    } finally {
      wrapKey.fill(0)
    }
  }

  // --- Signing contract (SigningBackend) ---

  /** On-disk path of the encrypted private key for a signing-key id. */
  #signingKeyPath(id: string, directory = this.#signingDir): string {
    const safeId = Buffer.from(id, 'utf8').toString('hex')
    return path.join(directory, `${safeId}.pem.enc`)
  }

  /**
   * Load and decrypt the PKCS#8 private key PEM for `id`, or throw
   * {@link SigningKeyNotFoundError} when no signing key exists under `id`.
   */
  async #loadSigningKeyPem(id: string): Promise<string> {
    const keyPath = this.#signingKeyPath(id)
    // Existing SDK signing paths may use symlinks. Check the inode they resolve to.
    const read = await readFileThroughHandle(keyPath, 'signing key', { follow: true })
    if (read.kind === 'absent') {
      throw new SigningKeyNotFoundError(
        `Signing key not found: ${displayKeyName(id)}`,
        displayKeyName(id),
      )
    }
    if (read.kind !== 'file') throw notRegularFileError(keyPath, 'signing key')
    const wrapKey = await readStoreKey(this.#storageDir)
    try {
      return decryptGcm(wrapKey, read.data.toString('utf8'))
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
    return withFileWriter(this.#storageDir, (directory) => this.#generateSigningKey(directory, id))
  }

  /** Enrollment can initialize the same store key as an ordinary writer. */
  async #generateSigningKey(storageDir: string, id: string): Promise<void> {
    const signingDir = path.join(storageDir, SIGNING_DIR_NAME)
    try {
      await makeOwnerOnlyDir(signingDir)
    } catch (err) {
      throw toFilesystemError(err, 'signing-key directory', signingDir, 'create')
    }

    const keyPath = this.#signingKeyPath(id, signingDir)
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
    const wrapKey = await getOrCreateKey(
      storageDir,
      (entryPath) => this.#isProvenSigningEntry(entryPath),
      this.#dangerouslySkipAclCheck,
      'atomic',
    )
    let encrypted: string
    try {
      encrypted = encryptGcm(wrapKey, pkcs8Pem)
    } finally {
      wrapKey.fill(0)
    }
    if (
      !(await publishKeyFile(
        keyPath,
        encrypted,
        'signing key',
        'atomic',
        this.#dangerouslySkipAclCheck,
      ))
    ) {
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

  /** Report a copy so callers cannot mutate the instance's suite policy. */
  signingSuites(): Promise<readonly SigningAlgorithm[]> {
    return Promise.resolve([...SUPPORTED_SIGNING_ALGORITHMS])
  }

  /** Bind the signature to the private key loaded for this call. */
  async signForKey(
    id: string,
    kid: string,
    algorithm: SigningAlgorithm,
    data: Buffer,
  ): Promise<import('./types.js').SigningOutcome> {
    const privateKey = await this.#loadSigningKeyObject(id)
    const spki = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' })
    if (!SUPPORTED_SIGNING_ALGORITHMS.includes(algorithm) || computeKid(spki) !== kid) {
      throw new AuthorizationDeniedError(
        'The signing key does not match the authorized key and suite.',
      )
    }
    // ML-DSA: the algorithm is implicit in the key, so pass null. Node signs
    // with the FIPS 204 hedged variant and an empty context, as JOSE requires.
    return { signature: crypto.sign(null, data, privateKey) }
  }
}
