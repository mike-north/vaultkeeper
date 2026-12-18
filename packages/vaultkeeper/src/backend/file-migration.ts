/** Filesystem transaction and writer admission for the configured file store. */

import * as fs from 'node:fs/promises'
import { basename, join } from 'node:path'
import { FilesystemError, VaultError, toFilesystemError } from '../errors.js'
import { withMarkerLock } from '../keys/state-lock.js'
import { hardLinkedFile, readFileThroughHandle, readWrapKey, replaceFile } from '../util/at-rest.js'
import { makeOwnerOnlyDir, publishKeyFile } from '../util/publish-file.js'
import {
  acquirePublicationLock,
  LOCK_WAIT_BUDGET_MS,
  PublicationLockTimeoutError,
} from '../util/publication-lock.js'
import type { FileStoreMigrationReport } from '../file-store-migration.js'

/** Wire names shared with Rust's file/migration module. */
const FORMAT_MARKER = '.format'
const FORMAT_CONTENT = 'vaultkeeper-file-store:2\n'
const BACKUP_DIR = '.backup-v1'
const MIGRATION_LOCK = '.vkm'
const RECORD_MAX_BYTES = 16 * 1024 * 1024
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/** The encrypted records exchanged with the Rust format migrator. */
interface VaultEntry {
  readonly id: string
  readonly envelope: string
}

/** A physical record, even if another filename has the same logical ID. */
interface Original {
  readonly path: string
  readonly data: Buffer
  readonly entry: VaultEntry
  /** A backup supplied the logical original. Keep the destination state for
   * the comparison immediately before publication. */
  readonly recovery?: { readonly previous: Buffer | undefined }
}

function hasCode(error: unknown, code: string): boolean {
  return error instanceof Error && 'code' in error && error.code === code
}

function busy(lock: string): FilesystemError {
  return new FilesystemError(
    'File store is busy. Retry when store, delete and migrate operations have finished',
    lock,
    'lock',
    Object.assign(new Error('Store lock is held'), { code: 'EEXIST' }),
  )
}

/** Missing is the only condition that proves a marker absent. */
async function exists(path: string): Promise<boolean> {
  try {
    await fs.lstat(path)
    return true
  } catch (error) {
    if (hasCode(error, 'ENOENT')) return false
    throw toFilesystemError(error, 'file store marker', path, 'read')
  }
}

/** Ordinary operations queue under the same ownership as migration.
 * @internal
 */
export async function withFileWriter<T>(
  directory: string,
  operation: (resolvedDirectory: string) => Promise<T>,
): Promise<T> {
  const resolved = await fs.realpath(directory).catch((error: unknown) => {
    throw toFilesystemError(error, 'file store directory', directory, 'read')
  })
  return withStoreLock(resolved, LOCK_WAIT_BUDGET_MS, () => operation(resolved))
}

/** Protect the marker protocol itself with a process-lifetime owner, since
 * an upgrade can remain live past the marker's age-based recovery interval. */
async function withStoreLock<T>(
  directory: string,
  waitMs: number,
  operation: () => Promise<T>,
): Promise<T> {
  const lock = join(directory, MIGRATION_LOCK)
  let release: () => Promise<void>
  try {
    release = await acquirePublicationLock(directory, waitMs, '.vkg')
  } catch (error) {
    if (hasCode(error, 'EEXIST') && waitMs === 0) throw busy(lock)
    throw toFilesystemError(
      error,
      'file store lock',
      error instanceof PublicationLockTimeoutError ? error.path : lock,
      'lock',
    )
  }
  let result: T
  try {
    result = await withMarkerLock(lock, operation, waitMs, true)
  } catch (error) {
    await release().catch(() => undefined)
    if (
      waitMs === 0 &&
      error instanceof FilesystemError &&
      error.path === lock &&
      hasCode(error, 'EEXIST')
    ) {
      throw busy(lock)
    }
    throw error
  }
  await release().catch((error: unknown) => {
    throw toFilesystemError(error, 'file store lock', join(directory, '.vkg'), 'lock')
  })
  return result
}

/** Enumerate the primary directory strictly. Public listing may omit entries
 * it cannot inspect, which would let migration mark an incomplete snapshot. */
async function names(directory: string): Promise<string[]> {
  try {
    const entries = await fs.readdir(directory, { encoding: 'buffer' })
    return entries.map((entry) => utf8.decode(entry)).sort()
  } catch (error) {
    throw toFilesystemError(error, 'file store directory', directory, 'read')
  }
}

/** Refuse a linked backup directory before inspecting its contents. */
async function backupNames(directory: string, retireStages = false): Promise<string[]> {
  const backup = join(directory, BACKUP_DIR)
  try {
    if (!(await fs.lstat(backup)).isDirectory()) {
      throw new FilesystemError(`Invalid file store backup directory at ${backup}`, backup, 'read')
    }
  } catch (error) {
    if (hasCode(error, 'ENOENT')) return []
    // At the path limit, the parent inventory can still prove absence.
    if (
      hasCode(error, 'ENAMETOOLONG') &&
      !(await names(directory)).some((name) => name.toLowerCase() === BACKUP_DIR)
    )
      return []
    if (error instanceof VaultError) throw error
    throw toFilesystemError(error, 'migration backup directory', backup, 'read')
  }
  const inventory = await names(backup)
  const records: string[] = []
  for (const name of inventory) {
    // Publication locking leaves owner metadata only.
    if (name === '.vkl' || /^\.vkt-[A-Za-z0-9_-]{6}$/u.test(name)) continue
    if (isBackupStage(name)) {
      if (retireStages) await removeBackupStage(join(backup, name))
    } else {
      records.push(name)
    }
  }
  return records
}

/** Private stage names used by the file publishers on supported hosts. This
 * grammar is reserved only inside the migration-owned backup directory. */
function isBackupStage(name: string): boolean {
  return /^(?:\.(?:[A-Za-z0-9_-]{1,2}|[A-Za-z0-9_-]{12}|vk-[A-Za-z0-9_-]{12}|[a-f0-9]{16}\.t)|[A-Za-z0-9_-]{2}|[A-Za-z0-9_-]{4}|[a-f0-9]{1,32}|\.v[A-Za-z0-9_-]{2})$/u.test(
    name,
  )
}

/** A private stage is expendable while the store is locked. Either the
 * original still lives at its primary path, or the completed backup owns
 * another name for the same inode. */
async function removeBackupStage(path: string): Promise<void> {
  const inspect = async (entry: string) =>
    fs.lstat(entry).catch((error: unknown) => {
      throw toFilesystemError(error, 'migration stage', entry, 'read')
    })
  const metadata = await inspect(path)
  if (metadata.isFile()) return unlinkBackupFile(path)
  if (!metadata.isDirectory()) throw new VaultError(`Invalid migration stage at ${path}`)
  for (const name of await names(path)) {
    const entry = join(path, name)
    if (name !== 'c' || !(await inspect(entry)).isFile()) {
      throw new VaultError(`Invalid migration stage at ${entry}`)
    }
    await unlinkBackupFile(entry)
  }
  await fs.rmdir(path).catch((error: unknown) => {
    throw toFilesystemError(error, 'migration stage', path, 'delete')
  })
}

/** Locate recovery copies for the requested ID before deleting its live entry.
 * @internal
 */
export async function backupsForDeletion(
  directory: string,
  id: string,
  retireStages = false,
): Promise<string[]> {
  const backups = await backupNames(directory, retireStages)
  if (retireStages && backups.some((name) => entryId(name.toLowerCase()) === undefined)) {
    throw new VaultError(`Unrecognized migration backup in ${join(directory, BACKUP_DIR)}`)
  }
  return backups
    .filter((name) => /\.(?:enc|sec)$/iu.test(name) && entryId(name.toLowerCase()) === id)
    .map((name) => join(directory, BACKUP_DIR, name))
}

/** Retire recovery copies before reporting a successful delete or migration. @internal */
export async function removeMigrationBackup(path: string): Promise<void> {
  // A copy with another name would outlive the unlink, so it is refused like a
  // multiply linked entry, as is one whose links cannot be counted. An absent
  // path is left for unlink to report.
  const metadata = await fs.lstat(path).catch((error: unknown) => {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return undefined
    throw toFilesystemError(error, 'migration backup', path, 'delete')
  })
  if (metadata?.isFile() && metadata.nlink > 1) throw hardLinkedFile(path, 'migration backup')
  await unlinkBackupFile(path)
}

/** Stages are linked to their published backup by design. */
async function unlinkBackupFile(path: string): Promise<void> {
  await fs.unlink(path).catch((error: unknown) => {
    throw toFilesystemError(error, 'migration backup', path, 'delete')
  })
}

/** Decode canonical filename stems without interpreting their envelopes. */
function entryId(name: string): string | undefined {
  if (!/^(?:[0-9a-f]{2})*\.(?:enc|sec)$/u.test(name)) return undefined
  try {
    return utf8.decode(Buffer.from(name.slice(0, -4), 'hex'))
  } catch {
    return undefined
  }
}

/** Include malformed names in the strict inventory so they fail validation. */
function isRecordName(name: string): boolean {
  return /\.(?:enc|sec)$/iu.test(name)
}

/** Refuse aliases, special files and oversized records through the opened
 * handle. The migration reader never participates in publication locking. */
async function read(path: string): Promise<Buffer | undefined> {
  const result = await readFileThroughHandle(path, 'file store record', {
    maxBytes: RECORD_MAX_BYTES,
    settleHardLinks: false,
  })
  if (result.kind === 'absent') return undefined
  if (result.kind === 'file') return result.data
  throw new FilesystemError(
    `Cannot read file store record at ${path}: ${result.kind}`,
    path,
    'read',
  )
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

/** Parse the WASM response at the package boundary. File names are associated
 * by position only after confirming every returned ID matches the request. */
function decodeVault(
  encoded: string,
  originals: readonly Original[],
): {
  version: number
  envelopes: string[]
} {
  const vault: unknown = JSON.parse(encoded)
  if (
    typeof vault !== 'object' ||
    vault === null ||
    !('version' in vault) ||
    typeof vault.version !== 'number' ||
    !('entries' in vault) ||
    !Array.isArray(vault.entries) ||
    vault.entries.length !== originals.length
  )
    throw new VaultError('Invalid response from the file store migrator')
  const entries: unknown[] = vault.entries
  const envelopes = originals.map(({ entry }, index) => {
    const result = entries.at(index)
    if (
      typeof result !== 'object' ||
      result === null ||
      !('id' in result) ||
      result.id !== entry.id ||
      !('envelope' in result) ||
      typeof result.envelope !== 'string'
    )
      throw new VaultError('Invalid entry from the file store migrator')
    return result.envelope
  })
  return { version: vault.version, envelopes }
}

/** The filesystem paths are resolved by the file backend. It supplies the
 * signing-ownership proof so an ambiguous established name is preserved. */
interface MigrationIO {
  readonly directory: string
  readonly dryRun: boolean
  readonly dangerouslySkipAclCheck: boolean
  readonly isProvenSigning: (envelope: string) => Promise<boolean>
}

/** Keep file-store enrollment and replacement separate from the Rust format
 * logic. A preview opens existing records only, including in a missing store.
 * @internal
 */
export async function migrateFileEntries(io: MigrationIO): Promise<FileStoreMigrationReport> {
  let directory: string
  try {
    directory = await fs.realpath(io.directory)
  } catch (error) {
    if (hasCode(error, 'ENOENT') && !(await exists(io.directory))) {
      return { migrated: 0, alreadyCurrent: 0 }
    }
    throw toFilesystemError(error, 'file store directory', io.directory, 'read')
  }
  const scoped = { ...io, directory }
  return withStoreLock(directory, 0, () => migrateSnapshot(scoped))
}

/** A damaged primary can be recovered only from an authenticated backup
 * under the same ID. TypeScript delegates all authentication to WASM. */
async function readOriginals(
  io: MigrationIO,
  primaryNames: readonly string[],
  backups: ReadonlySet<string>,
  authenticates: (id: string, envelope: string) => Promise<boolean>,
): Promise<Original[]> {
  const backup = join(io.directory, BACKUP_DIR)
  for (const name of backups) {
    if (entryId(name) === undefined) {
      throw new VaultError(
        `Migration failed: Unrecognized migration backup at ${join(backup, name)}`,
      )
    }
  }
  const originals: Original[] = []
  const files = Array.from(new Set([...primaryNames, ...backups])).sort()
  for (const name of files) {
    const id = entryId(name)
    if (id === undefined) {
      if (isRecordName(name)) {
        throw new VaultError(`Migration failed: Unrecognized file store entry: ${name}`)
      }
      continue
    }
    const path = join(io.directory, name)
    const primary = await read(path)
    if (primary === undefined && primaryNames.includes(name)) {
      throw new FilesystemError(`Entry disappeared at ${path}`, path, 'read')
    }
    const envelope = decodeEnvelope(primary)
    const hasBackup = backups.has(name)
    if (envelope !== undefined && name.endsWith('.enc') && (await io.isProvenSigning(envelope))) {
      if (hasBackup)
        throw new VaultError(
          `Migration failed: Migration backup conflicts with a signing identity at ${path}`,
        )
      continue
    }
    if (hasBackup) {
      const backupPath = join(backup, name)
      const data = await read(backupPath)
      if (data === undefined)
        throw new FilesystemError(`Backup disappeared at ${backupPath}`, backupPath, 'read')
      if (envelope === undefined || !(await authenticates(id, envelope))) {
        const original = decodeEnvelope(data)
        if (original === undefined || !(await authenticates(id, original))) {
          throw new VaultError(
            `Migration failed: Cannot authenticate recovery backup at ${backupPath}`,
          )
        }
        originals.push({
          path,
          data,
          entry: { id, envelope: original },
          recovery: { previous: primary },
        })
        continue
      }
    }
    if (primary === undefined)
      throw new FilesystemError(`Entry disappeared at ${path}`, path, 'read')
    if (envelope === undefined) throw new VaultError('Migration failed: Entry is not valid UTF-8')
    originals.push({ path, data: primary, entry: { id, envelope } })
  }
  return originals
}

/** Retain input bytes separately from the decoded format bridge payload. */
function decodeEnvelope(data: Buffer | undefined): string | undefined {
  if (data === undefined) return undefined
  try {
    return utf8.decode(data)
  } catch {
    return undefined
  }
}

/** Authenticate the whole snapshot before any backup or replacement. */
async function migrateSnapshot(io: MigrationIO): Promise<FileStoreMigrationReport> {
  const marker = join(io.directory, FORMAT_MARKER)
  const markerData = await read(marker)
  if (markerData !== undefined && !markerData.equals(Buffer.from(FORMAT_CONTENT))) {
    throw new VaultError('Migration failed: Invalid file store format marker')
  }
  const marked = markerData !== undefined
  const primaryNames = await names(io.directory)
  const backups = new Set(await backupNames(io.directory, !io.dryRun))
  // A store with no secrets is migrated too, so mark it: an older entry
  // restored later must not be adopted under its filename.
  const markEmpty = async (): Promise<void> => {
    if (!marked && !io.dryRun)
      await replaceFile(marker, FORMAT_CONTENT, 'file store format marker', () => Promise.resolve())
  }
  if (backups.size === 0 && !primaryNames.some(isRecordName)) {
    await markEmpty()
    return { migrated: 0, alreadyCurrent: 0 }
  }

  const wasm = await import('@vaultkeeper/wasm').catch((error: unknown) => {
    throw new VaultError(`Could not load the file store migrator: ${message(error)}`)
  })
  const loadKey = () => readWrapKey(join(io.directory, '.key'), { noFollow: true, readOnly: true })
  let key: Buffer | undefined
  try {
    const originals = await readOriginals(io, primaryNames, backups, async (id, envelope) => {
      key ??= await loadKey()
      return wasm._authenticatesStoreRecovery(key, id, envelope, marked)
    })
    if (originals.length === 0) {
      await markEmpty()
      return { migrated: 0, alreadyCurrent: 0 }
    }
    const storeKey = (key ??= await loadKey())
    const source = JSON.stringify({ version: 1, entries: originals.map(({ entry }) => entry) })
    const upgraded = decodeVault(await wasm._migrateStoreVault(storeKey, source, marked), originals)
    const records = originals.map((original, index) => {
      const envelope = upgraded.envelopes.at(index)
      if (envelope === undefined) throw new VaultError('The file store migrator omitted an entry')
      return { original, envelope }
    })
    const stale = records.filter(({ original, envelope }) => original.entry.envelope !== envelope)
    if (!io.dryRun) {
      await publishMigration(io, marked ? undefined : marker, records, stale, async (entries) => {
        await wasm._verifyStoreVault(
          storeKey,
          JSON.stringify({ version: upgraded.version, entries }),
        )
      })
    }
    return { migrated: stale.length, alreadyCurrent: originals.length - stale.length }
  } catch (error) {
    if (error instanceof VaultError) throw error
    throw new VaultError(message(error))
  } finally {
    key?.fill(0)
  }
}

/** Stage only changed entries. The marker commits the transaction after the
 * upgraded ciphertext has been read back and authenticated from disk. */
async function publishMigration(
  io: MigrationIO,
  marker: string | undefined,
  records: readonly { original: Original; envelope: string }[],
  stale: readonly { original: Original; envelope: string }[],
  verify: (entries: readonly VaultEntry[]) => Promise<void>,
): Promise<void> {
  const backup = join(io.directory, BACKUP_DIR)
  if (stale.length > 0) {
    await makeOwnerOnlyDir(backup)
    if (!(await fs.lstat(backup)).isDirectory()) {
      throw new FilesystemError(`Invalid file store backup directory at ${backup}`, backup, 'write')
    }
    for (const { original } of stale) {
      const destination = join(backup, basename(original.path))
      const created = await publishKeyFile(
        destination,
        original.data,
        'migration backup',
        'ordinary',
        io.dangerouslySkipAclCheck,
      )
      if (!created && !(await read(destination))?.equals(original.data)) {
        throw new VaultError(`Migration failed: Conflicting backup at ${destination}`)
      }
    }
  }

  const written: { original: Original; envelope: string }[] = []
  try {
    for (const { original, envelope } of records) {
      if (original.recovery === undefined && envelope === original.entry.envelope) continue
      const previous = original.recovery === undefined ? original.data : original.recovery.previous
      if (previous === undefined) {
        const created = await publishKeyFile(
          original.path,
          envelope,
          'recovered file store record',
          'ordinary',
          io.dangerouslySkipAclCheck,
          backup,
        )
        if (!created) throw changed(original.path)
      } else {
        await replaceFile(
          original.path,
          envelope,
          'file store record',
          async () => {
            await requireCiphertext(original.path, previous)
          },
          backup,
        )
      }
      written.push({ original, envelope })
    }
    const reopened: VaultEntry[] = []
    for (const { original, envelope } of records) {
      const onDisk = await requireCiphertext(original.path, Buffer.from(envelope))
      reopened.push({ id: original.entry.id, envelope: utf8.decode(onDisk) })
    }
    await verify(reopened)
    if (marker !== undefined)
      await replaceFile(marker, FORMAT_CONTENT, 'file store format marker', async () => {
        if (await exists(marker))
          throw new VaultError(
            'Migration failed: File store format marker appeared during migration',
          )
      })
  } catch (error) {
    let unrestored = 0
    for (const { original, envelope } of written) {
      try {
        await replaceFile(
          original.path,
          original.data,
          'file store record',
          async () => {
            await requireCiphertext(original.path, Buffer.from(envelope))
          },
          backup,
        )
      } catch {
        unrestored++
      }
    }
    if (unrestored > 0) {
      throw new VaultError(
        `${message(error)}. Could not restore ${String(unrestored)} entries. Originals are in ${backup}`,
      )
    }
    throw error
  }

  // Cleanup is after commit. Failure leaves the marked store usable and
  // the backup is retried by the next migration.
  for (const name of await backupNames(io.directory, true)) {
    await removeMigrationBackup(join(backup, name))
  }
}

/** Validate the destination through a no-follow open immediately before
 * replacement and whenever the resulting contents are read for verification. */
async function requireCiphertext(path: string, expected: Buffer): Promise<Buffer> {
  const data = await read(path)
  if (!data?.equals(expected)) {
    throw changed(path)
  }
  return data
}

function changed(path: string): VaultError {
  return new VaultError(`Migration failed: Entry changed during migration: ${path}`)
}
