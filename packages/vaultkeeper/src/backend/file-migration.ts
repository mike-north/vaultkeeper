/** Filesystem transaction and writer admission for the configured file store. */

import * as fs from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { basename, join } from 'node:path'
import { FilesystemError, VaultError, toFilesystemError } from '../errors.js'
import { readFileThroughHandle, readWrapKey, replaceFile } from '../util/at-rest.js'
import { makeOwnerOnlyDir, publishKeyFile } from '../util/publish-file.js'
import type { FileStoreMigrationReport } from '../file-store-migration.js'

/** Wire names shared with Rust's file/migration module. */
const FORMAT_MARKER = '.format'
const FORMAT_CONTENT = 'vaultkeeper-file-store:2\n'
const BACKUP_DIR = '.backup-v1'
const MIGRATION_LOCK = '.vkm'
// The registration must fit even when the path budget only admits .key.
const WRITER_SLOT = /^\.w[0-9a-f]{2}$/iu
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

/** Reserve an empty marker without following or replacing an existing name. */
async function register(marker: string): Promise<boolean> {
  let file: fs.FileHandle
  try {
    file = await fs.open(marker, 'wx', 0o600)
  } catch (error) {
    if (hasCode(error, 'EEXIST')) return false
    throw toFilesystemError(error, 'file store lock', marker, 'lock')
  }
  try {
    await file.close()
  } catch (error) {
    await fs.unlink(marker).catch(() => undefined)
    throw toFilesystemError(error, 'file store lock', marker, 'lock')
  }
  return true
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

/** Release only the registration this operation created. Preserve its error
 * if cleanup also fails, so the caller can diagnose the original failure. */
async function whileRegistered<T>(marker: string, operation: () => Promise<T>): Promise<T> {
  let outcome: { value: T } | { failure: unknown }
  try {
    outcome = { value: await operation() }
  } catch (error) {
    outcome = { failure: error }
  }
  try {
    await fs.unlink(marker)
  } catch (error) {
    const prefix =
      'failure' in outcome ? `${message(outcome.failure)}. Also` : 'Operation finished but'
    throw new FilesystemError(
      `${prefix} could not release file store lock ${marker}`,
      marker,
      'lock',
      error,
    )
  }
  if ('failure' in outcome) {
    throw outcome.failure instanceof Error
      ? outcome.failure
      : new VaultError(message(outcome.failure))
  }
  return outcome.value
}

/** Register before probing migration. Writers keep their previous concurrency
 * with other writers. An exclusive migrator either sees this registration,
 * or its marker stops us before we touch a record or its key.
 * @internal
 */
export async function withFileWriter<T>(
  directory: string,
  operation: () => Promise<T>,
): Promise<T> {
  const lock = join(directory, MIGRATION_LOCK)
  for (let attempt = 0; attempt < 8; attempt++) {
    const writer = join(directory, `.w${randomBytes(1).toString('hex')}`)
    if (await register(writer)) {
      return whileRegistered(writer, async () => {
        if (await exists(lock)) throw busy(lock)
        return operation()
      })
    }
  }
  throw busy(lock)
}

/** Enumerate the primary directory strictly. Public listing may omit entries
 * it cannot inspect, which would let migration mark an incomplete snapshot. */
async function names(directory: string): Promise<string[]> {
  try {
    return (await fs.readdir(directory)).sort()
  } catch (error) {
    throw toFilesystemError(error, 'file store directory', directory, 'read')
  }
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
  if (io.dryRun) return migrateSnapshot(scoped)

  const lock = join(directory, MIGRATION_LOCK)
  if (!(await register(lock))) throw busy(lock)
  return whileRegistered(lock, async () => {
    if ((await names(directory)).some((name) => WRITER_SLOT.test(name))) throw busy(lock)
    return migrateSnapshot(scoped)
  })
}

/** Authenticate the whole snapshot before any backup or replacement. */
async function migrateSnapshot(io: MigrationIO): Promise<FileStoreMigrationReport> {
  const marker = join(io.directory, FORMAT_MARKER)
  const markerData = await read(marker)
  if (markerData !== undefined && !markerData.equals(Buffer.from(FORMAT_CONTENT))) {
    throw new VaultError('Migration failed: Invalid file store format marker')
  }

  const originals: Original[] = []
  for (const name of await names(io.directory)) {
    const id = entryId(name)
    if (id === undefined) continue
    const path = join(io.directory, name)
    const data = await read(path)
    if (data === undefined) throw new FilesystemError(`Entry disappeared at ${path}`, path, 'read')
    let envelope: string
    try {
      envelope = utf8.decode(data)
    } catch {
      throw new VaultError('Migration failed: Entry is not valid UTF-8')
    }
    if (name.endsWith('.enc') && (await io.isProvenSigning(envelope))) continue
    originals.push({ path, data, entry: { id, envelope } })
  }
  if (originals.length === 0) return { migrated: 0, alreadyCurrent: 0 }

  const wasm = await import('@vaultkeeper/wasm').catch((error: unknown) => {
    throw new VaultError(`Could not load the file store migrator: ${message(error)}`)
  })
  const key = await readWrapKey(join(io.directory, '.key'), { noFollow: true, readOnly: true })
  try {
    const source = JSON.stringify({ version: 1, entries: originals.map(({ entry }) => entry) })
    const upgraded = decodeVault(
      await wasm._migrateStoreVault(key, source, markerData !== undefined),
      originals,
    )
    const records = originals.map((original, index) => {
      const envelope = upgraded.envelopes.at(index)
      if (envelope === undefined) throw new VaultError('The file store migrator omitted an entry')
      return { original, envelope }
    })
    const stale = records.filter(({ original, envelope }) => original.entry.envelope !== envelope)
    if (!io.dryRun && markerData === undefined) {
      await publishMigration(io, marker, records, stale, async (entries) => {
        await wasm._verifyStoreVault(key, JSON.stringify({ version: upgraded.version, entries }))
      })
    }
    return { migrated: stale.length, alreadyCurrent: originals.length - stale.length }
  } catch (error) {
    if (error instanceof VaultError) throw error
    throw new VaultError(message(error))
  } finally {
    key.fill(0)
  }
}

/** Stage only changed entries. The marker commits the transaction after the
 * upgraded ciphertext has been read back and authenticated from disk. */
async function publishMigration(
  io: MigrationIO,
  marker: string,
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

  const written: Original[] = []
  try {
    for (const { original, envelope } of stale) {
      await replaceFile(original.path, envelope, 'file store record', async () => {
        await requireCiphertext(original.path, original.data)
      })
      written.push(original)
    }
    const reopened: VaultEntry[] = []
    for (const { original, envelope } of records) {
      const onDisk = await requireCiphertext(original.path, Buffer.from(envelope))
      reopened.push({ id: original.entry.id, envelope: utf8.decode(onDisk) })
    }
    await verify(reopened)
    await replaceFile(marker, FORMAT_CONTENT, 'file store format marker', async () => {
      if (await exists(marker))
        throw new VaultError('Migration failed: File store format marker appeared during migration')
    })
  } catch (error) {
    let unrestored = 0
    for (const original of written) {
      try {
        await replaceFile(original.path, original.data, 'file store record', async () => {
          await read(original.path)
        })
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

  for (const { original } of stale) {
    await fs.unlink(join(backup, basename(original.path))).catch(() => undefined)
  }
}

/** Validate the destination through a no-follow open immediately before
 * replacement and whenever the resulting contents are read for verification. */
async function requireCiphertext(path: string, expected: Buffer): Promise<Buffer> {
  const data = await read(path)
  if (!data?.equals(expected)) {
    throw new VaultError(`Migration failed: Entry changed during migration: ${path}`)
  }
  return data
}
