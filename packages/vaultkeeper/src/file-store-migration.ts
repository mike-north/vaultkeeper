/** Public entry point for upgrading the file store without opening a vault. */

import { FileBackend } from './backend/file-backend.js'
import { getDefaultConfigDir, loadConfig } from './config.js'
import { VaultError } from './errors.js'

/** Selects the file store and whether to apply its format upgrade.
 * @public
 */
export interface FileStoreMigrationOptions {
  /** Directory containing config.json. Defaults to the platform configuration directory or its environment override. */
  readonly configDir?: string
  /** Authenticate and count eligible entries without changing records or backups. */
  readonly dryRun?: boolean
  /** Confirm all older writers that ignore the store lock have been stopped. */
  readonly offline?: boolean
  /** Continue with a warning if the host cannot remove a macOS staging ACL. */
  readonly dangerouslySkipAclCheck?: boolean
}

/** The result of authenticating a file store for a format upgrade.
 * @public
 */
export interface FileStoreMigrationReport {
  /** Entries upgraded, or eligible for upgrade in a dry run. */
  readonly migrated: number
  /** Entries authenticated in the current format without being rewritten. */
  readonly alreadyCurrent: number
}

/** Authenticate and upgrade entries in the configured file store.
 *
 * Uses the first enabled file backend path, or the file directory under the
 * selected configuration directory. The former account-home store is outside
 * this operation. A failed upgrade retains the encrypted backup and attempts
 * to restore every replaced entry. The format marker commits the upgrade.
 *
 * @param options - Configuration directory, dry-run mode and staging policy.
 * @returns Counts for the authenticated entries in the selected store.
 * @public
 */
export async function migrateFileStore(
  options: FileStoreMigrationOptions = {},
): Promise<FileStoreMigrationReport> {
  if (options.offline !== true) {
    throw new VaultError(
      'Migration failed: Stop all older writers and confirm offline access before migrating',
    )
  }
  const configDir = options.configDir ?? getDefaultConfigDir()
  const config = await loadConfig(configDir)
  const entry = config.backends.find(({ type, enabled }) => type === 'file' && enabled)
  return new FileBackend(entry?.path, configDir, options.dangerouslySkipAclCheck).migrate(
    options.dryRun === true,
  )
}
