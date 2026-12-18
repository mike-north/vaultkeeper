/** Upgrade the configured file store without initializing any other backend. */
import { migrateFileStore } from 'vaultkeeper'

const usage = 'Usage: vaultkeeper migrate [OPTIONS]\n'
const help =
  'Upgrade the file store to the current format\n\n' +
  usage +
  '\nOptions:\n' +
  '      --dangerously-skip-acl-check  Continue with a warning if a macOS staging ACL cannot be removed\n' +
  '      --dry-run                     Authenticate and count entries without changing records or backups\n' +
  '      --offline                     Confirm all older writers have been stopped\n' +
  '  -h, --help                        Print help\n' +
  '  -V, --version                     Print version\n'

/** Keep the usage-error output stable across the native and Node CLIs. */
function usageError(message: string, usageLine = usage): number {
  process.stderr.write(`error: ${message}\n\n${usageLine}\nFor more information, try '--help'.\n`)
  return 2
}

/** Run the file-store upgrade and report the same counts as the native CLI.
 * @internal
 */
export async function migrateCommand(
  args: string[],
  configDir: string,
  dangerouslySkipAclCheck: boolean,
  version: string,
): Promise<number> {
  let dryRun = false
  let offline = false
  let positional = false
  const seenUsage = (): string => {
    const seen = [dryRun ? '--dry-run' : '', offline ? '--offline' : ''].filter(Boolean).join(' ')
    return seen === '' ? usage : `Usage: vaultkeeper migrate ${seen}\n`
  }
  for (const arg of args) {
    if (positional) return usageError(`unexpected argument '${arg}' found`, seenUsage())
    if (arg === '--') {
      positional = true
      continue
    }
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(help)
      return 0
    }
    if (arg === '--version' || arg === '-V') {
      process.stdout.write(`vaultkeeper-migrate ${version}\n`)
      return 0
    }
    if (arg === '--dry-run') {
      if (dryRun) return usageError("the argument '--dry-run' cannot be used multiple times")
      dryRun = true
      continue
    }
    if (arg === '--offline') {
      if (offline) return usageError("the argument '--offline' cannot be used multiple times")
      offline = true
      continue
    }
    const assignedFlag = ['--dry-run', '--offline'].find((flag) => arg.startsWith(`${flag}=`))
    if (assignedFlag !== undefined) {
      return usageError(
        `unexpected value '${arg.slice(assignedFlag.length + 1)}' for '${assignedFlag}' found; no more were expected`,
        `Usage: vaultkeeper migrate ${assignedFlag}\n`,
      )
    }
    return usageError(`unexpected argument '${arg}' found`, seenUsage())
  }

  try {
    const report = await migrateFileStore({ dryRun, offline, configDir, dangerouslySkipAclCheck })
    const action = dryRun ? 'Would migrate' : 'Migrated'
    process.stdout.write(
      `${action}: ${String(report.migrated)}, already current: ${String(report.alreadyCurrent)}\n`,
    )
    return 0
  } catch (error) {
    process.stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  }
}
