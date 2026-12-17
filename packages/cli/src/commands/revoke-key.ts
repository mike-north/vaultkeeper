import { parseArgs } from 'node:util'
import { VaultKeeper } from 'vaultkeeper'
import { shouldSkipDoctor } from '../skip-doctor.js'
import { formatError } from '../output.js'
import { CONFIG_DIR_HELP_OPTION, CONFIG_DIR_HELP_ENV } from '../config-dir.js'
import type { GlobalVaultOptions } from '../config-dir.js'

function printRevokeKeyHelp(): void {
  process.stdout.write(
    'Usage: vaultkeeper revoke-key\n\n' +
      'Emergency revocation of the active encryption key. All tokens signed\n' +
      'with the revoked key become immediately invalid.\n\n' +
      'Options:\n' +
      '  --skip-doctor          Skip doctor preflight checks\n' +
      CONFIG_DIR_HELP_OPTION +
      '  -h, --help             Show this help message\n\n' +
      'Environment variables:\n' +
      '  VAULTKEEPER_SKIP_DOCTOR=1   Skip doctor preflight checks\n' +
      CONFIG_DIR_HELP_ENV,
  )
}

/**
 * Runs `vaultkeeper revoke-key`: revokes the active encryption key at once, invalidating every
 * token issued under it.
 *
 * @returns The process exit code.
 *
 * @internal
 */
export async function revokeKeyCommand(
  args: string[],
  configDir: string,
  vaultOptions: GlobalVaultOptions = {},
): Promise<number> {
  if (args.includes('--help') || args.includes('-h')) {
    printRevokeKeyHelp()
    return 0
  }

  const options = {
    'skip-doctor': { type: 'boolean' as const, default: false },
  }

  let skipDoctorFlag: boolean
  try {
    const parsed = parseArgs({ args, options, strict: true })
    skipDoctorFlag = parsed.values['skip-doctor']
  } catch (err) {
    if (err instanceof Error) {
      process.stderr.write(`Error: ${err.message}\n`)
    }
    printRevokeKeyHelp()
    return 2
  }

  const skipDoctor = shouldSkipDoctor(skipDoctorFlag)

  try {
    const vault = await VaultKeeper.init({ configDir, skipDoctor, ...vaultOptions })
    await vault.revokeKey()
    process.stdout.write('Key revoked successfully.\n')
    return 0
  } catch (err) {
    process.stderr.write(`${formatError(err, configDir)}\n`)
    return 1
  }
}
