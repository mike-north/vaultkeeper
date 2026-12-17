/**
 * Global option extraction and config directory resolution.
 *
 * Precedence: `--config-dir <path>` flag, then `VAULTKEEPER_CONFIG_DIR`
 * (resolved by the library's `getDefaultConfigDir`), then the
 * platform-appropriate default.
 *
 * @internal
 */

import { getDefaultConfigDir } from 'vaultkeeper'
import type { VaultKeeperOptions } from 'vaultkeeper'

/**
 * Thrown when `--config-dir` is given without a following value.
 *
 * @internal
 */
export class ConfigDirFlagError extends Error {}

/**
 * SDK options that can be set explicitly by a CLI invocation.
 *
 * @internal
 */
export type GlobalVaultOptions = Pick<VaultKeeperOptions, 'dangerouslySkipAclCheck'>

/** Invocation-only options and the arguments that belong to the command. */
interface GlobalOptions {
  /** The flag's value, or `undefined` if `--config-dir` was not present. */
  configDir: string | undefined
  /** Vault options parsed from the invocation's global flags. */
  vaultOptions: GlobalVaultOptions
  /** `argv` with the global options removed. */
  rest: string[]
}

/**
 * Extract the config directory override and the explicit macOS ACL bypass.
 *
 * Scanning stops at the first bare `--` token so that a wrapped command's
 * own `--config-dir` (e.g. after `vaultkeeper exec ... -- --config-dir X`)
 * is left untouched and passed through to the child process.
 *
 * @internal
 */
export function extractGlobalOptions(argv: string[]): GlobalOptions {
  const rest: string[] = []
  let configDir: string | undefined
  let dangerouslySkipAclCheck = false

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === undefined) {
      continue
    }

    // Stop scanning at the first bare `--`: everything after it belongs to
    // the wrapped command (e.g. `exec ... -- --config-dir X`), not us.
    if (arg === '--') {
      rest.push(...argv.slice(i))
      break
    }

    if (arg === '--dangerously-skip-acl-check') {
      dangerouslySkipAclCheck = true
      continue
    }

    if (arg === '--config-dir') {
      const value = argv[i + 1]
      if (value === undefined || value === '--' || value.trim() === '') {
        throw new ConfigDirFlagError('--config-dir requires a value')
      }
      configDir = value
      i++
      continue
    }

    if (arg.startsWith('--config-dir=')) {
      const value = arg.slice('--config-dir='.length)
      if (value.trim() === '') {
        throw new ConfigDirFlagError('--config-dir requires a value')
      }
      configDir = value
      continue
    }

    rest.push(arg)
  }

  return {
    configDir,
    vaultOptions: dangerouslySkipAclCheck ? { dangerouslySkipAclCheck } : {},
    rest,
  }
}

/**
 * Resolve the effective config directory: the flag value if given,
 * otherwise the library's env-var-or-platform-default resolution.
 *
 * `flagValue` is assumed non-empty — `extractGlobalOptions` rejects an
 * empty/whitespace-only `--config-dir` value as a usage error before this
 * function is ever called.
 *
 * @internal
 */
export function resolveConfigDir(flagValue: string | undefined): string {
  if (flagValue !== undefined) {
    return flagValue
  }
  return getDefaultConfigDir()
}

/**
 * Help text fragment shared by every command that supports `--config-dir`.
 *
 * @internal
 */
export const CONFIG_DIR_HELP_OPTION = '  --config-dir <path>  Override the config directory\n'

/**
 * Help text fragment for the `VAULTKEEPER_CONFIG_DIR` env var.
 *
 * @internal
 */
export const CONFIG_DIR_HELP_ENV =
  '  VAULTKEEPER_CONFIG_DIR=<path>   Override the config directory\n'
