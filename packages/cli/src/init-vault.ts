import { VaultKeeper, defaultBackendType } from 'vaultkeeper'
import { configFileExists, noConfigMessage } from './config-status.js'

/**
 * Call after validating command input so the fallback notice only accompanies
 * an attempted vault operation. Config access errors reach the command's
 * error handler before any fallback can be announced.
 */
export async function initVault(configDir: string, skipDoctor: boolean): Promise<VaultKeeper> {
  if (!(await configFileExists(configDir))) {
    process.stderr.write(noConfigMessage(defaultBackendType()))
  }
  return VaultKeeper.init({ configDir, skipDoctor })
}
