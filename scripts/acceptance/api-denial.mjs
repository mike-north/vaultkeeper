// A separate process without a capability must not receive a direct secret.
import { VaultKeeper, AuthorizationDeniedError } from '../../packages/vaultkeeper/dist/index.js'

try {
  const vault = await VaultKeeper.init({
    configDir: process.env.VAULTKEEPER_CONFIG_DIR,
    skipDoctor: true,
  })
  let denied = false
  try {
    vault.getSecret(undefined)
  } catch (error) {
    denied =
      error instanceof AuthorizationDeniedError &&
      !String(error).includes('vk-mvp-synthetic-secret-83f6')
  }
  if (!denied) throw new Error('missing capability was not refused')
  console.log('SDK refused a request without a capability')
} catch {
  console.error('SDK refusal not verified')
  process.exitCode = 1
}
