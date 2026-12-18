/** Connect an admitted SDK capability to the synchronous keeper delivery port. */
import { createSecretKey, randomBytes } from 'node:crypto'
import { AuthorizationDeniedError, TokenExpiredError, VaultError } from '../errors.js'
import type { SecretRelease } from '../identity/session.js'
import { tokenExpiryTime } from '../jwe/expiry-clock.js'
import { createToken } from '../jwe/token.js'
import type { VaultClaims } from '../types.js'

/** Prepare a handoff with a private ciphertext under a key scoped to this capability. @internal */
export async function prepareKeeperSecret(
  configDir: string,
  jwe: string,
  claims: VaultClaims,
): Promise<SecretRelease> {
  const engine = await import('@vaultkeeper/wasm').catch(() => {
    throw new VaultError('Could not load the keeper engine. Reinstall vaultkeeper and retry.')
  })
  // Seal validated claims with the SDK's canonical format. This avoids both
  // retaining a vault key and imposing the handoff cipher on older inputs.
  const bytes = randomBytes(32)
  const key = createSecretKey(bytes)
  let sealed: string
  try {
    sealed = await createToken(bytes, claims)
  } finally {
    bytes.fill(0)
  }
  const release = await engine.HostSealedSecret.prepare(
    configDir,
    jwe,
    sealed,
    key,
    claims.sub,
    claims.exp,
  )
  return (operation) => {
    try {
      return release.release(operation, tokenExpiryTime)
    } catch (error) {
      if (error instanceof engine.TokenExpiredError) {
        throw new TokenExpiredError(error.message, false)
      }
      if (error instanceof engine.AuthorizationDeniedError) {
        throw new AuthorizationDeniedError(error.message)
      }
      throw new VaultError('The keeper could not release the sealed secret.')
    }
  }
}
