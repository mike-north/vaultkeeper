/**
 * Backend abstraction layer barrel export.
 */

export type {
  SecretBackend,
  BackendFactory,
  ListableBackend,
  SigningBackend,
  SigningOutcome,
  PresenceCapableBackend,
  BackendCapabilities,
  PresenceOperation,
} from './types.js'
export {
  isListableBackend,
  isSigningBackend,
  isPresenceCapableBackend,
  getBackendCapabilities,
} from './types.js'
export type { SetupQuestion, SetupChoice, SetupResult, BackendSetupFactory } from './setup-types.js'
export { BackendRegistry } from './registry.js'
export { KeychainBackend } from './keychain-backend.js'
export { DpapiBackend } from './dpapi-backend.js'
export { SecretToolBackend } from './secret-tool-backend.js'
export { FileBackend } from './file-backend.js'
export { OnePasswordBackend } from './one-password-backend.js'
export { YubikeyBackend } from './yubikey-backend.js'
