/**
 * vaultkeeper — Unified, policy-enforced secret storage across OS backends.
 *
 * @packageDocumentation
 */

// Side-effect: register all built-in backends with BackendRegistry
import './backend/register-builtins.js'

export {
  VaultError,
  BackendLockedError,
  DeviceNotPresentError,
  AuthorizationDeniedError,
  FiniteUseTokenError,
  NotCapableError,
  PresenceDeclinedError,
  PresenceTimeoutError,
  BackendUnavailableError,
  PluginNotFoundError,
  SecretNotFoundError,
  TokenExpiredError,
  KeyRotatedError,
  KeyRevokedError,
  TokenRevokedError,
  UsageLimitExceededError,
  IdentityMismatchError,
  ExecutableTrustRequiredError,
  ExecError,
  InvalidTokenError,
  AccessorConsumedError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
  SigningKeyNotFoundError,
  SigningKeyAlreadyExistsError,
  SigningNotSupportedError,
  DecryptionError,
  InventoryIncompleteError,
  FetchError,
  SetupError,
  FilesystemError,
  AclStagingError,
  RotationInProgressError,
  ConfigValidationError,
  UnknownBackendTypeError,
  ConfigParseError,
  TestDoubleMisuseError,
  UnreachableError,
} from './errors.js'

export type {
  TrustTier,
  KeyStatus,
  PreflightCheckStatus,
  PreflightCheckErrorKind,
  PreflightCheckError,
  PreflightCheck,
  ScopedPreflightCheck,
  PreflightResult,
  VaultResponse,
  FetchRequest,
  ExecRequest,
  ExecResult,
  SecretAccessor,
  SignRequest,
  SignResult,
  VerifyRequest,
  SigningAlgorithm,
  SigningPublicKey,
  VaultConfig,
  BackendConfig,
} from './types.js'

export type {
  SecretBackend,
  BackendFactory,
  ListableBackend,
  SigningBackend,
  SigningOutcome,
  PresenceCapableBackend,
  BackendCapabilities,
  PresenceOperation,
} from './backend/index.js'
export type {
  SetupQuestion,
  SetupChoice,
  SetupResult,
  BackendSetupFactory,
} from './backend/index.js'
export {
  BackendRegistry,
  isListableBackend,
  isSigningBackend,
  isPresenceCapableBackend,
  getBackendCapabilities,
} from './backend/index.js'

export { CapabilityToken } from './identity/index.js'

export { VaultKeeper } from './vault.js'
export type {
  VaultKeeperOptions,
  SetupOptions,
  AuthorizeOptions,
  SetupOptionsBase,
  PresenceRequirementOptions,
  SecretTokenMap,
  ExecutableTrustStatus,
} from './vault.js'

export { redactSecrets, REDACTED } from './access/index.js'

export { defaultBackendType, platformNativeBackendType } from './config.js'
export { getDefaultConfigDir, getPlatformDefaultConfigDir, loadConfig } from './config.js'
export { migrateFileStore } from './file-store-migration.js'
export type { FileStoreMigrationOptions, FileStoreMigrationReport } from './file-store-migration.js'

export { runDoctor } from './doctor/runner.js'
export type { RunDoctorOptions } from './doctor/runner.js'
export type { Platform } from './util/platform.js'
