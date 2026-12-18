/** Adapt the SDK's text backends to the byte port owned by the Rust keeper. */
import { Buffer } from 'node:buffer'
import type { HostCustody, HostSigningBackend } from '@vaultkeeper/wasm'
import {
  AuthorizationDeniedError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
  NotCapableError,
  VaultError,
} from '../errors.js'
import { getBackendCapabilities, isSigningBackend, type SecretBackend } from './types.js'

/**
 * Dispatch one SDK request through the engine while retaining the SDK's error
 * classes. Custody callbacks receive the input returned by the keeper.
 *
 * @internal
 */
export async function useKeeperCustody<T>(
  backend: SecretBackend,
  configDir: string,
  operation: (custody: HostCustody) => Promise<T>,
): Promise<T> {
  // Preserve CommonJS consumers and avoid initializing WASM on key-only paths.
  const engine = await import('@vaultkeeper/wasm').catch(() => {
    throw new VaultError(
      'Could not load the keeper engine. Reinstall vaultkeeper and its WASM dependency, then retry.',
    )
  })
  const custody = new engine.HostCustody(
    {
      // Read lazily, inside the engine's typed error boundary.
      get type() {
        return backend.type
      },
      get displayName() {
        return backend.displayName
      },
      store: async (id, value) => {
        // Use the same JS code units as the public string API, including isolated
        // surrogates. The backend remains responsible for its storage encoding.
        const bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength)
        await backend.store(id, bytes.toString('utf16le'))
      },
      delete: (id) => backend.delete(id),
      exists: (id) => backend.exists(id),
      getCapabilities: () => getBackendCapabilities(backend),
      // Resolve host members only inside the keeper's audited callback.
      get signing(): HostSigningBackend {
        if (!isSigningBackend(backend)) {
          throw new VaultError('The host backend does not support signing custody.')
        }
        return {
          signingSuites: () => backend.signingSuites(),
          generateSigningKey: (id, suite) => backend.generateSigningKey(id, suite),
          getPublicKey: (id) => backend.getPublicKey(id),
          signForKey: (id, kid, suite, data) =>
            backend.signForKey(
              id,
              kid,
              suite,
              Buffer.from(data.buffer, data.byteOffset, data.byteLength),
            ),
        }
      },
    },
    configDir,
  )
  try {
    return await operation(custody)
  } catch (error) {
    if (error instanceof engine.AuthorizationDeniedError) {
      throw new AuthorizationDeniedError(error.message)
    }
    if (error instanceof engine.InvalidAlgorithmError) {
      throw new InvalidAlgorithmError(error.message, error.algorithm ?? 'unknown', [
        ...error.allowed,
      ])
    }
    if (error instanceof engine.InvalidKeyMaterialError) {
      throw new InvalidKeyMaterialError(error.message)
    }
    if (error instanceof engine.NotCapableError) {
      throw new NotCapableError(
        error.message,
        error.backendType ?? backend.type,
        error.capability ?? 'presencePerUse',
      )
    }
    if (error instanceof engine.VaultError) {
      if (error.cause instanceof VaultError) {
        throw error.cause
      }
      throw new VaultError(error.message)
    }
    throw new VaultError(
      'The keeper could not complete the custody request. Check the backend and audit log, then retry.',
    )
  }
}
