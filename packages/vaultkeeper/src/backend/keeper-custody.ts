/** Adapt the SDK's text backends to the byte port owned by the Rust keeper. */
import { Buffer } from 'node:buffer'
import type { HostCustody, HostSigningBackend } from '@vaultkeeper/wasm'
import {
  AuthorizationDeniedError,
  DecryptionError,
  FilesystemError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
  NotCapableError,
  SecretNotFoundError,
  VaultError,
  isSdkError,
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
  operation: (custody: HostCustody, backendType: () => string) => Promise<T>,
): Promise<T> {
  // Preserve CommonJS consumers and avoid initializing WASM on key-only paths.
  const engine = await import('@vaultkeeper/wasm').catch(() => {
    throw new VaultError(
      'Could not load the keeper engine. Reinstall vaultkeeper and its WASM dependency, then retry.',
    )
  })
  // The SDK owns this UTF-16 copy until the engine finishes the read.
  let readBytes: Buffer | undefined
  let backendType = 'custom'
  // Only this adapter can associate a fresh rejection identity with a verified SDK error.
  let typedFailure: { rejection: object; error: VaultError } | undefined
  /** Retain the SDK error here while the keeper handles the callback failure. */
  const bridgeFailure = (error: unknown): never => {
    const rejection = new Error('The host custody call failed. Check the backend and retry.')
    if (isSdkError(error)) {
      typedFailure = { rejection, error }
    }
    throw rejection
  }
  /** Transfer only SDK-owned errors across the host boundary. */
  const preserveTypedFailure = async <T>(callback: () => Promise<T>): Promise<T> => {
    try {
      return await callback()
    } catch (error) {
      return bridgeFailure(error)
    }
  }
  const custody = new engine.HostCustody(
    {
      // Read lazily, inside the engine's typed error boundary.
      get type() {
        backendType = backend.type
        return backendType
      },
      get displayName() {
        return backend.displayName
      },
      store: (id, value) =>
        preserveTypedFailure(async () => {
          // Use the same JS code units as the public string API, including isolated
          // surrogates. The backend remains responsible for its storage encoding.
          const bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength)
          await backend.store(id, bytes.toString('utf16le'))
        }),
      delete: (id) => preserveTypedFailure(() => backend.delete(id)),
      exists: (id) => preserveTypedFailure(() => backend.exists(id)),
      retrieve: (id) =>
        preserveTypedFailure(async () => {
          const value = await backend.retrieve(id)
          if (typeof value !== 'string') throw new VaultError('The custody value must be a string.')
          readBytes = Buffer.from(value, 'utf16le')
          return readBytes
        }),
      getCapabilities: () =>
        preserveTypedFailure(async () => {
          const report = await getBackendCapabilities(backend)
          // The two presence fields decide whether a fresh human action is enforced, so
          // read them by property access, which also runs accessor-defined fields, and
          // never let cloning drop them. A malformed scope stays malformed, so the
          // keeper refuses it itself.
          // Each accessor runs exactly once: the two presence fields are destructured, and
          // the rest spread reads only the remaining own enumerable (extension) fields.
          const { presencePerUse, presenceEnforcedOperations, ...extensions } = report
          return {
            ...structuredClone(extensions),
            presencePerUse: structuredClone(presencePerUse),
            ...(presenceEnforcedOperations === undefined
              ? {}
              : { presenceEnforcedOperations: structuredClone(presenceEnforcedOperations) }),
          }
        }),
      // Resolve host members only inside the keeper's audited callback.
      get signing(): HostSigningBackend {
        try {
          if (!isSigningBackend(backend)) {
            throw new VaultError('The host backend does not support signing custody.')
          }
        } catch (error) {
          return bridgeFailure(error)
        }
        return {
          signingSuites: () =>
            preserveTypedFailure(async () => structuredClone(await backend.signingSuites())),
          generateSigningKey: (id, suite) =>
            preserveTypedFailure(() => backend.generateSigningKey(id, suite)),
          getPublicKey: (id) =>
            preserveTypedFailure(async () => {
              const key = await backend.getPublicKey(id)
              return structuredClone({
                publicKeyPem: key.publicKeyPem,
                algorithm: key.algorithm,
                kid: key.kid,
              })
            }),
          signForKey: (id, kid, suite, data) =>
            preserveTypedFailure(() =>
              backend
                .signForKey(
                  id,
                  kid,
                  suite,
                  Buffer.from(data.buffer, data.byteOffset, data.byteLength),
                )
                .then((outcome) => {
                  // Read each host accessor exactly once.
                  const { signature, version, evidence } = outcome
                  return structuredClone({
                    signature,
                    ...(version === undefined ? {} : { version }),
                    ...(evidence === undefined ? {} : { evidence }),
                  })
                }),
            ),
        }
      },
    },
    configDir,
  )
  try {
    return await operation(custody, () => backendType)
  } catch (error) {
    if (
      typedFailure !== undefined &&
      engine._matchesCustodyFailure(error, typedFailure.rejection)
    ) {
      throw typedFailure.error
    }
    if (error instanceof engine.AuthorizationDeniedError) {
      throw new AuthorizationDeniedError(error.message)
    }
    if (error instanceof engine.SecretNotFoundError) {
      throw new SecretNotFoundError(error.message)
    }
    if (error instanceof engine.DecryptionError) {
      throw new DecryptionError(error.message, error.path ?? configDir)
    }
    if (error instanceof engine.FilesystemError) {
      // The engine only forwards recognized errno metadata for the requested asset.
      const cause =
        error.code === undefined
          ? undefined
          : Object.assign(new VaultError(error.message), { code: error.code })
      throw new FilesystemError(
        error.message,
        error.path ?? configDir,
        error.permission ?? 'read',
        cause,
      )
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
        error.backendType ?? backendType,
        error.capability ?? 'presencePerUse',
      )
    }
    if (error instanceof engine.VaultError) {
      throw new VaultError(error.message)
    }
    throw new VaultError(
      'The keeper could not complete the custody request. Check the backend and audit log, then retry.',
    )
  } finally {
    readBytes?.fill(0)
  }
}
