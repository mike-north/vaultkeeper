/**
 * @vaultkeeper/wasm — WASM-backed vaultkeeper SDK for Node.js.
 *
 * Uses the Rust vaultkeeper-core compiled to WebAssembly, with Node.js
 * providing the host platform (file I/O, subprocess execution).
 *
 * @example
 * ```ts
 * import { createVaultKeeper } from '@vaultkeeper/wasm';
 *
 * const vault = await createVaultKeeper({ skipDoctor: true });
 * // setup() requires an explicit executable-trust choice. Bind the token to
 * // the calling executable (the safe, production choice):
 * const token = await vault.setup('my-secret', 'secret-value', {
 *   executablePath: process.argv[1],
 * });
 * // In tests/development you may instead deliberately skip the binding with
 * // `{ skipTrust: true }`.
 * const { claims, secret } = await vault.authorize(token);
 * // `claims` never contains the raw secret; read it once via the accessor:
 * const first4 = secret.read((value) => value.slice(0, 4));
 * ```
 *
 * @packageDocumentation
 */

// Workspace bridge for the Node file-store host.
export {
  _authenticatesStoreRecovery,
  _migrateStoreVault,
  _verifyStoreVault,
} from './store-migration.js'

// Re-export types
export type {
  WasmHostPlatform,
  FileFingerprint,
  ExecOptions,
  HttpFetchRequest,
  HttpFetchResponse,
  ApprovalContext,
  HostSecretBackend,
  HostBackendCapabilities,
  VaultKeeperOptions,
  SetupOptions,
  SetupOptionsBase,
  TrustTier,
  KeyStatus,
  VaultClaims,
  VaultResponse,
  SecretAccessor,
  AuthorizeResult,
  PreflightCheckStatus,
  PreflightCheck,
  PreflightResult,
  VaultConfig,
} from './types.js'

export { createNodeHost } from './node-host.js'

// Re-export the typed error hierarchy
export {
  VaultError,
  SecretNotFoundError,
  DecryptionError,
  FilesystemError,
  InvalidTokenError,
  TokenExpiredError,
  KeyRotatedError,
  KeyRevokedError,
  TokenRevokedError,
  UsageLimitExceededError,
  RotationInProgressError,
  AccessorConsumedError,
  ExecutableTrustRequiredError,
  IdentityMismatchError,
  BackendLockedError,
  DeviceNotPresentError,
  AuthorizationDeniedError,
  NotCapableError,
  PresenceDeclinedError,
  PresenceTimeoutError,
  BackendUnavailableError,
  PluginNotFoundError,
  ExecError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
  SigningKeyNotFoundError,
  SigningKeyAlreadyExistsError,
  SigningNotSupportedError,
  FetchError,
  ConfigValidationError,
  UnknownBackendTypeError,
  ConfigParseError,
  SetupError,
  MaterializeModeUnsupportedError,
  LockingNotSupportedError,
  InventoryIncompleteError,
} from './errors.js'
export type { ExecutableTrustRequiredReason } from './errors.js'

// Lazy-load the WASM module
import type {
  AuthorizeResult,
  HostSecretBackend,
  PreflightResult,
  SecretAccessor,
  SetupOptions,
  VaultClaims,
  VaultConfig,
  VaultKeeperOptions,
  VaultResponse,
} from './types.js'

import { createNodeHost } from './node-host.js'
import { InvalidTokenError, VaultError, mapWasmError } from './errors.js'
import { appendKeeperAudit, auditDirectory } from './node-audit.js'
import { Buffer } from 'node:buffer'
import { types } from 'node:util'
import { createDecipheriv } from 'node:crypto'
import type { HostCustodyOperation } from '../wasm/vaultkeeper_wasm.js'

// The WASM module types
type WasmBindings = typeof import('../wasm/vaultkeeper_wasm.js')
type WasmVaultKeeperInstance = Awaited<ReturnType<WasmBindings['createVaultKeeper']>>
type WasmAuthorizationInstance = Awaited<ReturnType<WasmVaultKeeperInstance['authorize']>>

let wasmBindings: WasmBindings | undefined

async function loadWasm(): Promise<WasmBindings> {
  wasmBindings ??= await import('../wasm/vaultkeeper_wasm.js')
  return wasmBindings
}

/**
 * Live fresh-action capabilities of a host custody instance. An omitted scope
 * covers all keyed operations when presence is available. This is a capability
 * report and does not attest that a person acted.
 *
 * @public
 */
export interface HostCustodyCapabilities {
  /** Whether this configured instance can force a distinct action per use. */
  readonly presencePerUse: boolean
  /** Operations for which the instance forces that action. Omit only for full coverage. */
  readonly presenceEnforcedOperations?: readonly ('read' | 'store' | 'delete' | 'sign')[]
}

/**
 * Host callbacks for keeper-governed administration. The adapter owns the
 * encoding of values and may use store's byte view only until its promise
 * settles. Callbacks must not reenter the vault. Backend identity is static.
 *
 * @public
 */
export interface HostCustodyBackend extends Pick<
  HostSecretBackend,
  'type' | 'displayName' | 'delete' | 'exists'
> {
  /** Publish a value using the backend's encoding of the supplied bytes. */
  store(id: string, value: Uint8Array): Promise<void>
  /** Read the named value as bytes, or return null for an absent secret. */
  retrieve?(id: string): Promise<Uint8Array | null>
  /** Probe live capabilities. An omitted callback advertises no presence support. */
  getCapabilities?(): Promise<HostCustodyCapabilities>
  /** Signing custody for this configured backend, when supported. */
  readonly signing?: HostSigningBackend
}

/** Public SPKI and the fingerprint and suite committed to by signing.
 * @public
 */
export interface HostSigningPublicKey {
  /** SPKI PEM encoding of the public half. */
  readonly publicKeyPem: string
  /** Fully specified JOSE algorithm of the enrolled key. */
  readonly algorithm: 'ML-DSA-87'
  /** Base64url SHA-384 fingerprint of the SPKI DER. */
  readonly kid: string
}

/** Raw signature and optional facts established by the call that produced it.
 * @public
 */
export interface HostSigningOutcome {
  /** Signature over the exact bytes passed to the signing callback. */
  readonly signature: Uint8Array
  /** Custody-assigned asset version for this signature. */
  readonly version?: string
  /** Fresh action required and observed during this signature, with Unix seconds. */
  readonly evidence?: { readonly mechanism: string; readonly at: number }
}

/** Byte-oriented signing port for the configured host backend.
 * @public
 */
export interface HostSigningBackend {
  /** Suites currently available for enrollment. */
  signingSuites(): Promise<readonly HostSigningPublicKey['algorithm'][]>
  /** Generate a key within custody, refusing a suite the backend cannot enroll. */
  generateSigningKey(id: string, algorithm: HostSigningPublicKey['algorithm']): Promise<void>
  /** Inspect the public identity of a named signing key. */
  getPublicKey(id: string): Promise<HostSigningPublicKey>
  /** Check fingerprint and suite and sign with the same key instance. */
  signForKey(
    id: string,
    kid: string,
    algorithm: HostSigningPublicKey['algorithm'],
    data: Uint8Array,
  ): Promise<HostSigningOutcome>
}

/** Commands sent to the keeper's signing port with an independently bound name. */
type SigningCommand =
  | { readonly operation: 'enroll'; readonly suite: string }
  | { readonly operation: 'publicKey' }
  | { readonly operation: 'sign'; readonly kid: string; readonly suite: string }

/** Correlate a port rejection with its redacted result without storing it on either error. */
const custodyFailures = new WeakMap<object, VaultError>()

/**
 * Confirm that a custody failure corresponds to a rejection identity already held by the SDK.
 * The bridge can compare identities but cannot retrieve the original rejection.
 *
 * @internal
 */
export function _matchesCustodyFailure(error: unknown, rejection: object): boolean {
  const mapped = custodyFailures.get(rejection)
  return mapped !== undefined && mapped === error
}

/** Administrative callbacks retain their host diagnostics for direct WASM consumers. */
function administrativeCustodyFailure(cause: unknown): VaultError {
  if (cause instanceof VaultError) return cause
  const wrapped = new VaultError('The host custody call failed. Check the backend and retry.')
  wrapped.cause = cause
  return wrapped
}

/**
 * A configured host custody adapter driven by the Rust keeper. Each backend
 * call requires an acknowledged decision in the Node keeper audit log.
 * Opening the adapter does not initialize a vault or its token keys.
 *
 * @public
 */
export class HostCustody {
  /** Bind custody and its audit directory without contacting the backend. */
  constructor(
    private readonly backend: HostCustodyBackend,
    private readonly configDir: string,
  ) {}

  /** Publish bytes after the keeper acknowledges the write and checks presence requirements. */
  async store(id: string, value: Uint8Array, requirePresence = false): Promise<void> {
    if (!types.isUint8Array(value)) {
      throw new VaultError(
        'The custody write needs a Uint8Array. Encode the value as bytes and retry.',
      )
    }
    await this.#run((operations) => operations.Store, id, value, requirePresence)
  }

  /** Return custody bytes after the keeper acknowledges the decision and release. */
  async retrieve(id: string): Promise<Uint8Array> {
    const { result } = await this.#run((operations) => operations.Retrieve, id)
    if (!types.isUint8Array(result)) {
      throw new VaultError('The keeper returned an invalid secret read result.')
    }
    return result
  }

  /** Remove a named secret after the keeper acknowledges the deletion. */
  async delete(id: string, requirePresence = false): Promise<void> {
    await this.#run((operations) => operations.Delete, id, new Uint8Array(), requirePresence)
  }

  /** Inspect the named secret after the keeper acknowledges the existence probe. */
  async exists(id: string): Promise<boolean> {
    const { result } = await this.#run((operations) => operations.Exists, id)
    if (typeof result !== 'boolean') {
      throw new VaultError(
        'The host existence probe returned invalid metadata. Check the backend and retry.',
      )
    }
    return result
  }

  /** Enroll a key after the keeper records the decision and checks the suite. */
  async enrollSigningKey(id: string, suite: string): Promise<HostSigningPublicKey> {
    // Invalid UTF-16 and non-string values must still reach the audited refusal.
    const safeSuite = typeof suite === 'string' ? Buffer.from(suite).toString('utf8') : ''
    const { result } = await this.#run({ operation: 'enroll', suite: safeSuite }, id)
    return this.#decodePublicKey(result)
  }

  /** Inspect the public key after the keeper records the lookup decision. */
  async getSigningPublicKey(id: string): Promise<HostSigningPublicKey> {
    const { result } = await this.#run({ operation: 'publicKey' }, id)
    return this.#decodePublicKey(result)
  }

  /**
   * Release a verified detached JWS to the trusted adapter after audit acknowledgement.
   * The adapter supplies the key reference, key id and suite, and no capability is checked here:
   * any holder of this `HostCustody` can sign with any enrolled key.
   */
  async sign(
    id: string,
    kid: string,
    suite: string,
    payload: Uint8Array,
    requirePresence = false,
  ): Promise<string> {
    if (!types.isUint8Array(payload) || typeof kid !== 'string') {
      throw new VaultError('Signing requires a key fingerprint, suite and Uint8Array payload.')
    }
    // Bind the signed and audited bytes before custody dispatch can yield.
    const snapshot = new Uint8Array(payload)
    try {
      const { result } = await this.#run(
        {
          operation: 'sign',
          kid,
          suite: typeof suite === 'string' ? Buffer.from(suite).toString('utf8') : '',
        },
        id,
        snapshot,
        requirePresence,
      )
      if (typeof result !== 'string') {
        throw new VaultError('The keeper returned an invalid signing result.')
      }
      return result
    } finally {
      snapshot.fill(0)
    }
  }

  /** Decode only the validated public metadata published by the keeper. */
  #decodePublicKey(result: unknown): HostSigningPublicKey {
    const key: unknown = typeof result === 'string' ? JSON.parse(result) : undefined
    if (
      typeof key === 'object' &&
      key !== null &&
      'publicKeyPem' in key &&
      typeof key.publicKeyPem === 'string' &&
      'kid' in key &&
      typeof key.kid === 'string' &&
      'algorithm' in key &&
      key.algorithm === 'ML-DSA-87'
    ) {
      return { publicKeyPem: key.publicKeyPem, kid: key.kid, algorithm: key.algorithm }
    }
    throw new VaultError('The keeper returned invalid signing key metadata.')
  }

  /** Inspect the live instance after the keeper acknowledges the capability probe. */
  async getCapabilities(): Promise<HostCustodyCapabilities> {
    const { capabilities } = await this.#run((operations) => operations.Capabilities, '')
    return this.#requireCapabilities(capabilities)
  }

  /** Inspect capabilities for a named read or signing operation, binding the audit record to it. */
  async getCapabilitiesFor(
    id: string,
    operation: 'read' | 'sign',
  ): Promise<HostCustodyCapabilities> {
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- Untyped callers must not turn an unknown operation into a sign probe.
    if (operation !== 'read' && operation !== 'sign') {
      throw new VaultError('The capability probe needs a read or sign operation.')
    }
    const { capabilities } = await this.#run(
      (operations) =>
        operation === 'read' ? operations.ReadCapabilities : operations.SignCapabilities,
      id,
    )
    return this.#requireCapabilities(capabilities)
  }

  /** Refuse a missing host report for either kind of capability inspection. */
  #requireCapabilities(capabilities: HostCustodyCapabilities | undefined): HostCustodyCapabilities {
    if (capabilities === undefined) {
      throw new VaultError(
        'The host capability probe did not return metadata. Check the backend and retry.',
      )
    }
    return capabilities
  }

  /** Keep backend failure details scoped to this request and outside the WASM audit boundary. */
  async #run(
    select:
      | ((operations: WasmBindings['HostCustodyOperation']) => HostCustodyOperation)
      | SigningCommand,
    id: string,
    value: Uint8Array = new Uint8Array(),
    requirePresence = false,
  ): Promise<{ result: unknown; capabilities: HostCustodyCapabilities | undefined }> {
    if (typeof id !== 'string' || typeof requirePresence !== 'boolean') {
      throw new VaultError(
        'The custody request has invalid inputs. Supply a string name and a boolean presence requirement, then retry.',
      )
    }
    let failure: { cause: unknown; capabilityProbe: boolean } | undefined
    let capabilities: HostCustodyCapabilities | undefined
    let scopedProbe = false
    let readOperation = false
    // Read and signing failures require a terminal audit record; probes are authorized before dispatch.
    const auditState = { failureRecorded: false }
    const invoke = async <T>(callback: () => Promise<T>, capabilityProbe = false): Promise<T> => {
      try {
        return await callback()
      } catch (cause) {
        failure = { cause, capabilityProbe }
        throw new VaultError('The custody callback failed. Check the backend and retry.')
      }
    }

    // wasm-bindgen converts JS strings to UTF-8. Reserve a disjoint prefix
    // for names that would otherwise be changed by that conversion.
    const boundId =
      id.startsWith('\0') || Buffer.from(id).toString('utf8') !== id
        ? `\0${JSON.stringify(id)}`
        : id
    const originalId = (authorizedId: string): string => {
      if (authorizedId !== boundId) {
        throw new VaultError(
          'Custody received a different name from its request. Reopen the vault and retry.',
        )
      }
      return id
    }
    const host = {
      // Read under the guard below, so a malformed backend fails with a typed error.
      type: '',
      displayName: '',
      store: async (authorizedId: string, bytes: Uint8Array) => {
        try {
          await invoke(() => this.backend.store(originalId(authorizedId), bytes))
        } finally {
          // Transfer removes this view's access to its buffer; the backend now
          // owns those bytes and there is nothing left for this view to erase.
          if (bytes.byteLength !== 0) bytes.fill(0)
        }
      },
      delete: (authorizedId: string) => invoke(() => this.backend.delete(originalId(authorizedId))),
      exists: (authorizedId: string) => invoke(() => this.backend.exists(originalId(authorizedId))),
      retrieve: (authorizedId: string) =>
        invoke(async () => {
          const result = this.backend.retrieve?.(originalId(authorizedId))
          if (result === undefined)
            throw new VaultError('The host backend has no secret read port.')
          return result
        }),
      getCapabilities: () =>
        invoke(async () => {
          const reported: HostCustodyCapabilities = (await this.backend.getCapabilities?.()) ?? {
            presencePerUse: false,
          }
          const { presencePerUse, presenceEnforcedOperations } = reported
          // Validate the array brand without widening its element type.
          const arrayScope: boolean = Array.isArray(presenceEnforcedOperations)
          const known =
            presenceEnforcedOperations === undefined
              ? { presencePerUse }
              : {
                  presencePerUse,
                  // The keeper classifies malformed scope values as part of its decision.
                  presenceEnforcedOperations: arrayScope
                    ? [...presenceEnforcedOperations]
                    : presenceEnforcedOperations,
                }
          // Scoped authorization preflights use the same facts as the keeper.
          // Instance inspection still returns backend-specific extensions.
          capabilities = scopedProbe ? known : reported
          return known
        }, true),
    }

    try {
      try {
        host.type = this.backend.type
        host.displayName = this.backend.displayName
      } catch {
        throw new VaultError(
          'The host backend metadata is unavailable. Check the backend and retry.',
        )
      }
      const wasm = await loadWasm()
      const directory = auditDirectory(
        this.configDir,
        process.platform === 'win32' ? 'win32' : 'posix',
        process.cwd(),
      )
      const audit = {
        recordAudit: (line: string) => {
          const acknowledged = appendKeeperAudit(directory, line)
          const record: unknown = JSON.parse(line)
          if (
            record !== null &&
            typeof record === 'object' &&
            'outcome' in record &&
            record.outcome === 'backend-failed'
          )
            auditState.failureRecorded = true
          return acknowledged
        },
      }
      if (typeof select !== 'function') {
        // Resolve the port only during an audited keeper callback: even a lazy
        // backend property can fail and must follow the callback failure path.
        const signing = (): HostSigningBackend => {
          const port = this.backend.signing
          if (port === undefined)
            throw new VaultError('The host backend does not support signing custody.')
          return port
        }
        const signingHost = {
          ...host,
          signingSuites: () => invoke(() => signing().signingSuites()),
          generateSigningKey: (authorizedId: string, suite: HostSigningPublicKey['algorithm']) =>
            invoke(() => signing().generateSigningKey(originalId(authorizedId), suite)),
          getPublicKey: (authorizedId: string) =>
            invoke(() => signing().getPublicKey(originalId(authorizedId))),
          signForKey: (
            authorizedId: string,
            kid: string,
            suite: HostSigningPublicKey['algorithm'],
            input: Uint8Array,
          ) => invoke(() => signing().signForKey(originalId(authorizedId), kid, suite, input)),
        }
        const result: unknown = await wasm.runHostSigning(
          signingHost,
          audit,
          boundId,
          JSON.stringify(select),
          value,
          requirePresence,
        )
        return { result, capabilities }
      }
      const operation = select(wasm.HostCustodyOperation)
      readOperation = operation === wasm.HostCustodyOperation.Retrieve
      scopedProbe =
        operation === wasm.HostCustodyOperation.ReadCapabilities ||
        operation === wasm.HostCustodyOperation.SignCapabilities
      const result: unknown = await wasm.runHostCustody(
        host,
        audit,
        operation,
        boundId,
        value,
        requirePresence,
      )
      return { result, capabilities }
    } catch (error) {
      if (failure === undefined) {
        throw mapWasmError(error)
      }
      const { cause, capabilityProbe } = failure
      const needsFailureRecord = readOperation || typeof select !== 'function'
      const mapped =
        needsFailureRecord || capabilityProbe
          ? mapWasmError(error)
          : administrativeCustodyFailure(cause)
      if (
        (!needsFailureRecord || auditState.failureRecorded) &&
        typeof cause === 'object' &&
        cause !== null
      ) {
        custodyFailures.set(cause, mapped)
      }
      throw mapped
    }
  }
}

/**
 * Supplies an independent copy of the capability key for sealed delivery.
 * The returned bytes are cleared after each use, including failed decryption.
 * @public
 */
export interface SealedSecretKey {
  /** Return a fresh, writable copy of the key bytes. */
  export(): Uint8Array
}

/**
 * Synchronous delivery of a sealed secret after SDK admission in Node.
 * The trusted SDK supplies the exact original token and a private `dir` /
 * `A256GCM` JWE carrying the admitted claims under a capability-scoped key.
 * @public
 */
export class HostSealedSecret {
  private constructor(
    private readonly wasm: WasmBindings,
    private readonly directory: string,
    private readonly jwe: string,
    private readonly sealed: string,
    private readonly key: SealedSecretKey,
    private readonly asset: string,
    private readonly deadline: number,
  ) {}

  /** Prepare the synchronous engine and resolve the audit directory. */
  static async prepare(
    configDir: string,
    jwe: string,
    sealed: string,
    key: SealedSecretKey,
    asset: string,
    deadline: number,
  ): Promise<HostSealedSecret> {
    return new HostSealedSecret(
      await loadWasm(),
      auditDirectory(configDir, process.platform === 'win32' ? 'win32' : 'posix', process.cwd()),
      jwe,
      sealed,
      key,
      asset,
      deadline,
    )
  }

  /** Open the admitted ciphertext after acknowledgement and check the deadline using the SDK clock. */
  release(operation: 'read' | 'fetch' | 'exec', now: () => number): string {
    const audit = { recordAudit: (line: string) => appendKeeperAudit(this.directory, line) }
    const result = callSync<unknown>(() =>
      this.wasm.releaseHostSealedSecret(
        audit,
        operation,
        JSON.stringify(this.asset),
        this.jwe,
        () => {
          if (now() >= this.deadline) return null
          const value = openAdmittedSecret(this.sealed, this.asset, this.key, this.deadline)
          return now() >= this.deadline ? null : value
        },
      ),
    )
    if (typeof result !== 'string')
      throw new VaultError('The keeper returned an invalid sealed secret.')
    return result
  }
}

/** Reopen the private delivery ciphertext, preserving JavaScript string code units. */
function openAdmittedSecret(
  jwe: string,
  asset: string,
  key: SealedSecretKey,
  deadline: number,
): string {
  const [header, encryptedKey, iv, ciphertext, tag] = jwe.split('.')
  if (
    header === undefined ||
    encryptedKey !== '' ||
    iv === undefined ||
    ciphertext === undefined ||
    tag === undefined
  ) {
    throw new VaultError('Invalid admitted sealed secret.')
  }
  const keyBytes = key.export()
  let plaintext: Buffer | undefined
  try {
    const decipher = createDecipheriv('aes-256-gcm', keyBytes, Buffer.from(iv, 'base64url'), {
      authTagLength: 16,
    })
    decipher.setAAD(Buffer.from(header, 'ascii'))
    decipher.setAuthTag(Buffer.from(tag, 'base64url'))
    plaintext = decipher.update(Buffer.from(ciphertext, 'base64url'))
    decipher.final()
    const claims: unknown = JSON.parse(new TextDecoder().decode(plaintext))
    if (
      typeof claims !== 'object' ||
      claims === null ||
      !('val' in claims) ||
      typeof claims.val !== 'string' ||
      claims.val.trim() === '' ||
      ('kty' in claims && claims.kty !== 'secret') ||
      !('sub' in claims) ||
      claims.sub !== asset ||
      !('exp' in claims) ||
      claims.exp !== deadline
    ) {
      throw new VaultError('The sealed secret does not match its admission.')
    }
    return claims.val
  } finally {
    plaintext?.fill(0)
    keyBytes.fill(0)
  }
}

/** Run a synchronous WASM call, re-throwing failures as typed {@link VaultError}s. */
function callSync<T>(fn: () => T): T {
  try {
    return fn()
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}

/** Run an async WASM call, re-throwing failures as typed {@link VaultError}s. */
async function callAsync<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn()
  } catch (thrown) {
    throw mapWasmError(thrown)
  }
}

/**
 * Describe a runtime value's type for a type-guard error message. Distinguishes
 * the cases that actually reach these guards from untyped JS callers — `null`,
 * arrays, and Promises (an un-awaited `setup()` call is a common mistake) — from
 * a bare `typeof`, which would report all three unhelpfully as `'object'`. The
 * article is chosen to read cleanly: `undefined` takes none ("received
 * undefined"), `object` takes "an", every other `typeof` takes "a".
 */
function describeType(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'an array'
  if (value instanceof Promise) return 'a Promise (did you forget to await?)'
  const type = typeof value
  if (type === 'undefined') return 'undefined'
  if (type === 'object') return 'an object'
  return `a ${type}`
}

/**
 * Reject a non-string argument before it crosses the WASM boundary. The
 * generated wasm-bindgen glue reads a JS string's bytes directly
 * (`passStringToWasm0`); handing it a number, object, or un-awaited Promise
 * corrupts that read and crashes the process with an opaque native
 * `'memory access out of bounds'` fault instead of a catchable error (issue
 * #192). Guarding the JS type here turns that into a clear `TypeError`.
 *
 * `value` is typed `unknown` rather than `string` on purpose: these wrapper
 * methods are reachable from untyped JavaScript, where the declared `string`
 * parameter type is not enforced at runtime, so the check is genuinely
 * load-bearing (and not an unnecessary condition on an already-`string` value).
 */
function ensureStringArg(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a string, but received ${describeType(value)}`)
  }
}

/**
 * `authorize()`-specific analogue of {@link ensureStringArg}. Because the
 * argument is a JWE token, a non-string is surfaced as {@link InvalidTokenError}
 * — the same typed error a malformed token *string* already produces — so that
 * every bad-token input to `authorize()` is catchable under one type. Prevents
 * the same native `'memory access out of bounds'` fault described above (issue
 * #192).
 */
function ensureJweString(value: unknown): asserts value is string {
  if (typeof value !== 'string') {
    throw new InvalidTokenError(
      `authorize() requires the JWE token as a string, but received ${describeType(value)}`,
    )
  }
}

/**
 * One-time accessor for a pending capability handle. The keeper releases its
 * plaintext only through the synchronous bridge call in `read()`.
 */
class WasmSecretAccessor implements SecretAccessor {
  readonly #auth: WasmAuthorizationInstance

  constructor(auth: WasmAuthorizationInstance) {
    this.#auth = auth
  }

  get available(): boolean {
    return this.#auth.secretAvailable
  }

  read<T>(fn: (secret: string) => T): T {
    // readSecret() throws an `accessor-consumed` error on the second call,
    // which callSync maps to AccessorConsumedError.
    const secret = callSync(() => this.#auth.readSecret())
    return fn(secret)
  }
}

/**
 * A VaultKeeper instance backed by Rust/WASM.
 *
 * Provides the same API as the pure TypeScript VaultKeeper but with
 * the Rust core handling all crypto, token lifecycle, and business logic.
 *
 * @public
 */
export class VaultKeeper {
  #inner: WasmVaultKeeperInstance

  private constructor(inner: WasmVaultKeeperInstance) {
    this.#inner = inner
  }

  /**
   * Create a new VaultKeeper instance.
   *
   * @param options - Initialization options (e.g., `skipDoctor`)
   * @param configDir - Override the config directory (default: platform standard)
   * @throws {@link AuthorizationDeniedError} If a fresh vault's key initialization cannot be recorded.
   */
  static async create(options?: VaultKeeperOptions, configDir?: string): Promise<VaultKeeper> {
    const bindings = await loadWasm()
    const { dangerouslySkipAclCheck = false, ...coreOptions } = options ?? {}
    const host = createNodeHost(configDir, { dangerouslySkipAclCheck })
    const inner = await callAsync(() => bindings.createVaultKeeper(host, coreOptions))
    return new VaultKeeper(inner)
  }

  /**
   * Run doctor preflight checks.
   *
   * @remarks
   * Returns the same required-vs-informational `PreflightResult` model as the
   * `vaultkeeper` library and CLI. Note this runs the **unscoped** preflight: it
   * is not narrowed to the `file` backend this SDK uses, so the platform-native
   * credential tool (`security`/`powershell`/`secret-tool`) is reported
   * `required: true` even though nothing here uses it. For this SDK's
   * file-backend usage treat that entry as an inventory signal, not a readiness
   * gate — only `openssl` genuinely gates file-backend operation. See the
   * package README's "Doctor / preflight checks" section.
   */
  async doctor(): Promise<PreflightResult> {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-return -- WASM boundary: wasm-bindgen returns untyped JsValue
    return callAsync(() => this.#inner.doctor())
  }

  /**
   * Create a JWE token encapsulating a secret.
   *
   * @remarks
   * **Explicit executable-trust choice required.** Like the TypeScript
   * `vaultkeeper` library's `setup()`, this method no longer defaults to
   * skipping the executable-identity binding. The caller must make an
   * unambiguous decision via {@link SetupOptions}: provide exactly one of
   * `executablePath` (verify and bind the calling executable's identity into
   * the token) or `skipTrust`
   * (`true` — a development-only opt-out). Supplying neither — or both — or the
   * retired `'dev'` sentinel as `executablePath` throws
   * {@link ExecutableTrustRequiredError} rather than silently minting an unbound
   * `'dev'` token. Inspect the error's `reason` (`'missing-choice'` |
   * `'conflicting-choice'` | `'legacy-dev-sentinel'`) to distinguish the cases.
   *
   * **Executable-trust verification.** When `executablePath` is supplied, the
   * executable is hashed and run through trust verification (Sigstore →
   * trust-manifest match → TOFU first-encounter), and the verified hash is bound
   * into the token's `exe` claim. A hash that conflicts with a previously
   * approved value throws {@link IdentityMismatchError}. The first-encounter
   * TOFU record is persisted only after the token has been minted, so a failed
   * `setup()` never leaves a premature trust record behind.
   *
   * **Backend divergence.** Unlike the TypeScript `vaultkeeper` library's
   * `setup(secretName, options?)`, this method does not read from the backend —
   * it mints the token directly from `secretValue`. It never calls
   * {@link VaultKeeper.store} / {@link VaultKeeper.retrieve} or looks at
   * anything already persisted under `secretName`, so a prior `store()` call has
   * no effect on what `setup()` encapsulates. This is an intentional divergence
   * between the two SDKs' `setup()` contracts, not a bug.
   *
   * **Seeing a compile error here?** A bare `vault.setup('NAME', 'value')` or
   * `vault.setup('NAME', 'value', {})` fails to typecheck (e.g. TS2554
   * "Expected 3 arguments, but got 2" or TS2345 "Argument … is not assignable")
   * precisely because the mandatory trust choice is missing. The fix is to add
   * **exactly one** of `executablePath: '<path>'` (verify the caller —
   * production) or `skipTrust: true` (skip verification — development only).
   * Supplying both fails to typecheck for the same reason.
   *
   * @example
   * ```ts
   * // Production: bind the token to the calling executable's identity.
   * const token = await vault.setup('MY_API_KEY', 'secret-value', {
   *   executablePath: '/usr/local/bin/my-tool',
   * })
   *
   * // Local development: skip executable-trust verification.
   * const devToken = await vault.setup('MY_API_KEY', 'secret-value', { skipTrust: true })
   * ```
   *
   * @throws {@link ExecutableTrustRequiredError} If neither `executablePath` nor
   *   `skipTrust: true` is provided, if both are, or if `executablePath` is the
   *   retired legacy `'dev'` opt-out sentinel (use `skipTrust: true`).
   * @throws {@link IdentityMismatchError} If `executablePath`'s current hash no
   *   longer matches a previously approved value (TOFU conflict).
   * @throws TypeError If `secretName` or `secretValue` is not a string (guards
   *   the WASM boundary against a native memory fault).
   */
  async setup(secretName: string, secretValue: string, options: SetupOptions): Promise<string> {
    ensureStringArg(secretName, 'setup() secretName')
    ensureStringArg(secretValue, 'setup() secretValue')
    // A plain-JavaScript caller can pass no options despite the required type;
    // the WASM core still throws ExecutableTrustRequiredError('missing-choice')
    // for an absent or empty choice, preserving the runtime backstop.
    return callAsync(() => this.#inner.setup(secretName, secretValue, options))
  }

  /**
   * Decrypt and validate a JWE token after checking for published token key changes.
   *
   * The returned `claims` never contain the raw secret value. Read the secret
   * through the one-time {@link SecretAccessor} on `result.secret`, which
   * requires audit acknowledgement and checks token expiry at release.
   *
   * @throws {@link InvalidTokenError} If `jwe` is not a string (e.g. a number,
   *   object, or an un-awaited `setup()` Promise) or is a malformed token
   *   string. The non-string guard runs before the value crosses into WASM,
   *   turning what would otherwise be an opaque native memory fault into this
   *   typed error.
   */
  async authorize(jwe: string): Promise<AuthorizeResult> {
    ensureJweString(jwe)
    const auth = await callAsync(() => this.#inner.authorize(jwe))
    // The claims/response getters deserialize on the WASM side and can throw,
    // so route them through callSync too — every throw from authorize() must
    // surface as a typed VaultError.
    // eslint-disable-next-line @typescript-eslint/no-unsafe-return -- WASM boundary: wasm-bindgen getter returns untyped JsValue
    const claims = callSync<VaultClaims>(() => auth.claims)
    // eslint-disable-next-line @typescript-eslint/no-unsafe-return -- WASM boundary: wasm-bindgen getter returns untyped JsValue
    const response = callSync<VaultResponse>(() => auth.response)
    return {
      claims,
      response,
      secret: new WasmSecretAccessor(auth),
    }
  }

  /**
   * Rotate the encryption key after keeper audit acknowledgement.
   *
   * @remarks
   * Persists the new key state to the config directory before resolving, so a
   * later process picks up the rotation — this is why rotation is async here
   * (it was synchronous before key persistence existed).
   * @throws {@link AuthorizationDeniedError} If the keeper cannot acknowledge the rotation record.
   */
  async rotateKey(): Promise<void> {
    await callAsync(() => this.#inner.rotateKey())
  }

  /**
   * Emergency key revocation — removes previous key and generates a new current key.
   *
   * @remarks
   * Persists the new key state to the config directory before resolving, so a
   * later process picks up the revocation — this is why revocation is async
   * here (it was synchronous before key persistence existed).
   * The keeper attempts to record revocation and allows it to proceed when audit recording fails.
   */
  async revokeKey(): Promise<void> {
    await callAsync(() => this.#inner.revokeKey())
  }

  /** Get the current configuration. */
  config(): VaultConfig {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-return -- WASM boundary: wasm-bindgen returns untyped JsValue
    return callSync(() => this.#inner.config())
  }

  /**
   * Store a secret via the file backend after keeper audit acknowledgement.
   *
   * @throws {@link AuthorizationDeniedError} If the keeper cannot acknowledge the store record.
   * @throws TypeError If `id` or `secret` is not a string (guards the WASM
   *   boundary against a native memory fault).
   */
  async store(id: string, secret: string): Promise<void> {
    ensureStringArg(id, 'store() id')
    ensureStringArg(secret, 'store() secret')
    await callAsync(() => this.#inner.store(id, secret))
  }

  /**
   * Retrieve a UTF-8 secret via the file backend after keeper audit acknowledgement.
   *
   * @throws {@link AuthorizationDeniedError} If the keeper cannot acknowledge an audit record.
   * @throws TypeError If `id` is not a string (guards the WASM boundary against
   *   a native memory fault).
   */
  async retrieve(id: string): Promise<string> {
    ensureStringArg(id, 'retrieve() id')
    return callAsync(() => this.#inner.retrieve(id))
  }

  /**
   * Delete a secret via the file backend after keeper audit acknowledgement.
   *
   * @throws {@link AuthorizationDeniedError} If the keeper cannot acknowledge the delete record.
   * @throws TypeError If `id` is not a string (guards the WASM boundary against
   *   a native memory fault).
   */
  async delete(id: string): Promise<void> {
    ensureStringArg(id, 'delete() id')
    await callAsync(() => this.#inner.delete(id))
  }

  /** Free the underlying WASM resources. */
  dispose(): void {
    this.#inner.free()
  }
}

/**
 * Convenience function to create a VaultKeeper instance.
 *
 * Equivalent to `VaultKeeper.create(options, configDir)`.
 *
 * @public
 */
export async function createVaultKeeper(
  options?: VaultKeeperOptions,
  configDir?: string,
): Promise<VaultKeeper> {
  return VaultKeeper.create(options, configDir)
}
